#!/bin/sh
# SPDX-License-Identifier: MIT
# Volume owners, password changes and resets (the FileVault secure-token
# model) on LUKS2 file images, against the file-backed enclave double
# (SEP_FDE_MOCK). Users come from test passwd/group files: alice and bob are
# in wheel (admins), carol is a standard user, dave has no disk password.
# Usage: tests/test-owners.sh <test build dir>
set -eu
B=$(cd "$1" && pwd)
H=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export AURORA_SEP_TOKEN_DIR="$B"
export AURORA_SEP_FDE_MOCK="$T/mac"; mkdir -p "$AURORA_SEP_FDE_MOCK"
export AURORA_SEP_FDE_CONF="$T/fde.conf" AURORA_SEP_FDE_VOLUMES="$T/fde-volumes"
export AURORA_SEP_FDE_PASSWD="$T/passwd" AURORA_SEP_FDE_GROUP="$T/group"
unset SUDO_USER
CS0="cryptsetup --disable-locks --batch-mode"
F="$B/aurora-sep-fde"
CE="$B/aurora-sep-cryptenroll"
fails=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
try() { if "$@" >"$T/out" 2>&1; then return 0; else cat "$T/out" >&2; return 1; fi; }
# Root ignores file modes, so drop that override where a test makes a volume
# read-only or unreadable. Read-only runs keep dac_read_search, which root needs
# to reach a checkout inside another user's home.
NOWRITE=
NOREAD=
if [ "$(id -u)" -eq 0 ]; then
	NOWRITE="setpriv --bounding-set=-dac_override --inh-caps=-dac_override"
	NOREAD="setpriv --bounding-set=-dac_override,-dac_read_search --inh-caps=-dac_override,-dac_read_search"
fi
no() { if "$@" >"$T/out" 2>&1; then cat "$T/out" >&2; return 1; else return 0; fi; }
said() { grep -q "$1" "$T/out"; }
reboot_mac() { rm -f "$AURORA_SEP_FDE_MOCK"/live-* "$AURORA_SEP_FDE_MOCK"/unlocked-*; }
attempts() { "$F" status "$1" | sed -n "s/.*user $2[ ,].*failed attempts \([0-9]*\).*/\1/p"; }
opens() { "$F" test --password-file "$T/$2" "$1" >/dev/null 2>&1; }
owner_of() { "$F" status "$1" | grep -Eq "user $2( [^,]*)?, owner,"; }

cat >"$T/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
carol:x:1002:1002:Carol:/home/carol:/bin/bash
dave:x:1003:1003:Dave:/home/dave:/bin/bash
eve:x:1004:1004:Eve:/home/eve:/bin/bash
EOF
cat >"$T/group" <<'EOF'
root:x:0:
wheel:x:10:alice,bob,eve
alice:x:1000:
bob:x:1001:
carol:x:1002:
dave:x:1003:
eve:x:1004:
EOF
printf 'recovery = offline\n' >"$T/fde.conf"
printf 'installer passphrase\n' >"$T/pass"
printf "root-pw" >"$T/root"
for u in alice bob carol dave eve; do printf '%s-pw-1' "$u" >"$T/$u"; printf '%s-pw-2' "$u" >"$T/$u.2"; printf '%s-pw-3' "$u" >"$T/$u.3"; done
printf 'not anyones' >"$T/bad"
mk() { truncate -s 32M "$1"; $CS0 luksFormat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
	--luks2-metadata-size 64k --luks2-keyslots-size 2m "$1" "$T/pass"; }
A=$T/root.img; Bv=$T/home.img
mk "$A"; mk "$Bv"

# ---- owners ----
if try "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A"; then pass "enroll the first user (alice)"; else fail "enroll alice"; fi
owner_of "$A" alice && pass "the first user is a volume owner" || fail "alice not owner"
grep -qx "$A" "$T/fde-volumes" && pass "volume registered in fde-volumes" || fail "registry"
if try "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$A"; then pass "owner alice adds bob"; else fail "add bob"; fi
owner_of "$A" bob && pass "bob (wheel) becomes an owner" || fail "bob not owner"
if try "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$A"; then pass "owner alice adds carol"; else fail "add carol"; fi
"$F" status "$A" | grep -q "user carol[ ,].*unlock only" && pass "carol (standard user) can unlock but is not an owner" || fail "carol role"
if SUDO_USER=bob try "$F" add-user --user root --auth-password-file "$T/bob" --password-file "$T/root" "$A"; then pass "the sudo user (bob) authorizes adding root"; else fail "sudo-user auth"; fi
owner_of "$A" root && pass "root becomes an owner" || fail "root not owner"
for u in alice bob carol; do opens "$A" "$u" && pass "$u's password unlocks" || fail "$u does not unlock"; done
opens "$A" dave.2 && fail "an unknown password unlocked" || pass "a user without a disk password is refused"
opens "$A" bad && fail "wrong password unlocked" || pass "a wrong password is refused"

# ---- a non-owner cannot manage ----
if no "$F" add-user --user dave --auth-user carol --auth-password-file "$T/carol" --password-file "$T/dave" "$A" && said "not an owner"; then pass "non-owner carol cannot add a user"; else fail "carol added dave"; fi
if no "$F" remove-user --user bob --auth-user carol --auth-password-file "$T/carol" "$A" && said "not an owner"; then pass "non-owner carol cannot remove an owner"; else fail "carol removed bob"; fi
if no "$F" set-owner --user carol --owner --auth-user carol --auth-password-file "$T/carol" "$A"; then pass "non-owner carol cannot make herself an owner"; else fail "carol promoted herself"; fi
if no "$F" reset-password --user bob --auth-user carol --auth-password-file "$T/carol" --new-file "$T/bob.3" "$A"; then pass "non-owner carol cannot reset bob's password"; else fail "carol reset bob"; fi
if no "$F" add-user --user dave --auth-user dave --auth-password-file "$T/dave" --password-file "$T/dave" "$A" && said "cannot unlock this volume"; then pass "a user without a disk password cannot authorize"; else fail "dave authorized"; fi
if no "$F" add-user --user dave --auth-user alice --auth-password-file "$T/bad" --password-file "$T/dave" "$A" && said "not accepted"; then pass "an owner's wrong password does not authorize"; else fail "bad owner password authorized"; fi
[ "$(attempts "$A" alice)" -ge 1 ] && pass "the enclave counted the owner's wrong password" || fail "owner attempt not counted"
if no "$F" add-user --user dave --password-file "$T/dave" "$A"; then pass "no authorizing owner, no change"; else fail "unauthorized add"; fi
opens "$A" dave && fail "dave got in" || pass "dave still has no disk password"
printf 'abcd-efgh-jkmn-pqrs-tuvw-xyz2' >"$T/rkshape"
if no "$F" add-user --user dave --auth-user alice --auth-password-file "$T/alice" --password-file "$T/rkshape" "$A" && said "shaped like a recovery key"; then pass "a password shaped like a recovery key is refused"; else fail "rk-shaped password accepted"; fi
opens "$A" alice || fail "clear alice count"

# ---- ownership changes ----
if try "$F" set-owner --user carol --owner --auth-user bob --auth-password-file "$T/bob" "$A" && owner_of "$A" carol; then pass "owner bob makes carol an owner"; else fail "promote carol"; fi
if try "$F" set-owner --user carol --no-owner --auth-user alice --auth-password-file "$T/alice" "$A" && ! owner_of "$A" carol; then pass "owner alice takes it back"; else fail "demote carol"; fi
if try "$F" remove-user --user root --auth-user alice --auth-password-file "$T/alice" "$A"; then pass "owner alice removes root"; else fail "remove root"; fi
if try "$F" remove-user --user bob --auth-user alice --auth-password-file "$T/alice" "$A"; then pass "owner alice removes owner bob"; else fail "remove bob"; fi
opens "$A" bob && fail "removed bob still unlocks" || pass "removed user is refused"
if no "$F" remove-user --user alice --auth-user alice --auth-password-file "$T/alice" "$A" && said "last owner"; then pass "the last owner cannot be removed"; else fail "last owner removed"; fi
if no "$F" set-owner --user alice --no-owner --auth-user alice --auth-password-file "$T/alice" "$A" && said "last owner"; then pass "the last owner cannot give up ownership"; else fail "last owner demoted"; fi
try "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$A" || fail "re-add bob"

# ---- one key bag per user, all volumes ----
if no "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/bad" "$Bv" && said "wrong password"; then pass "a second volume needs the user's current password (one bag per user)"; else fail "second bag with another password"; fi
if try "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$Bv"; then pass "alice enrolled on a second volume"; else fail "alice second volume"; fi
try "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$Bv" || fail "carol second volume"
[ "$(grep -c img "$T/fde-volumes")" = 2 ] && pass "both volumes registered" || fail "registry count"
cp "$A" "$T/root-before-change.img"

# ---- password change applies ----
if no "$F" change-password --user alice --old-file "$T/bad" --new-file "$T/alice.2"; then pass "change refuses a wrong current password"; else fail "change with wrong old"; fi
if try "$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" && said "on 2 volume"; then pass "alice changes her password: both volumes re-wrapped"; else fail "change alice"; fi
for v in "$A" "$Bv"; do
	opens "$v" alice.2 && pass "new password opens $(basename "$v")" || fail "new pw $(basename "$v")"
	opens "$v" alice && fail "old password opens $(basename "$v")" || pass "old password refused on $(basename "$v")"
done
reboot_mac
opens "$A" alice && fail "old password after reboot" || pass "old password refused after a reboot"
opens "$Bv" alice.2 && pass "new password opens after a reboot" || fail "new pw after reboot"
opens "$T/root-before-change.img" alice && fail "old header + old password opened" || pass "an old header copy with the old password is refused (bag rollback)"
opens "$A" carol && opens "$A" bob && pass "other users are unaffected" || fail "others broken"

# ---- PAM hook (passwd, GNOME Settings) ----
mkdir -p "$T/pam.d"
# pam_permit stands in for pam_unix (the account password itself).
printf 'password required pam_permit.so\npassword optional %s/pam_aurora_sep_fde.so prompt helper=%s\n' "$H" "$F" >"$T/pam.d/aurora-test"
printf 'password required pam_permit.so\npassword optional %s/pam_aurora_sep_fde.so prompt_new helper=%s\n' "$H" "$F" >"$T/pam.d/aurora-reset"
if try "$B/pam-drive" "$T/pam.d" aurora-test alice "$T/alice.2" "$T/alice.3"; then pass "pam: alice changes her password through PAM"; else fail "pam change"; fi
opens "$A" alice.3 && opens "$Bv" alice.3 && pass "pam: the new password opens both volumes" || fail "pam new pw"
opens "$A" alice.2 && fail "pam: old password still opens" || pass "pam: the old password is refused"
if "$B/pam-drive" "$T/pam.d" aurora-test alice "$T/bad" "$T/alice.2" >"$T/out" 2>&1 && said "could not be changed"; then pass "pam: a wrong current password changes nothing and says so"; else cat "$T/out"; fail "pam wrong old"; fi
opens "$A" alice.3 && pass "pam: still the last good password" || fail "pam after wrong old"
if try "$B/pam-drive" "$T/pam.d" aurora-test dave "$T/dave" "$T/dave.2"; then pass "pam: a user without disk passwords is not affected"; else fail "pam dave"; fi
if "$B/pam-drive" "$T/pam.d" aurora-reset carol "$T/carol.2" "$T/carol.2" >"$T/out" 2>&1 && said "volume owner can reset"; then pass "pam: a reset without the old password leaves the disk password and says how to reset it"; else cat "$T/out"; fail "pam root reset"; fi
opens "$A" carol && pass "pam: carol's disk password is unchanged after an admin reset" || fail "carol changed"

# ---- owner reset (forgotten password) ----
if try "$F" reset-password --user carol --auth-user alice --auth-password-file "$T/alice.3" --new-file "$T/carol.2" "$A"; then pass "owner alice resets carol's password"; else fail "owner reset"; fi
opens "$A" carol.2 && pass "carol's new password opens" || fail "carol new"
opens "$A" carol && fail "carol's forgotten password still opens" || pass "carol's forgotten password is refused"
"$F" status "$A" | grep -q "user carol[ ,].*unlock only" && pass "a reset keeps carol a non-owner" || fail "carol role after reset"
[ "$("$F" status "$A" | grep -c 'user carol')" = 1 ] && pass "one token for carol after the reset" || fail "carol tokens"

# ---- recovery key ----
if try "$F" recovery --unlock-key-file "$T/pass" --recovery-key-file "$T/rk" "$A" && said "offline recovery keyslot"; then pass "recovery key, offline slot (recovery = offline)"; else fail "recovery offline"; fi
if "$F" test --recovery-key-file "$T/rk" "$A" >/dev/null 2>&1 && cryptsetup --disable-locks --disable-external-tokens open --test-passphrase --key-file "$T/rk" "$A"; then pass "recovery key opens with and without the SEP"; else fail "recovery opens"; fi
printf 'recovery = sep-only\n' >"$T/fde.conf"
if try "$F" recovery --unlock-key-file "$T/pass" --recovery-key-file "$T/rk2" "$Bv" && ! said "offline"; then pass "recovery = sep-only: no offline slot"; else fail "recovery sep-only"; fi
if cryptsetup --disable-locks --disable-external-tokens open --test-passphrase --key-file "$T/rk2" "$Bv" 2>/dev/null; then fail "sep-only key opened without the SEP"; else pass "sep-only recovery key needs the SEP"; fi
"$F" test --recovery-key-file "$T/rk2" "$Bv" >/dev/null 2>&1 && pass "sep-only recovery key opens through the SEP" || fail "sep-only rk"
printf 'recovery = offline\n' >"$T/fde.conf"
if try "$F" reset-password --user alice --recovery-key-file "$T/rk" --new-file "$T/alice" "$A"; then pass "recovery key resets an owner's password"; else fail "rk reset"; fi
opens "$A" alice && owner_of "$A" alice && pass "alice opens again and is still an owner" || fail "alice after rk reset"

# ---- anti-hammering counter ----
reboot_mac
for i in 1 2 3; do opens "$A" bad || true; done
[ "$(attempts "$A" alice)" -ge 3 ] && pass "three wrong passwords counted by the enclave" || fail "count $(attempts "$A" alice)"
reboot_mac
opens "$A" bad || true
n=$(attempts "$A" alice)
[ "${n:-0}" -ge 4 ] && pass "the count survives a reboot (the double models a persistent enclave counter)" || fail "count after reboot $n"
opens "$A" alice && [ "$(attempts "$A" alice)" = 0 ] && pass "the right password clears the count" || fail "count not cleared"

# ---- damaged slots ----
cp "$A" "$T/dmg.img"
tok=$($CS0 luksDump --dump-json-metadata "$T/dmg.img" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next(k for k,v in d["tokens"].items() if v.get("aurora_sep_user")=="bob"))')
$CS0 token export --token-id "$tok" "$T/dmg.img" >"$T/tok.json"
python3 - "$T/tok.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d["aurora_sep_bag64"]="!!"+d["aurora_sep_bag64"][2:]; json.dump(d,open(p,"w"))
PY
$CS0 token remove --token-id "$tok" "$T/dmg.img"
if $CS0 token import --external-tokens-path "$B" --token-id "$tok" --json-file "$T/tok.json" "$T/dmg.img" 2>/dev/null; then :; else
	$CS0 token import --disable-external-tokens --token-id "$tok" --json-file "$T/tok.json" "$T/dmg.img"; fi
"$F" status "$T/dmg.img" | grep -q DAMAGED && pass "a damaged token is reported" || fail "damaged not reported"
opens "$T/dmg.img" alice && opens "$T/dmg.img" carol.2 && pass "other users unlock past a damaged token" || fail "damaged token blocks others"
opens "$T/dmg.img" bob && fail "damaged token opened" || pass "the damaged user is refused (owner resets them)"
cp "$A" "$T/noslot.img"
ks=$("$F" status "$T/noslot.img" | sed -n 's/^token [0-9]*: keyslot \([0-9]*\), user bob[ ,].*/\1/p')
$CS0 luksKillSlot -q --key-file "$T/pass" "$T/noslot.img" "$ks" 2>/dev/null || $CS0 luksKillSlot -q "$T/noslot.img" "$ks" </dev/null
if no "$F" add-user --user dave --auth-user bob --auth-password-file "$T/bob" --password-file "$T/dave" "$T/noslot.img"; then pass "a token whose keyslot is gone cannot authorize"; else fail "slotless token authorized"; fi
opens "$T/noslot.img" alice && pass "others still unlock with a destroyed keyslot" || fail "noslot others"

# ---- Helpers for locking, concurrency, PAM timeout, and recovery tests ----
active_slots() {
	$CS0 luksDump --dump-json-metadata "$1" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("keyslots",{})))'
}
bag64_of() {
	$CS0 luksDump --dump-json-metadata "$1" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next(v["aurora_sep_bag64"] for v in d["tokens"].values() if v.get("aurora_sep_user")==sys.argv[1]))' "$2"
}
wait_locked() {
	lf="$1"
	w=0
	while [ "$w" -lt 150 ]; do
		if [ -f "$lf" ] && ! flock -n "$lf" true 2>/dev/null; then
			return 0
		fi
		sleep 0.02
		w=$((w + 1))
	done
	return 1
}

# ---- 1. One lock per volume regardless of path alias, clone, or detached header ----
D1="$T/alias"
mkdir -p "$D1/mac" "$D1/state" "$D1/by-uuid"
V1="$D1/vol.img"
mk "$V1"
U1=$($CS0 luksUUID "$V1")
E1="AURORA_SEP_FDE_MOCK=$D1/mac AURORA_SEP_FDE_STATE_DIR=$D1/state AURORA_SEP_FDE_VOLUMES=$D1/fde-volumes"
: >"$D1/fde-volumes"
env $E1 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V1" >/dev/null 2>&1 || fail "alias: enroll alice"
env $E1 "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$V1" >/dev/null 2>&1 || fail "alias: add carol"
ln -s "$V1" "$D1/by-uuid/$U1"
ln "$V1" "$D1/vol-hardlink.img"
cp "$V1" "$D1/vol-clone.img"

f_al="$D1/fifo-al"
mkfifo "$f_al"
env $E1 "$F" remove-user --user carol --auth-user alice --auth-password-file "$f_al" "$V1" >"$D1/hold.out" 2>&1 &
p_al=$!
wait_locked "$D1/state/lock-$U1" || fail "alias: holder did not acquire lock-$U1"

# Symlink, relative path, hard link, cryptenroll via symlink, and clone (same UUID) must all contend on lock-$U1.
r_sym=0; timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "$D1/by-uuid/$U1" >"$D1/sym.out" 2>&1 || r_sym=$?
r_rel=0; (cd "$D1" && timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "./vol.img") >"$D1/rel.out" 2>&1 || r_rel=$?
r_hl=0; timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "$D1/vol-hardlink.img" >"$D1/hl.out" 2>&1 || r_hl=$?
r_cesym=0; timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$CE" --remove "$D1/by-uuid/$U1" >"$D1/cesym.out" 2>&1 || r_cesym=$?
r_clone=0; timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "$D1/vol-clone.img" >"$D1/clone.out" 2>&1 || r_clone=$?

(cat "$T/alice" >"$f_al") >/dev/null 2>&1 &
w_al=$!
r_hold=0; wait "$p_al" || r_hold=$?
wait "$w_al" || true
rm -f "$f_al"

if [ "$r_hold" -eq 0 ] && [ "$r_sym" -ne 0 ] && [ "$r_sym" -ne 124 ] && grep -qi 'timed out' "$D1/sym.out" && \
   [ "$r_rel" -ne 0 ] && [ "$r_rel" -ne 124 ] && grep -qi 'timed out' "$D1/rel.out" && \
   [ "$r_hl" -ne 0 ] && [ "$r_hl" -ne 124 ] && grep -qi 'timed out' "$D1/hl.out" && \
   [ "$r_cesym" -ne 0 ] && [ "$r_cesym" -ne 124 ] && grep -qi 'timed out' "$D1/cesym.out"; then
	pass "one lock per volume: direct path, symlink, relative path, hard link, and cryptenroll all reach the same lock"
else
	fail "one lock per volume: alias missed lock (hold=$r_hold sym=$r_sym rel=$r_rel hl=$r_hl cesym=$r_cesym)"
fi
if [ "$r_clone" -ne 0 ] && [ "$r_clone" -ne 124 ] && grep -qi 'timed out' "$D1/clone.out"; then
	pass "same-UUID clone: conservatively shares the same UUID lock and times out cleanly"
else
	fail "same-UUID clone: did not serialize on shared UUID lock (rc=$r_clone)"
fi

# Detached LUKS2 header: aurora-sep-fde and aurora-sep-cryptenroll lock the header UUID; raw data image is refused.
DHDR="$D1/detached.hdr"
DDATA="$D1/detached.data"
truncate -s 16M "$DHDR"
truncate -s 32M "$DDATA"
$CS0 luksFormat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
	--luks2-metadata-size 64k --luks2-keyslots-size 2m --header "$DHDR" "$DDATA" "$T/pass"
UD=$($CS0 luksUUID "$DHDR")
ln -s "$DHDR" "$D1/detached-hdr.link"
env $E1 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$DHDR" >/dev/null 2>&1 || fail "detached: enroll alice"
f_dh="$D1/fifo-dh"
mkfifo "$f_dh"
env $E1 "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$f_dh" "$DHDR" >"$D1/dh.out" 2>&1 &
p_dh=$!
wait_locked "$D1/state/lock-$UD" || fail "detached: holder did not acquire lock-$UD"
r_dh_ce=0; timeout 4 env $E1 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$CE" --remove "$D1/detached-hdr.link" >"$D1/dh-ce.out" 2>&1 || r_dh_ce=$?
r_dh_data=0; env $E1 "$F" status "$DDATA" >"$D1/dh-data.out" 2>&1 || r_dh_data=$?
(cat "$T/carol" >"$f_dh") >/dev/null 2>&1 &
w_dh=$!
r_dh=0; wait "$p_dh" || r_dh=$?
wait "$w_dh" || true
rm -f "$f_dh"
if [ "$r_dh" -eq 0 ] && [ "$r_dh_ce" -ne 0 ] && [ "$r_dh_ce" -ne 124 ] && grep -qi 'timed out' "$D1/dh-ce.out" && \
   [ "$r_dh_data" -ne 0 ]; then
	pass "detached LUKS2 header: both tools lock the header UUID across symlinks and refuse raw data image"
else
	fail "detached LUKS2 header check failed (r_dh=$r_dh r_dh_ce=$r_dh_ce r_dh_data=$r_dh_data)"
fi

# ---- 2. Same default state directory across both tools; CLI has no --state-dir; split env dir bypass demo ----
D2="$T/samedir"
mkdir -p "$D2/mac"
V2="$D2/v2.img"
mk "$V2"
U2=$($CS0 luksUUID "$V2")
# Explicitly unset AURORA_SEP_FDE_STATE_DIR so both tools use their default state dir resolution.
E2="AURORA_SEP_FDE_MOCK=$D2/mac AURORA_SEP_FDE_VOLUMES=$D2/fde-volumes"
: >"$D2/fde-volumes"
env -u AURORA_SEP_FDE_STATE_DIR $E2 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V2" >/dev/null 2>&1 || fail "samedir: enroll"
env -u AURORA_SEP_FDE_STATE_DIR $E2 "$F" recovery --sep-only --unlock-key-file "$T/pass" --recovery-key-file "$D2/rk" "$V2" >/dev/null 2>&1 || fail "samedir: recovery"
f_sd="$D2/fifo-sd"
mkfifo "$f_sd"
env -u AURORA_SEP_FDE_STATE_DIR $E2 "$F" remove-passphrase --unlock-key-file "$f_sd" "$V2" >"$D2/rp.out" 2>&1 &
p_sd=$!
wait_locked "$D2/mac/fde-state/lock-$U2" || fail "samedir: default lock not created in $D2/mac/fde-state"
r_sd_ce=0
timeout 4 env -u AURORA_SEP_FDE_STATE_DIR $E2 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$CE" --remove "$V2" >"$D2/ce.out" 2>&1 || r_sd_ce=$?
(cat "$T/pass" >"$f_sd") >/dev/null 2>&1 &
w_sd=$!
r_sd_rp=0; wait "$p_sd" || r_sd_rp=$?
wait "$w_sd" || true
rm -f "$f_sd"
if [ "$r_sd_rp" -eq 0 ] && [ "$r_sd_ce" -ne 0 ] && [ "$r_sd_ce" -ne 124 ] && grep -qi 'timed out' "$D2/ce.out" && \
   env $E2 "$F" test --password-file "$T/alice" "$V2" >/dev/null 2>&1; then
	pass "same default state dir: aurora-sep-fde and aurora-sep-cryptenroll exclude each other without AURORA_SEP_FDE_STATE_DIR"
else
	fail "same default state dir failed (rp=$r_sd_rp ce=$r_sd_ce)"
fi

# Neither tool accepts --state-dir on the CLI (prevents accidental CLI split-brain).
r_cli1=0; "$F" --state-dir "$D2/other" status "$V2" >/dev/null 2>&1 || r_cli1=$?
r_cli2=0; "$CE" --state-dir="$D2/other" --status "$V2" >/dev/null 2>&1 || r_cli2=$?
if [ "$r_cli1" -eq 2 ] && [ "$r_cli2" -eq 2 ]; then
	pass "no CLI --state-dir split-brain: both tools reject --state-dir"
else
	fail "CLI --state-dir unexpectedly accepted (fde=$r_cli1 ce=$r_cli2)"
fi

# Demonstrate that overriding AURORA_SEP_FDE_STATE_DIR to two different dirs disables mutual exclusion.
V2b="$D2/v2b.img"
mk "$V2b"
$CS0 luksAddKey --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$T/pass" "$V2b" "$T/alice"
printf '{"type":"aurora-sep","keyslots":["1"]}\n' | $CS0 token import "$V2b"
U2b=$($CS0 luksUUID "$V2b")
mkdir -p "$D2/sdir-a" "$D2/sdir-b"
sp_r="$D2/sp.ready"; sp_g="$D2/sp.go"
(
	exec 9>"$D2/sdir-a/lock-$U2b"
	flock -x 9
	: >"$sp_r"
	while [ ! -e "$sp_g" ]; do sleep 0.02; done
) &
p_sp=$!
w=0; while [ ! -e "$sp_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
r_split=0
timeout 4 env AURORA_SEP_FDE_STATE_DIR="$D2/sdir-b" AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 "$CE" --remove "$V2b" >"$D2/split.out" 2>&1 || r_split=$?
: >"$sp_g"
wait "$p_sp" || true
if [ "$r_split" -eq 0 ] && [ "$(active_slots "$V2b")" -eq 1 ]; then
	pass "split AURORA_SEP_FDE_STATE_DIR demo: distinct state dirs do not exclude each other (documented invariant)"
else
	fail "split AURORA_SEP_FDE_STATE_DIR demo unexpected result (rc=$r_split)"
fi

# ---- 3. Re-read and recheck under lock: cryptenroll stale-header races & fde state-change refusals ----
D3="$T/recheck"
mkdir -p "$D3/mac" "$D3/state"
E3="AURORA_SEP_FDE_MOCK=$D3/mac AURORA_SEP_FDE_STATE_DIR=$D3/state AURORA_SEP_FDE_VOLUMES=$D3/fde-volumes"
: >"$D3/fde-volumes"

# 3a. aurora-sep-fde remove-passphrase + aurora-sep-cryptenroll --remove: header reloaded under lock prevents stranding.
V3a="$D3/v3a.img"; mk "$V3a"; U3a=$($CS0 luksUUID "$V3a")
env $E3 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V3a" >/dev/null 2>&1 || fail "3a: enroll"
env $E3 "$F" recovery --sep-only --unlock-key-file "$T/pass" --recovery-key-file "$D3/rk3a" "$V3a" >/dev/null 2>&1 || fail "3a: recovery"
f3a="$D3/f3a"; mkfifo "$f3a"
env $E3 "$F" remove-passphrase --unlock-key-file "$f3a" "$V3a" >"$D3/3a-rp.out" 2>&1 &
p_rp=$!
wait_locked "$D3/state/lock-$U3a" || fail "3a: remove-passphrase did not lock"
env $E3 "$CE" --remove "$V3a" >"$D3/3a-ce.out" 2>&1 &
p_ce=$!
sleep 0.2
(cat "$T/pass" >"$f3a") >/dev/null 2>&1 &
w3a=$!
r_rp=0; wait "$p_rp" || r_rp=$?
r_ce=0; wait "$p_ce" || r_ce=$?
wait "$w3a" || true
rm -f "$f3a"
if [ "$r_rp" -eq 0 ] && [ "$r_ce" -ne 0 ] && grep -q 'no passphrase or recovery keyslot would remain' "$D3/3a-ce.out" && \
   [ "$(active_slots "$V3a")" -eq 2 ] && \
   env $E3 "$F" test --password-file "$T/alice" "$V3a" >/dev/null 2>&1 && \
   env $E3 "$F" test --recovery-key-file "$D3/rk3a" "$V3a" >/dev/null 2>&1; then
	pass "recheck under lock (cryptenroll vs remove-passphrase): reloaded header refuses --remove instead of stranding volume"
else
	echo "3a debug: r_rp=$r_rp r_ce=$r_ce slots=$(active_slots "$V3a")" >&2
	cat "$D3/3a-rp.out" "$D3/3a-ce.out" >&2 || true
	fail "recheck under lock (cryptenroll vs remove-passphrase)"
fi

# 3b. External holder removes last passphrase slot before releasing lock -> cryptenroll --remove reloads header and refuses (not 0 slots!).
V3b="$D3/v3b.img"; mk "$V3b"; U3b=$($CS0 luksUUID "$V3b")
$CS0 luksAddKey --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$T/pass" "$V3b" "$T/alice"
printf '{"type":"aurora-sep","keyslots":["1"]}\n' | $CS0 token import "$V3b"
r3b="$D3/3b.ready"; g3b="$D3/3b.go"
(
	exec 9>"$D3/state/lock-$U3b"
	flock -x 9
	: >"$r3b"
	while [ ! -e "$g3b" ]; do sleep 0.02; done
	$CS0 luksRemoveKey "$V3b" "$T/pass" </dev/null >/dev/null 2>&1
) &
h3b=$!
w=0; while [ ! -e "$r3b" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
env $E3 "$CE" --remove "$V3b" >"$D3/3b-ce.out" 2>&1 &
p3b=$!
sleep 0.2
: >"$g3b"
r_ce3b=0; wait "$p3b" || r_ce3b=$?
wait "$h3b" || true
if [ "$r_ce3b" -ne 0 ] && grep -q 'no passphrase or recovery keyslot would remain' "$D3/3b-ce.out" && \
   [ "$(active_slots "$V3b")" -eq 1 ]; then
	pass "recheck under lock (cryptenroll --remove): fresh header prevents 0-keyslot stranding when last passphrase disappears"
else
	fail "recheck under lock (cryptenroll --remove) failed (rc=$r_ce3b slots=$(active_slots "$V3b"))"
fi

# 3c. External holder adds a new SEP token before releasing lock -> cryptenroll --remove reloads header and removes it too.
V3c="$D3/v3c.img"; mk "$V3c"; U3c=$($CS0 luksUUID "$V3c")
r3c="$D3/3c.ready"; g3c="$D3/3c.go"
(
	exec 9>"$D3/state/lock-$U3c"
	flock -x 9
	: >"$r3c"
	while [ ! -e "$g3c" ]; do sleep 0.02; done
	$CS0 luksAddKey --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$T/pass" "$V3c" "$T/alice"
	printf '{"type":"aurora-sep","keyslots":["1"]}\n' | $CS0 token import "$V3c"
) &
h3c=$!
w=0; while [ ! -e "$r3c" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
env $E3 "$CE" --remove "$V3c" >"$D3/3c-ce.out" 2>&1 &
p3c=$!
sleep 0.2
: >"$g3c"
r_ce3c=0; wait "$p3c" || r_ce3c=$?
wait "$h3c" || true
if [ "$r_ce3c" -eq 0 ] && [ "$(active_slots "$V3c")" -eq 1 ] && grep -q 'Removed SEP token 0' "$D3/3c-ce.out"; then
	pass "recheck under lock (cryptenroll --remove): fresh header observes and removes token added while waiting"
else
	fail "recheck under lock (cryptenroll new token) failed (rc=$r_ce3c slots=$(active_slots "$V3c"))"
fi

# 3d. UUID changes while waiting for lock -> both aurora-sep-cryptenroll and aurora-sep-fde refuse without touching volume.
V3d="$D3/v3d.img"; mk "$V3d"; U3d=$($CS0 luksUUID "$V3d")
env $E3 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V3d" >/dev/null 2>&1 || fail "3d: enroll"
env $E3 "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$V3d" >/dev/null 2>&1 || fail "3d: add carol"
r3d="$D3/3d.ready"; g3d="$D3/3d.go"
(
	exec 9>"$D3/state/lock-$U3d"
	flock -x 9
	: >"$r3d"
	while [ ! -e "$g3d" ]; do sleep 0.02; done
	$CS0 luksUUID --uuid 11111111-2222-4333-8444-555555555555 "$V3d" >/dev/null 2>&1
) &
h3d=$!
w=0; while [ ! -e "$r3d" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
env $E3 "$CE" --remove "$V3d" >"$D3/3d-ce.out" 2>&1 &
p3d_ce=$!
env $E3 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "$V3d" >"$D3/3d-fde.out" 2>&1 &
p3d_fde=$!
sleep 0.2
: >"$g3d"
r3d_ce=0; wait "$p3d_ce" || r3d_ce=$?
r3d_fde=0; wait "$p3d_fde" || r3d_fde=$?
wait "$h3d" || true
if [ "$r3d_ce" -ne 0 ] && grep -q 'UUID changed' "$D3/3d-ce.out" && \
   [ "$r3d_fde" -ne 0 ] && grep -q 'UUID changed' "$D3/3d-fde.out" && \
   [ "$(active_slots "$V3d")" -eq 3 ]; then
	pass "recheck under lock (UUID change): both cryptenroll and aurora-sep-fde refuse and leave volume untouched"
else
	fail "recheck under lock (UUID change) failed (ce=$r3d_ce fde=$r3d_fde slots=$(active_slots "$V3d"))"
fi

# 3e. aurora-sep-fde rechecks owner count & token presence fresh under lock:
# P1 removes owner bob -> waiting P2 (set-owner --no-owner alice) sees alice is now last owner and refuses (-EBUSY);
# waiting P3 (remove-user bob) sees bob is already gone and refuses (-ENOENT).
V3e="$D3/v3e.img"; mk "$V3e"; U3e=$($CS0 luksUUID "$V3e")
env $E3 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V3e" >/dev/null 2>&1 || fail "3e: enroll"
env $E3 "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$V3e" >/dev/null 2>&1 || fail "3e: add bob"
f3e="$D3/f3e"; mkfifo "$f3e"
env $E3 "$F" remove-user --user bob --auth-user alice --auth-password-file "$f3e" "$V3e" >"$D3/3e-p1.out" 2>&1 &
p3e_1=$!
wait_locked "$D3/state/lock-$U3e" || fail "3e: p1 did not lock"
env $E3 "$F" set-owner --user alice --no-owner --auth-user alice --auth-password-file "$T/alice" "$V3e" >"$D3/3e-p2.out" 2>&1 &
p3e_2=$!
env $E3 "$F" remove-user --user bob --auth-user alice --auth-password-file "$T/alice" "$V3e" >"$D3/3e-p3.out" 2>&1 &
p3e_3=$!
sleep 0.2
(cat "$T/alice" >"$f3e") >/dev/null 2>&1 &
w3e=$!
r3e_1=0; wait "$p3e_1" || r3e_1=$?
r3e_2=0; wait "$p3e_2" || r3e_2=$?
r3e_3=0; wait "$p3e_3" || r3e_3=$?
wait "$w3e" || true
rm -f "$f3e"
if [ "$r3e_1" -eq 0 ] && [ "$r3e_2" -ne 0 ] && grep -q 'last owner' "$D3/3e-p2.out" && \
   [ "$r3e_3" -ne 0 ] && grep -q 'has no password on this volume' "$D3/3e-p3.out" && \
   env $E3 "$F" status "$V3e" | grep -Eq 'user alice( [^,]*)?, owner,'; then
	pass "recheck under lock (owner count & removed user): waiters re-read header and refuse stale demotion/removal"
else
	fail "recheck under lock (owner count) failed (p1=$r3e_1 p2=$r3e_2 p3=$r3e_3)"
fi

# ---- 4. Different volumes stay parallel for single-volume commands ----
D4p="$T/parallel"
mkdir -p "$D4p/mac" "$D4p/state"
PA="$D4p/pa.img"; PB="$D4p/pb.img"; PC="$D4p/pc.img"
mk "$PA"; mk "$PB"; mk "$PC"
UPA=$($CS0 luksUUID "$PA")
E4p="AURORA_SEP_FDE_MOCK=$D4p/mac AURORA_SEP_FDE_STATE_DIR=$D4p/state AURORA_SEP_FDE_VOLUMES=$D4p/fde-volumes"
: >"$D4p/fde-volumes"
env $E4p "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$PA" >/dev/null 2>&1 || fail "par: enroll PA"
env $E4p "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$PA" >/dev/null 2>&1 || fail "par: add carol PA"
env $E4p "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$PB" >/dev/null 2>&1 || fail "par: enroll PB"
env $E4p "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$PB" >/dev/null 2>&1 || fail "par: add carol PB"
$CS0 luksAddKey --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$T/pass" "$PC" "$T/alice"
printf '{"type":"aurora-sep","keyslots":["1"]}\n' | $CS0 token import "$PC"

fpar="$D4p/fifo-par"; mkfifo "$fpar"
env $E4p "$F" remove-user --user carol --auth-user alice --auth-password-file "$fpar" "$PA" >"$D4p/pa.out" 2>&1 &
ppar=$!
wait_locked "$D4p/state/lock-$UPA" || fail "par: remove-user PA did not hold lock-$UPA"

# Single-volume command must NOT hold lock-bag-global.
bag_free=0
if [ ! -f "$D4p/state/lock-bag-global" ] || flock -n "$D4p/state/lock-bag-global" true 2>/dev/null; then
	bag_free=1
fi
# While PA is locked, single-volume commands on PB and PC must complete immediately in parallel!
r_pb1=0; timeout 4 env $E4p AURORA_SEP_FDE_LOCK_TIMEOUT_MS=250 "$F" set-owner --user carol --owner --auth-user alice --auth-password-file "$T/alice" "$PB" >"$D4p/pb1.out" 2>&1 || r_pb1=$?
r_pb2=0; timeout 4 env $E4p AURORA_SEP_FDE_LOCK_TIMEOUT_MS=250 "$F" recovery --sep-only --unlock-key-file "$T/pass" --recovery-key-file "$D4p/rk-pb" "$PB" >"$D4p/pb2.out" 2>&1 || r_pb2=$?
r_pc=0; timeout 4 env $E4p AURORA_SEP_FDE_LOCK_TIMEOUT_MS=250 "$CE" --remove "$PC" >"$D4p/pc.out" 2>&1 || r_pc=$?
(cat "$T/alice" >"$fpar") >/dev/null 2>&1 &
wpar=$!
r_pa=0; wait "$ppar" || r_pa=$?
wait "$wpar" || true
rm -f "$fpar"
if [ "$bag_free" -eq 1 ] && [ "$r_pb1" -eq 0 ] && [ "$r_pb2" -eq 0 ] && [ "$r_pc" -eq 0 ] && [ "$r_pa" -eq 0 ]; then
	pass "parallelism across different volumes: single-volume commands skip lock-bag-global and run in parallel (set-owner/recovery/cryptenroll)"
else
	fail "parallelism across different volumes failed (bag_free=$bag_free pb1=$r_pb1 pb2=$r_pb2 pc=$r_pc pa=$r_pa)"
fi

# ---- 5. Opposite-order deadlock freedom, re-entry, concurrent password changes, reset-password, SIGKILL ----
D="$T/conc"
mkdir -p "$D/mac" "$D/state"
A2="$D/vol-a.img"
B2="$D/vol-b.img"
mk "$A2"; mk "$B2"
UA2=$($CS0 luksUUID "$A2")
UB2=$($CS0 luksUUID "$B2")
CENV="AURORA_SEP_FDE_MOCK=$D/mac AURORA_SEP_FDE_STATE_DIR=$D/state AURORA_SEP_FDE_VOLUMES=$D/fde-volumes"
: >"$D/fde-volumes"
env $CENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A2" >/dev/null 2>&1 || fail "conc: enroll alice A2"
env $CENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B2" >/dev/null 2>&1 || fail "conc: enroll alice B2"
env $CENV "$F" enroll --user eve --owner --unlock-key-file "$T/pass" --password-file "$T/eve" "$A2" >/dev/null 2>&1 || fail "conc: enroll eve A2"
env $CENV "$F" enroll --user eve --owner --unlock-key-file "$T/pass" --password-file "$T/eve" "$B2" >/dev/null 2>&1 || fail "conc: enroll eve B2"
# Pre-enroll carol on A2 and bob on B2 so add-user bob->A2 genuinely propagates to B2
# and add-user carol->B2 genuinely propagates to A2 (true AB-BA cross-volume opposite order + re-entry!).
env $CENV "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$A2" >/dev/null 2>&1 || fail "conc: add carol A2"
env $CENV "$F" add-user --user bob --auth-user eve --auth-password-file "$T/eve" --password-file "$T/bob" "$B2" >/dev/null 2>&1 || fail "conc: add bob B2"

f1="$D/fifo-ab-1"; f2="$D/fifo-ab-2"
mkfifo "$f1" "$f2"
timeout 10 env $CENV "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$f1" "$A2" >"$D/ab-1.out" 2>&1 &
p1=$!
timeout 10 env $CENV "$F" add-user --user carol --auth-user eve --auth-password-file "$T/eve" --password-file "$f2" "$B2" >"$D/ab-2.out" 2>&1 &
p2=$!
sleep 0.25
(cat "$T/bob" >"$f1") >/dev/null 2>&1 &
w1=$!
(cat "$T/carol" >"$f2") >/dev/null 2>&1 &
w2=$!
r1=0; wait "$p1" || r1=$?
r2=0; wait "$p2" || r2=$?
kill "$w1" "$w2" 2>/dev/null || true
wait "$w1" "$w2" 2>/dev/null || true
rm -f "$f1" "$f2"
if [ "$r1" -eq 0 ] && [ "$r2" -eq 0 ] && \
   env $CENV "$F" test --password-file "$T/bob" "$A2" >/dev/null 2>&1 && \
   env $CENV "$F" test --password-file "$T/bob" "$B2" >/dev/null 2>&1 && \
   env $CENV "$F" test --password-file "$T/carol" "$A2" >/dev/null 2>&1 && \
   env $CENV "$F" test --password-file "$T/carol" "$B2" >/dev/null 2>&1; then
	pass "opposite-order add-user (bob A2->B2 vs carol B2->A2): deadlock-free with reentrant propagation"
else
	echo "ab debug: r1=$r1 r2=$r2" >&2
	cat "$D/ab-1.out" "$D/ab-2.out" >&2 || true
	fail "opposite-order add-user failed (r1=$r1 r2=$r2)"
fi

# Opposite-order concurrent enroll on two volumes.
A3="$D/vol-a3.img"; B3="$D/vol-b3.img"
mk "$A3"; mk "$B3"
fe1="$D/fifo-en-1"; fe2="$D/fifo-en-2"
mkfifo "$fe1" "$fe2"
timeout 10 env $CENV "$F" enroll --user dave --unlock-key-file "$T/pass" --password-file "$fe1" "$A3" >"$D/en1.out" 2>&1 &
pe1=$!
timeout 10 env $CENV "$F" enroll --user dave --unlock-key-file "$T/pass" --password-file "$fe2" "$B3" >"$D/en2.out" 2>&1 &
pe2=$!
sleep 0.25
(cat "$T/dave" >"$fe1") >/dev/null 2>&1 &
we1=$!
(cat "$T/dave" >"$fe2") >/dev/null 2>&1 &
we2=$!
re1=0; wait "$pe1" || re1=$?
re2=0; wait "$pe2" || re2=$?
kill "$we1" "$we2" 2>/dev/null || true
wait "$we1" "$we2" 2>/dev/null || true
rm -f "$fe1" "$fe2"
if [ "$re1" -eq 0 ] && [ "$re2" -eq 0 ] && \
   env $CENV "$F" test --password-file "$T/dave" "$A3" >/dev/null 2>&1 && \
   env $CENV "$F" test --password-file "$T/dave" "$B3" >/dev/null 2>&1 && \
   grep -qx "$A3" "$D/fde-volumes" && grep -qx "$B3" "$D/fde-volumes"; then
	pass "opposite-order concurrent enroll: serialized cleanly and both volumes registered"
else
	fail "opposite-order concurrent enroll failed (re1=$re1 re2=$re2)"
fi

# Concurrent password changes: serialized globally so older bag never overwrites newer bag.
hold_ready="$D/hold.ready"; hold_go="$D/hold.go"
(
	exec 9>"$D/state/lock-$UA2"
	flock -x 9
	: >"$hold_ready"
	while [ ! -e "$hold_go" ]; do sleep 0.02; done
) &
hold_pid=$!
w=0; while [ ! -e "$hold_ready" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
timeout 10 env $CENV "$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" "$A2" >"$D/chg1.out" 2>&1 &
pc1=$!
wait_locked "$D/state/lock-bag-global" || fail "conc: pc1 did not acquire lock-bag-global"
timeout 10 env $CENV "$F" change-password --user alice --old-file "$T/alice.2" --new-file "$T/alice.3" "$B2" >"$D/chg2.out" 2>&1 &
pc2=$!
sleep 0.25
: >"$hold_go"
wait "$hold_pid" || true
rc1=0; wait "$pc1" || rc1=$?
rc2=0; wait "$pc2" || rc2=$?
bagA=$(bag64_of "$A2" alice)
bagB=$(bag64_of "$B2" alice)
rm -f "$D/mac"/live-* "$D/mac"/unlocked-*
openA3=0; env $CENV "$F" test --password-file "$T/alice.3" "$A2" >/dev/null 2>&1 || openA3=$?
openA2=0; env $CENV "$F" test --password-file "$T/alice.2" "$A2" >/dev/null 2>&1 || openA2=$?
rm -f "$D/mac"/live-* "$D/mac"/unlocked-*
openB3=0; env $CENV "$F" test --password-file "$T/alice.3" "$B2" >/dev/null 2>&1 || openB3=$?
openB2=0; env $CENV "$F" test --password-file "$T/alice.2" "$B2" >/dev/null 2>&1 || openB2=$?
if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ] && [ -n "$bagA" ] && [ "$bagA" = "$bagB" ] && \
   [ "$openA3" -eq 0 ] && [ "$openB3" -eq 0 ] && [ "$openA2" -ne 0 ] && [ "$openB2" -ne 0 ]; then
	pass "concurrent password changes: serialized cleanly; identical newer bag (alice.3) on both volumes after independent reboots"
else
	fail "concurrent password changes failed (rc1=$rc1 rc2=$rc2 openA3=$openA3 openB3=$openB3)"
fi

# reset-password beside another owner command (add-user and change-password) + global bag lock timeout.
D6="$T/reset-race"
mkdir -p "$D6/mac" "$D6/state"
A6="$D6/a6.img"; B6="$D6/b6.img"
mk "$A6"; mk "$B6"
UA6=$($CS0 luksUUID "$A6")
RENV="AURORA_SEP_FDE_MOCK=$D6/mac AURORA_SEP_FDE_STATE_DIR=$D6/state AURORA_SEP_FDE_VOLUMES=$D6/fde-volumes"
: >"$D6/fde-volumes"
env $RENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A6" >/dev/null 2>&1 || fail "rst: enroll alice A6"
env $RENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B6" >/dev/null 2>&1 || fail "rst: enroll alice B6"
env $RENV "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$A6" >/dev/null 2>&1 || fail "rst: add bob A6"
env $RENV "$F" add-user --user carol --auth-user alice --auth-password-file "$T/alice" --password-file "$T/carol" "$A6" >/dev/null 2>&1 || fail "rst: add carol A6"

# 5a. reset-password carol beside add-user dave on same volume (fails on unmodified main, serialized cleanly here).
fr1="$D6/fifo-r1"; mkfifo "$fr1"
timeout 10 env $RENV "$F" reset-password --user carol --auth-user alice --auth-password-file "$T/alice" --new-file "$fr1" "$A6" >"$D6/r1.out" 2>&1 &
pr1=$!
wait_locked "$D6/state/lock-$UA6" || fail "rst: reset-password did not lock A6"
timeout 10 env $RENV "$F" add-user --user dave --auth-user bob --auth-password-file "$T/bob" --password-file "$T/dave" "$A6" >"$D6/r2.out" 2>&1 &
pr2=$!
sleep 0.2
(cat "$T/carol.2" >"$fr1") >/dev/null 2>&1 &
wr1=$!
rr1=0; wait "$pr1" || rr1=$?
rr2=0; wait "$pr2" || rr2=$?
wait "$wr1" || true
rm -f "$fr1"
if [ "$rr1" -eq 0 ] && [ "$rr2" -eq 0 ] && \
   env $RENV "$F" test --password-file "$T/carol.2" "$A6" >/dev/null 2>&1 && \
   env $RENV "$F" test --password-file "$T/dave" "$A6" >/dev/null 2>&1; then
	pass "reset-password beside add-user: serialized cleanly and both carol.2 and dave unlock"
else
	fail "reset-password beside add-user failed (rr1=$rr1 rr2=$rr2)"
fi

# 5b. reset-password carol on A6 beside change-password alice across {A6, B6}.
fr2="$D6/fifo-r2"; mkfifo "$fr2"
timeout 10 env $RENV "$F" reset-password --user carol --auth-user bob --auth-password-file "$T/bob" --new-file "$fr2" "$A6" >"$D6/rc1.out" 2>&1 &
prc1=$!
wait_locked "$D6/state/lock-$UA6" || fail "rst2: reset-password did not lock A6"
timeout 10 env $RENV "$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" >"$D6/rc2.out" 2>&1 &
prc2=$!
sleep 0.2
(cat "$T/carol.3" >"$fr2") >/dev/null 2>&1 &
wr2=$!
rrc1=0; wait "$prc1" || rrc1=$?
rrc2=0; wait "$prc2" || rrc2=$?
wait "$wr2" || true
rm -f "$fr2"
rm -f "$D6/mac"/live-* "$D6/mac"/unlocked-*
if [ "$rrc1" -eq 0 ] && [ "$rrc2" -eq 0 ] && \
   env $RENV "$F" test --password-file "$T/carol.3" "$A6" >/dev/null 2>&1 && \
   env $RENV "$F" test --password-file "$T/alice.2" "$A6" >/dev/null 2>&1 && \
   env $RENV "$F" test --password-file "$T/alice.2" "$B6" >/dev/null 2>&1; then
	pass "reset-password beside change-password: serialized cleanly across both volumes"
else
	fail "reset-password beside change-password failed (rrc1=$rrc1 rrc2=$rrc2)"
fi

# 5c. reset-password respects lock-bag-global (bounded timeout while held, old password untouched, succeeds after release).
rl_ready="$D6/rl.ready"; rl_go="$D6/rl.go"
(
	exec 9>"$D6/state/lock-bag-global"
	flock -x 9
	: >"$rl_ready"
	while [ ! -e "$rl_go" ]; do sleep 0.02; done
) &
rl_pid=$!
w=0; while [ ! -e "$rl_ready" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
r_rst=0
timeout 4 env $RENV AURORA_SEP_FDE_LOCK_TIMEOUT_MS=250 \
	"$F" reset-password --user carol --auth-user alice --auth-password-file "$T/alice.2" \
	--new-file "$T/carol" "$A6" >"$D6/rst-to.out" 2>&1 || r_rst=$?
: >"$rl_go"
wait "$rl_pid" || true
carol3_still=0; env $RENV "$F" test --password-file "$T/carol.3" "$A6" >/dev/null 2>&1 && carol3_still=1
r_rst2=0
env $RENV "$F" reset-password --user carol --auth-user alice --auth-password-file "$T/alice.2" \
	--new-file "$T/carol" "$A6" >"$D6/rst-ok.out" 2>&1 || r_rst2=$?
carol1_now=0; env $RENV "$F" test --password-file "$T/carol" "$A6" >/dev/null 2>&1 && carol1_now=1
if [ "$r_rst" -ne 0 ] && [ "$r_rst" -ne 124 ] && grep -qi 'timed out' "$D6/rst-to.out" && \
   [ "$carol3_still" -eq 1 ] && [ "$r_rst2" -eq 0 ] && [ "$carol1_now" -eq 1 ]; then
	pass "reset-password global bag lock: bounded timeout leaves old password intact and succeeds after release"
else
	fail "reset-password global bag lock failed (r_rst=$r_rst carol3_still=$carol3_still r_rst2=$r_rst2 carol1_now=$carol1_now)"
fi

# ---- 6. User-visible PAM timeout, consistency, SIGKILL recovery, propagation failure, first-use missing state dir ----
D4="$T/to-test"
mkdir -p "$D4/mac" "$D4/state"
A4="$D4/vol-a4.img"; B4="$D4/vol-b4.img"
mk "$A4"; mk "$B4"
UA4=$($CS0 luksUUID "$A4"); UB4=$($CS0 luksUUID "$B4")
TENV="AURORA_SEP_FDE_MOCK=$D4/mac AURORA_SEP_FDE_STATE_DIR=$D4/state AURORA_SEP_FDE_VOLUMES=$D4/fde-volumes"
: >"$D4/fde-volumes"
env $TENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A4" >/dev/null 2>&1 || fail "to: enroll A4"
env $TENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B4" >/dev/null 2>&1 || fail "to: enroll B4"
printf 'password required pam_permit.so\npassword required %s/pam_aurora_sep_fde.so prompt helper=%s\n' "$H" "$F" >"$T/pam.d/aurora-req"

bagA4_before=$(bag64_of "$A4" alice)
bagB4_before=$(bag64_of "$B4" alice)
slotsA4_before=$(active_slots "$A4")
slotsB4_before=$(active_slots "$B4")

fto="$D4/fifo-stall"
mkfifo "$fto"
env $TENV "$F" add-user --user dave --auth-user alice --auth-password-file "$T/alice" --password-file "$fto" "$A4" >"$D4/stall.out" 2>&1 &
pstall=$!
wait_locked "$D4/state/lock-$UA4" || fail "to: stall holder did not lock A4"

# 6a. PAM optional stack (distro default): fails promptly with clear timeout message.
rpam_opt=0
timeout 4 env $TENV AURORA_SEP_FDE_LOCK_TIMEOUT_MS=300 "$B/pam-drive" "$T/pam.d" aurora-test alice "$T/alice" "$T/alice.2" >"$D4/pam-opt.out" 2>&1 || rpam_opt=$?
if [ "$rpam_opt" -ne 124 ] && grep -q 'could not be changed' "$D4/pam-opt.out" && \
   grep -qi 'timed out' "$D4/pam-opt.out" && grep -q 'old password' "$D4/pam-opt.out"; then
	pass "PAM timeout (optional stack): returns within limit with clear timeout and old-password message"
else
	cat "$D4/pam-opt.out" >&2 || true
	fail "PAM timeout (optional stack) failed (rpam_opt=$rpam_opt)"
fi

# 6b. PAM required stack: proves pam_sm_chauthtok returns non-success PAM_AUTHTOK_ERR (never reports success).
rpam_req=0
timeout 4 env $TENV AURORA_SEP_FDE_LOCK_TIMEOUT_MS=300 "$B/pam-drive" "$T/pam.d" aurora-req alice "$T/alice" "$T/alice.2" >"$D4/pam-req.out" 2>&1 || rpam_req=$?
if [ "$rpam_req" -ne 0 ] && [ "$rpam_req" -ne 124 ] && grep -qi 'timed out' "$D4/pam-req.out" && \
   ! grep -q 'pam_chauthtok: Success' "$D4/pam-req.out"; then
	pass "PAM timeout (required stack): returns non-zero PAM_AUTHTOK_ERR and never reports success"
else
	cat "$D4/pam-req.out" >&2 || true
	fail "PAM timeout (required stack) failed (rpam_req=$rpam_req)"
fi

# 6c. Direct passwd-hook timeout: exits non-zero, clear message, never prints changed.
rto=0
timeout 4 env $TENV AURORA_SEP_FDE_LOCK_TIMEOUT_MS=300 sh -c 'printf "%s\0%s\0" "alice-pw-1" "alice-pw-2" | "$1" passwd-hook --user alice' sh "$F" >"$D4/hook-to.out" 2>&1 || rto=$?
if [ "$rto" -ne 0 ] && [ "$rto" -ne 124 ] && grep -qi 'timed out' "$D4/hook-to.out" && \
   ! grep -q 'disk password of alice changed' "$D4/hook-to.out"; then
	pass "passwd-hook timeout: exits non-zero within limit with clear timeout diagnostic"
else
	cat "$D4/hook-to.out" >&2 || true
	fail "passwd-hook timeout failed (rto=$rto)"
fi

# 6d. SIGKILL holder -> stale lock files on disk do NOT block waiting or subsequent commands;
#     old password, slots, and wrapped bag remain completely consistent across both volumes after reboots.
fnext="$D4/fifo-after-kill"
mkfifo "$fnext"
timeout 8 env $TENV "$F" add-user --user dave --auth-user alice --auth-password-file "$T/alice" --password-file "$fnext" "$B4" >"$D4/after-kill.out" 2>&1 &
pwait=$!
sleep 0.15
kill -9 "$pstall" 2>/dev/null || true
wait "$pstall" 2>/dev/null || true
(cat "$T/dave" >"$fnext") >/dev/null 2>&1 &
wnext=$!
rwait=0; wait "$pwait" || rwait=$?
kill "$wnext" 2>/dev/null || true
wait "$wnext" 2>/dev/null || true
rm -f "$fto" "$fnext"

bagA4_after=$(bag64_of "$A4" alice)
bagB4_after=$(bag64_of "$B4" alice)
slotsA4_after=$(active_slots "$A4")
slotsB4_after=$(active_slots "$B4")
rm -f "$D4/mac"/live-* "$D4/mac"/unlocked-*
oldA=0; env $TENV "$F" test --password-file "$T/alice" "$A4" >/dev/null 2>&1 || oldA=$?
newA=0; env $TENV "$F" test --password-file "$T/alice.2" "$A4" >/dev/null 2>&1 || newA=$?
rm -f "$D4/mac"/live-* "$D4/mac"/unlocked-*
oldB=0; env $TENV "$F" test --password-file "$T/alice" "$B4" >/dev/null 2>&1 || oldB=$?
newB=0; env $TENV "$F" test --password-file "$T/alice.2" "$B4" >/dev/null 2>&1 || newB=$?
if [ "$rwait" -eq 0 ] && [ "$oldA" -eq 0 ] && [ "$oldB" -eq 0 ] && [ "$newA" -ne 0 ] && [ "$newB" -ne 0 ] && \
   [ "$bagA4_after" = "$bagA4_before" ] && [ "$bagB4_after" = "$bagB4_before" ] && \
   [ "$slotsA4_after" -eq "$slotsA4_before" ] && [ "$slotsB4_after" -eq $((slotsB4_before + 1)) ] && \
   env $TENV "$F" test --password-file "$T/dave" "$B4" >/dev/null 2>&1 && \
   [ -f "$D4/state/lock-bag-global" ] && [ -f "$D4/state/lock-$UA4" ]; then
	pass "PAM timeout consistency & SIGKILL recovery: old password, slots, and bag intact after reboots and leftover lock files do not block"
else
	fail "PAM timeout consistency / SIGKILL failed (rwait=$rwait oldA=$oldA oldB=$oldB newA=$newA newB=$newB)"
fi

# 6e. Never report success when bag_propagate fails on another locked volume during add-user.
env $TENV "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$B4" >/dev/null 2>&1 || fail "prop-fail: add bob B4"
pf_r="$D4/pf.ready"; pf_g="$D4/pf.go"
(
	exec 9>"$D4/state/lock-$UB4"
	flock -x 9
	: >"$pf_r"
	while [ ! -e "$pf_g" ]; do sleep 0.02; done
) &
pf_pid=$!
w=0; while [ ! -e "$pf_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
r_pf=0
timeout 4 env $TENV AURORA_SEP_FDE_LOCK_TIMEOUT_MS=250 \
	"$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$A4" >"$D4/pf.out" 2>&1 || r_pf=$?
: >"$pf_g"
wait "$pf_pid" || true
# 6e. Never report success when bag_propagate fails on another locked volume during add-user,
#     do not falsely print "adding failed", still register the local volume, and sync recovers cleanly.
if [ "$r_pf" -eq 4 ] && grep -q 'sync --user bob' "$D4/pf.out" && \
   ! grep -q '^added bob:' "$D4/pf.out" && ! grep -q 'adding bob failed' "$D4/pf.out"; then
	pass "add-user propagation timeout: returns FDE_EXIT_PARTIAL (4) with sync hint and no misleading failure/success text"
else
	cat "$D4/pf.out" >&2 || true
	fail "add-user propagation timeout failed (r_pf=$r_pf)"
fi

# 6f. Opposite-order SIGKILL: killing blocked waiter P2 leaves B5 untouched and P1 finishes cleanly.
D5="$T/sigkill-opp"
mkdir -p "$D5/mac" "$D5/state"
A5="$D5/vol-a5.img"; B5="$D5/vol-b5.img"
mk "$A5"; mk "$B5"
UA5=$($CS0 luksUUID "$A5")
KENV="AURORA_SEP_FDE_MOCK=$D5/mac AURORA_SEP_FDE_STATE_DIR=$D5/state AURORA_SEP_FDE_VOLUMES=$D5/fde-volumes"
: >"$D5/fde-volumes"
env $KENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A5" >/dev/null 2>&1 || fail "opp-kill: enroll alice A5"
env $KENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B5" >/dev/null 2>&1 || fail "opp-kill: enroll alice B5"
env $KENV "$F" add-user --user eve --auth-user alice --auth-password-file "$T/alice" --password-file "$T/eve" "$A5" >/dev/null 2>&1 || fail "opp-kill: add eve A5"
env $KENV "$F" add-user --user eve --auth-user alice --auth-password-file "$T/alice" --password-file "$T/eve" "$B5" >/dev/null 2>&1 || fail "opp-kill: add eve B5"

fk1="$D5/fifo-k1"
mkfifo "$fk1"
timeout 8 env $KENV "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$fk1" "$A5" >"$D5/k1.out" 2>&1 &
pk1=$!
wait_locked "$D5/state/lock-$UA5" || fail "opp-kill: p1 did not lock A5"
timeout 8 env $KENV "$F" add-user --user carol --auth-user eve --auth-password-file "$T/eve" --password-file "$T/carol" "$B5" >"$D5/k2.out" 2>&1 &
pk2=$!
sleep 0.3
kill -9 "$pk2" 2>/dev/null || true
wait "$pk2" 2>/dev/null || true
(cat "$T/bob" >"$fk1") >/dev/null 2>&1 &
wk1=$!
rk1=0; wait "$pk1" || rk1=$?
kill "$wk1" 2>/dev/null || true
wait "$wk1" 2>/dev/null || true
rm -f "$fk1"
carol_on_b5=0; env $KENV "$F" test --password-file "$T/carol" "$B5" >/dev/null 2>&1 && carol_on_b5=1
if [ "$rk1" -eq 0 ] && [ "$carol_on_b5" -eq 0 ] && \
   env $KENV "$F" test --password-file "$T/bob" "$A5" >/dev/null 2>&1; then
	pass "SIGKILL opposite-order waiter: leaves B5 untouched and P1 finishes cleanly"
else
	fail "SIGKILL opposite-order waiter failed (rk1=$rk1 carol_on_b5=$carol_on_b5)"
fi

# 6g. First use works when state directory does not exist (creates nested dir 0700 and lock files 0600).
D7="$T/first-use"
mkdir -p "$D7/mac"
NEW_STATE="$D7/nonexistent/nested/state"
V7="$D7/v7.img"; mk "$V7"; U7=$($CS0 luksUUID "$V7")
FENV="AURORA_SEP_FDE_MOCK=$D7/mac AURORA_SEP_FDE_STATE_DIR=$NEW_STATE AURORA_SEP_FDE_VOLUMES=$D7/fde-volumes"
: >"$D7/fde-volumes"
r_f1=0; env $FENV "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V7" >"$D7/f1.out" 2>&1 || r_f1=$?
r_f2=0; env $FENV "$CE" --remove "$V7" >"$D7/f2.out" 2>&1 || r_f2=$?
dmode=$(stat -c %a "$NEW_STATE" 2>/dev/null || echo missing)
lmode=$(stat -c %a "$NEW_STATE/lock-$U7" 2>/dev/null || echo missing)
if [ "$r_f1" -eq 0 ] && [ "$r_f2" -eq 0 ] && [ "$dmode" = "700" ] && [ "$lmode" = "600" ]; then
	pass "first use with nonexistent state dir: auto-creates dir (0700) and lock files (0600) for both tools"
else
	fail "first use with nonexistent state dir failed (r_f1=$r_f1 r_f2=$r_f2 dmode=$dmode lmode=$lmode)"
fi

# ---- 7. Review fixes: registration on propagation timeout, pre-change multi-volume lock & limit, partial-write honesty ----

# 7a. Failed propagation during add-user AND enroll on unregistered volumes still registers them,
#     avoids "enrolment failed"/"adding failed", exits 4, and sync brings all volumes to the same bag.
D8="$T/prop-reg"
mkdir -p "$D8/mac" "$D8/state"
A8="$D8/a8.img"; A8e="$D8/a8e.img"; B8="$D8/b8.img"
mk "$A8"; mk "$A8e"; mk "$B8"
UB8=$($CS0 luksUUID "$B8")
E8="AURORA_SEP_FDE_MOCK=$D8/mac AURORA_SEP_FDE_STATE_DIR=$D8/state AURORA_SEP_FDE_VOLUMES=$D8/fde-volumes"
: >"$D8/fde-volumes"
env $E8 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B8" >/dev/null 2>&1 || fail "7a: enroll alice B8"
env $E8 "$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$B8" >/dev/null 2>&1 || fail "7a: add bob B8"
env $E8 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A8" >/dev/null 2>&1 || fail "7a: enroll alice A8"
# Remove A8 from volumes file to prove add-user registers it when propagation fails; A8e is brand-new unregistered.
grep -vx "$A8" "$D8/fde-volumes" >"$D8/vols.tmp" && mv "$D8/vols.tmp" "$D8/fde-volumes"

h8_r="$D8/h8.ready"; h8_g="$D8/h8.go"
(
	exec 9>"$D8/state/lock-$UB8"
	flock -x 9
	: >"$h8_r"
	while [ ! -e "$h8_g" ]; do sleep 0.02; done
) &
h8_pid=$!
w=0; while [ ! -e "$h8_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
r_8a=0
timeout 4 env $E8 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 \
	"$F" add-user --user bob --auth-user alice --auth-password-file "$T/alice" --password-file "$T/bob" "$A8" >"$D8/8a.out" 2>&1 || r_8a=$?
r_8e=0
timeout 4 env $E8 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 \
	"$F" enroll --user bob --unlock-key-file "$T/pass" --password-file "$T/bob" "$A8e" >"$D8/8e.out" 2>&1 || r_8e=$?
: >"$h8_g"
wait "$h8_pid" || true

a8_reg=0; grep -qx "$A8" "$D8/fde-volumes" && a8_reg=1
a8e_reg=0; grep -qx "$A8e" "$D8/fde-volumes" && a8e_reg=1
r_8s=0; env $E8 "$F" sync --user bob >"$D8/8s.out" 2>&1 || r_8s=$?
bag_a8=$(bag64_of "$A8" bob)
bag_a8e=$(bag64_of "$A8e" bob)
bag_b8=$(bag64_of "$B8" bob)
rm -f "$D8/mac"/live-* "$D8/mac"/unlocked-*
o_a8=0; env $E8 "$F" test --password-file "$T/bob" "$A8" >/dev/null 2>&1 || o_a8=$?
o_a8e=0; env $E8 "$F" test --password-file "$T/bob" "$A8e" >/dev/null 2>&1 || o_a8e=$?
o_b8=0; env $E8 "$F" test --password-file "$T/bob" "$B8" >/dev/null 2>&1 || o_b8=$?
if [ "$r_8a" -eq 4 ] && [ "$r_8e" -eq 4 ] && [ "$a8_reg" -eq 1 ] && [ "$a8e_reg" -eq 1 ] && \
   grep -q 'sync --user bob' "$D8/8a.out" && ! grep -q 'adding bob failed' "$D8/8a.out" && \
   grep -q 'sync --user bob' "$D8/8e.out" && ! grep -q 'enrolment failed' "$D8/8e.out" && \
   [ "$r_8s" -eq 0 ] && [ -n "$bag_a8" ] && [ "$bag_a8" = "$bag_b8" ] && [ "$bag_a8e" = "$bag_b8" ] && \
   [ "$o_a8" -eq 0 ] && [ "$o_a8e" -eq 0 ] && [ "$o_b8" -eq 0 ]; then
	pass "failed propagation registers local volume (add-user and enroll) without false failure text and sync converges all bags"
else
	cat "$D8/8a.out" "$D8/8e.out" "$D8/8s.out" >&2 || true
	fail "failed propagation registration/sync failed (r_8a=$r_8a r_8e=$r_8e reg=$a8_reg/$a8e_reg sync=$r_8s open=$o_a8/$o_a8e/$o_b8)"
fi

# 7b. Password change locks all target volumes BEFORE fde_bag_change():
#     with two volumes (UUID A < UUID B) and B held, neither volume nor the enclave changes
#     (checked both through live enclave mock and after simulated reboot), and PAM text is accurate.
D9="$T/prelock-chg"
mkdir -p "$D9/mac" "$D9/state"
A9="$D9/a9.img"; B9="$D9/b9.img"
mk "$A9"; mk "$B9"
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000000901 "$A9" >/dev/null 2>&1
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000000902 "$B9" >/dev/null 2>&1
UB9=$($CS0 luksUUID "$B9")
E9="AURORA_SEP_FDE_MOCK=$D9/mac AURORA_SEP_FDE_STATE_DIR=$D9/state AURORA_SEP_FDE_VOLUMES=$D9/fde-volumes"
: >"$D9/fde-volumes"
env $E9 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A9" >/dev/null 2>&1 || fail "7b: enroll A9"
env $E9 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B9" >/dev/null 2>&1 || fail "7b: enroll B9"
bagA9_pre=$(bag64_of "$A9" alice)
bagB9_pre=$(bag64_of "$B9" alice)

h9_r="$D9/h9.ready"; h9_g="$D9/h9.go"
(
	exec 9>"$D9/state/lock-$UB9"
	flock -x 9
	: >"$h9_r"
	while [ ! -e "$h9_g" ]; do sleep 0.02; done
) &
h9_pid=$!
w=0; while [ ! -e "$h9_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done

r_9c=0; timeout 4 env $E9 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 \
	"$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" >"$D9/9c.out" 2>&1 || r_9c=$?
r_9h=0; timeout 4 env $E9 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 \
	sh -c 'printf "%s\0%s\0" "alice-pw-1" "alice-pw-2" | "$1" passwd-hook --user alice' sh "$F" >"$D9/9h.out" 2>&1 || r_9h=$?
r_9p=0; timeout 4 env $E9 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=200 \
	"$B/pam-drive" "$T/pam.d" aurora-req alice "$T/alice" "$T/alice.2" >"$D9/9p.out" 2>&1 || r_9p=$?
: >"$h9_g"
wait "$h9_pid" || true

bagA9_post=$(bag64_of "$A9" alice)
bagB9_post=$(bag64_of "$B9" alice)
# Check live enclave mock BEFORE reboot
live_oA=0; env $E9 "$F" test --password-file "$T/alice" "$A9" >/dev/null 2>&1 || live_oA=$?
live_oB=0; env $E9 "$F" test --password-file "$T/alice" "$B9" >/dev/null 2>&1 || live_oB=$?
live_nA=0; env $E9 "$F" test --password-file "$T/alice.2" "$A9" >/dev/null 2>&1 || live_nA=$?
live_nB=0; env $E9 "$F" test --password-file "$T/alice.2" "$B9" >/dev/null 2>&1 || live_nB=$?
# Check after simulated reboot
rm -f "$D9/mac"/live-* "$D9/mac"/unlocked-*
reb_oA=0; env $E9 "$F" test --password-file "$T/alice" "$A9" >/dev/null 2>&1 || reb_oA=$?
reb_oB=0; env $E9 "$F" test --password-file "$T/alice" "$B9" >/dev/null 2>&1 || reb_oB=$?
reb_nA=0; env $E9 "$F" test --password-file "$T/alice.2" "$A9" >/dev/null 2>&1 || reb_nA=$?
reb_nB=0; env $E9 "$F" test --password-file "$T/alice.2" "$B9" >/dev/null 2>&1 || reb_nB=$?
if [ "$r_9c" -eq 3 ] && [ "$r_9h" -eq 3 ] && [ "$r_9p" -ne 0 ] && \
   grep -qi 'timed out' "$D9/9p.out" && grep -q 'old password' "$D9/9p.out" && \
   [ "$bagA9_pre" = "$bagA9_post" ] && [ "$bagB9_pre" = "$bagB9_post" ] && \
   [ "$live_oA" -eq 0 ] && [ "$live_oB" -eq 0 ] && [ "$live_nA" -ne 0 ] && [ "$live_nB" -ne 0 ] && \
   [ "$reb_oA" -eq 0 ] && [ "$reb_oB" -eq 0 ] && [ "$reb_nA" -ne 0 ] && [ "$reb_nB" -ne 0 ]; then
	pass "pre-change volume locking: held second volume times out (exit 3) with zero changes to enclave or tokens (live and post-reboot)"
else
	cat "$D9/9c.out" "$D9/9h.out" "$D9/9p.out" >&2 || true
	fail "pre-change volume locking failed (rc=$r_9c/$r_9h/$r_9p live=$live_oA/$live_oB/$live_nA/$live_nB reb=$reb_oA/$reb_oB/$reb_nA/$reb_nB)"
fi

# 7c. Single shared deadline across global bag lock + volume lock AND refusal when > FDE_HELD_LOCKS_MAX (17 volumes).
hb_r="$D9/hb.ready"
(
	exec 8>"$D9/state/lock-bag-global"
	exec 9>"$D9/state/lock-$UB9"
	flock -x 8
	flock -x 9
	: >"$hb_r"
	sleep 0.18
	exec 8>&-
	sleep 0.6
) &
hb_pid=$!
w=0; while [ ! -e "$hb_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
t0_ms=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
r_dl=0; env $E9 AURORA_SEP_FDE_LOCK_TIMEOUT_MS=300 \
	"$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" >"$D9/dl.out" 2>&1 || r_dl=$?
t1_ms=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
kill "$hb_pid" 2>/dev/null || true
wait "$hb_pid" 2>/dev/null || true
dt_ms=$((t1_ms - t0_ms))
if [ "$r_dl" -eq 3 ] && [ "$dt_ms" -lt 540 ]; then
	pass "change-password single deadline: bag lock + volume lock share one timeout (${dt_ms}ms < 540ms)"
else
	fail "change-password single deadline failed (r_dl=$r_dl dt_ms=$dt_ms)"
fi

# > FDE_HELD_LOCKS_MAX (17 distinct LUKS2 volumes carrying alice's token): refuse BEFORE changing enclave or any token.
D10="$T/max-vols"
mkdir -p "$D10/mac" "$D10/state"
E10="AURORA_SEP_FDE_MOCK=$D10/mac AURORA_SEP_FDE_STATE_DIR=$D10/state AURORA_SEP_FDE_VOLUMES=$D10/fde-volumes"
: >"$D10/fde-volumes"
V10_1="$D10/v01.img"
mk "$V10_1"
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000001001 "$V10_1" >/dev/null 2>&1
env $E10 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$V10_1" >/dev/null 2>&1 || fail "7c: enroll v01"
i=2
while [ "$i" -le 17 ]; do
	vi=$(printf '%s/v%02d.img' "$D10" "$i")
	cp --sparse=always "$V10_1" "$vi"
	$CS0 luksUUID --uuid "$(printf '00000000-0000-4000-8000-0000000010%02d' "$i")" "$vi" >/dev/null 2>&1
	printf '%s\n' "$vi" >>"$D10/fde-volumes"
	i=$((i + 1))
done
bag10_pre=$(bag64_of "$V10_1" alice)
r_10=0; env $E10 "$F" change-password --user alice --old-file "$T/alice" --new-file "$T/alice.2" >"$D10/10.out" 2>&1 || r_10=$?
bag10_post=$(bag64_of "$V10_1" alice)
live10_old=0; env $E10 "$F" test --password-file "$T/alice" "$V10_1" >/dev/null 2>&1 || live10_old=$?
live10_new=0; env $E10 "$F" test --password-file "$T/alice.2" "$V10_1" >/dev/null 2>&1 || live10_new=$?
rm -f "$D10/mac"/live-* "$D10/mac"/unlocked-*
reb10_old=0; env $E10 "$F" test --password-file "$T/alice" "$V10_1" >/dev/null 2>&1 || reb10_old=$?
reb10_new=0; env $E10 "$F" test --password-file "$T/alice.2" "$V10_1" >/dev/null 2>&1 || reb10_new=$?
if [ "$r_10" -eq 1 ] && grep -q 'limit 16' "$D10/10.out" && [ "$bag10_pre" = "$bag10_post" ] && \
   [ "$live10_old" -eq 0 ] && [ "$live10_new" -ne 0 ] && [ "$reb10_old" -eq 0 ] && [ "$reb10_new" -ne 0 ]; then
	pass "exceeding FDE_HELD_LOCKS_MAX (17 volumes): refused before mutating enclave or any volume"
else
	cat "$D10/10.out" >&2 || true
	fail "exceeding FDE_HELD_LOCKS_MAX check failed (r_10=$r_10 live=$live10_old/$live10_new reb=$reb10_old/$reb10_new)"
fi

# 7d. Real partial write after fde_bag_change() (read-only second volume 0400):
#     helper exits 4 (FDE_EXIT_PARTIAL), PAM/passwd-hook/change-password report incomplete + sync command
#     (never claiming old password still works everywhere), and sync finishes updating B.
D11="$T/partial-write"
mkdir -p "$D11/mac" "$D11/state"
A11="$D11/a11.img"; B11="$D11/b11.img"
mk "$A11"; mk "$B11"
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000001101 "$A11" >/dev/null 2>&1
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000001102 "$B11" >/dev/null 2>&1
E11="AURORA_SEP_FDE_MOCK=$D11/mac AURORA_SEP_FDE_STATE_DIR=$D11/state AURORA_SEP_FDE_VOLUMES=$D11/fde-volumes"
: >"$D11/fde-volumes"
env $E11 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A11" >/dev/null 2>&1 || fail "7d: enroll A11"
env $E11 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B11" >/dev/null 2>&1 || fail "7d: enroll B11"
chmod 0400 "$B11"
r_11p=0; env $E11 $NOWRITE "$B/pam-drive" "$T/pam.d" aurora-req alice "$T/alice" "$T/alice.2" >"$D11/11p.out" 2>&1 || r_11p=$?
chmod 0600 "$B11"
r_11s=0; env $E11 "$F" sync --user alice >"$D11/11s.out" 2>&1 || r_11s=$?
rm -f "$D11/mac"/live-* "$D11/mac"/unlocked-*
o11_A2=0; env $E11 "$F" test --password-file "$T/alice.2" "$A11" >/dev/null 2>&1 || o11_A2=$?
o11_B2=0; env $E11 "$F" test --password-file "$T/alice.2" "$B11" >/dev/null 2>&1 || o11_B2=$?
o11_A1=0; env $E11 "$F" test --password-file "$T/alice" "$A11" >/dev/null 2>&1 || o11_A1=$?
if [ "$r_11p" -ne 0 ] && grep -qi 'incomplete' "$D11/11p.out" && \
   grep -q 'aurora-sep-fde sync --user alice' "$D11/11p.out" && \
   ! grep -q 'still opens with the old password' "$D11/11p.out" && \
   [ "$r_11s" -eq 0 ] && [ "$o11_A2" -eq 0 ] && [ "$o11_B2" -eq 0 ] && [ "$o11_A1" -ne 0 ]; then
	pass "PAM partial write after enclave change: reports incomplete + sync command (never claims old password applies everywhere) and sync recovers"
else
	cat "$D11/11p.out" "$D11/11s.out" >&2 || true
	fail "PAM partial write check failed (r_11p=$r_11p r_11s=$r_11s open=$o11_A2/$o11_B2/$o11_A1)"
fi

# Direct passwd-hook and change-password exit FDE_EXIT_PARTIAL (4) with honest incomplete + sync text.
chmod 0400 "$B11"
r_11h=0; env $E11 $NOWRITE sh -c 'printf "%s\0%s\0" "alice-pw-2" "alice-pw-3" | "$1" passwd-hook --user alice' sh "$F" >"$D11/11h.out" 2>&1 || r_11h=$?
chmod 0600 "$B11"
env $E11 "$F" sync --user alice >/dev/null 2>&1 || fail "7d: sync after hook"
chmod 0400 "$B11"
r_11c=0; env $E11 $NOWRITE "$F" change-password --user alice --old-file "$T/alice.3" --new-file "$T/alice" >"$D11/11c.out" 2>&1 || r_11c=$?
chmod 0600 "$B11"
if [ "$r_11h" -eq 4 ] && grep -qi 'incomplete' "$D11/11h.out" && grep -q 'aurora-sep-fde sync --user alice' "$D11/11h.out" && \
   ! grep -q 'was not changed' "$D11/11h.out" && \
   [ "$r_11c" -eq 4 ] && grep -qi 'incomplete' "$D11/11c.out" && grep -q 'aurora-sep-fde sync --user alice' "$D11/11c.out"; then
	pass "passwd-hook and change-password partial write: exit FDE_EXIT_PARTIAL (4) with incomplete status and sync command"
else
	cat "$D11/11h.out" "$D11/11c.out" >&2 || true
	fail "passwd-hook / change-password partial exit failed (r_11h=$r_11h r_11c=$r_11c)"
fi

# 7e. bag_propagate() counts fde_load() failure under lock as failed, while absent volumes stay skipped.
D12="$T/prop-load-fail"
mkdir -p "$D12/mac" "$D12/state"
A12="$D12/a12.img"; B12="$D12/b12.img"
mk "$A12"; mk "$B12"
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000001201 "$A12" >/dev/null 2>&1
$CS0 luksUUID --uuid 00000000-0000-4000-8000-000000001202 "$B12" >/dev/null 2>&1
UB12=$($CS0 luksUUID "$B12")
E12="AURORA_SEP_FDE_MOCK=$D12/mac AURORA_SEP_FDE_STATE_DIR=$D12/state AURORA_SEP_FDE_VOLUMES=$D12/fde-volumes"
: >"$D12/fde-volumes"
env $E12 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$A12" >/dev/null 2>&1 || fail "7e: enroll A12"
env $E12 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B12" >/dev/null 2>&1 || fail "7e: enroll B12"
printf '%s/absent-never-existed.img\n' "$D12" >>"$D12/fde-volumes"

# Absent volume in registry stays skipped cleanly (as on main).
r_12abs=0; env $E12 "$F" sync --user alice >"$D12/12abs.out" 2>&1 || r_12abs=$?
if [ "$r_12abs" -eq 0 ] && grep -q 'written to 2 volume(s)' "$D12/12abs.out"; then
	pass "bag_propagate absent volume: absent registry entry stays skipped cleanly"
else
	cat "$D12/12abs.out" >&2 || true
	fail "bag_propagate absent volume failed (r_12abs=$r_12abs)"
fi

# Probed volume whose fde_load() fails under lock must be counted as failed (not skipped silently).
h12_r="$D12/h12.ready"; h12_g="$D12/h12.go"
(
	exec 9>"$D12/state/lock-$UB12"
	flock -x 9
	: >"$h12_r"
	while [ ! -e "$h12_g" ]; do sleep 0.02; done
	chmod 0000 "$B12"
) &
h12_pid=$!
w=0; while [ ! -e "$h12_r" ] && [ "$w" -lt 100 ]; do sleep 0.02; w=$((w + 1)); done
env $E12 $NOREAD "$F" sync --user alice >"$D12/12fail.out" 2>&1 &
p12=$!
# Wait until sync has acquired lock-bag-global (so it already probed B12 and is waiting on lock-$UB12).
wait_locked "$D12/state/lock-bag-global" || fail "7e: sync did not acquire lock-bag-global"
sleep 0.15
: >"$h12_g"
wait "$h12_pid" || true
r_12fail=0; wait "$p12" || r_12fail=$?
chmod 0600 "$B12"
if [ "$r_12fail" -ne 0 ] && grep -q 'could not reload' "$D12/12fail.out"; then
	pass "bag_propagate fde_load failure under lock: counted as failed instead of silently skipped"
else
	cat "$D12/12fail.out" >&2 || true
	fail "bag_propagate fde_load failure under lock failed (r_12fail=$r_12fail)"
fi

# A lock directory that can't be written (as under a policy that doesn't allow
# it): a user without an encrypted volume is not affected, and the others are
# not told that their password was wrong.
D13="$T/nolock"; mkdir -p "$D13/mac" "$D13/state"; : >"$D13/fde-volumes"
B13="$D13/b.img"
E13="AURORA_SEP_FDE_MOCK=$D13/mac AURORA_SEP_FDE_STATE_DIR=$D13/state AURORA_SEP_FDE_VOLUMES=$D13/fde-volumes"
mk "$B13"
env $E13 "$F" enroll --user alice --unlock-key-file "$T/pass" --password-file "$T/alice" "$B13" >/dev/null 2>&1 ||
	fail "nolock: enroll"
rm -f "$D13"/state/lock-*
chmod 0500 "$D13/state"
r_13n=0; env $E13 $NOWRITE sh -c 'printf "%s\0%s\0" "bob-pw-1" "bob-pw-2" | "$1" passwd-hook --user bob' sh "$F" >"$D13/none.out" 2>&1 || r_13n=$?
r_13v=0; env $E13 $NOWRITE sh -c 'printf "%s\0%s\0" "alice-pw-1" "alice-pw-2" | "$1" passwd-hook --user alice' sh "$F" >"$D13/vol.out" 2>&1 || r_13v=$?
chmod 0700 "$D13/state"
if [ "$r_13n" -eq 0 ] && [ ! -s "$D13/none.out" ]; then
	pass "lock directory not writable: a user without an encrypted volume is not affected"
else
	cat "$D13/none.out" >&2
	fail "lock directory not writable: user without a volume (r=$r_13n)"
fi
if [ "$r_13v" -eq 1 ] && grep -q 'cannot open the lock file .*Permission denied' "$D13/vol.out" &&
   grep -q 'was not changed (could not open the lock file)' "$D13/vol.out" &&
   ! grep -q 'wrong password' "$D13/vol.out"; then
	pass "lock directory not writable: the real cause is reported, not a wrong password"
else
	cat "$D13/vol.out" >&2
	fail "lock directory not writable: message (r=$r_13v)"
fi

echo "test-owners: $fails failure(s)"
[ "$fails" = 0 ]
