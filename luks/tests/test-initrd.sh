#!/bin/bash
# SPDX-License-Identifier: MIT
# Unprivileged checks for the dracut module and the mkinitcpio hook: run each
# against a fake system root with stubbed installer helpers and record what
# it would put in the image. The real image builds and VM boots are in
# tests/vm/. Usage: tests/test-initrd.sh
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
mkdir -p "$T/bin"
trap 'rm -rf "$T"' EXIT
fails=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
has() { grep -qxF -- "$2" "$1"; }

for f in "$here"/initrd/aurora-sep-initrd-load "$here"/initrd/aurora-sep-initrd-check; do
	if sh -n "$f"; then pass "sh -n $(basename "$f")"; else fail "sh -n $(basename "$f")"; fi
done
for f in "$here"/initrd/dracut/module-setup.sh "$here"/initrd/mkinitcpio/aurora-sep; do
	if bash -n "$f"; then pass "bash -n $(basename "$f")"; else fail "bash -n $(basename "$f")"; fi
done

# A fake root with the plugin and a key store; fake modinfo/cryptsetup.
mkroot() {
	local r=$1
	mkdir -p "$r/usr/lib64/cryptsetup" "$r/usr/lib/cryptsetup" "$r/var/lib" "$T/bin"
	: >"$r/usr/lib64/cryptsetup/libcryptsetup-token-aurora-sep.so"
	: >"$r/usr/lib/cryptsetup/libcryptsetup-token-aurora-sep.so"
	printf 'keybag' >"$r/var/lib/aurora-sep-keybag.bin"
	printf 'refkey' >"$r/var/lib/aurora-sep-refkey.bin"
	mkdir -p "$r/etc/aurora-sep"
	printf 'boot-chain = warn\n' >"$r/etc/aurora-sep/fde.conf"
}
cat >"$T/bin/modinfo" <<'EOF'
#!/bin/sh
# FAKE_PARMS lists apple_sep's parameters, one per line.
[ "${FAKE_PARMS+x}" ] || exit 1
printf '%s\n' "$FAKE_PARMS"
EOF
cat >"$T/bin/cryptsetup" <<'EOF'
#!/bin/sh
# luksDump of FAKE_TOKEN_DEV shows an aurora-sep token.
[ "$1" = luksDump ] || exit 1
# luksDump --dump-json-metadata of FAKE_PW_DEV shows a password-mode token.
if [ "$2" = --dump-json-metadata ]; then
	[ "$3" = "${FAKE_PW_DEV:-}" ] && echo '{"tokens":{"0":{"type":"aurora-sep","aurora_sep_mode":"password"}}}'
	exit 0
fi
echo "Tokens:"
if [ "$2" = "${FAKE_TOKEN_DEV:-}" ]; then echo "  0: aurora-sep"; else echo "  0: systemd-tpm2"; fi
EOF
chmod +x "$T/bin/modinfo" "$T/bin/cryptsetup"
PARMS_NEW=$(printf 'os_uuid_hi:OS identity\nkeystore_only:Attach for the key store only\n')
# A kernel without keystore_only. It still listed xart_writes, which
# aurora-silicon/linux#2591 later removed.
PARMS_OLD=$(printf 'os_uuid_hi:OS identity\nxart_writes:writes\n')
PARMS_BAGS=$(printf 'os_uuid_hi:OS identity\nkeystore_only:Initrd attach: 1 = trusted keys only, 2 = also per-user key bags for a password unlock\n')

# ---- dracut ----
dracut_run() { # <log> <check|install|installkernel> ; env: FAKE_PARMS, hostonly, FAKE_TOKEN_DEV
	local log=$1 fn=$2
	(
		PATH="$T/bin:$PATH"
		dracutsysrootdir=$T/root
		initdir=$T/initdir
		kernel=7.3.0-test
		systemdsystemunitdir=/usr/lib/systemd/system
		SYSTEMCTL=systemctl_stub
		AURORA_SEP_INITRD_DIR=$here/initrd
		declare -A host_fs_types=(["/dev/nvme0n1p5"]=crypto_LUKS ["/dev/nvme0n1p4"]=ext4)
		inst_library() { echo "lib $1" >>"$log"; }
		inst_simple() {
			echo "file ${2:-$1}" >>"$log"
			mkdir -p "$initdir$(dirname "${2:-$1}")"
			cp "$dracutsysrootdir$1" "$initdir${2:-$1}" 2>/dev/null || cp "$1" "$initdir${2:-$1}" 2>/dev/null || :
		}
		inst_script() { echo "script $2" >>"$log"; }
		inst_multiple() { echo "bin $*" >>"$log"; }
		instmods() { echo "mod $*${omit_drivers:+ (omit $omit_drivers)}" >>"$log"; }
		omit_drivers=' apple_sep '  # aurora-sep's dracut.conf.d
		dwarning() { echo "warn $*" >>"$log"; }
		require_binaries() { command -v "$@" >/dev/null; }
		for_each_host_dev_fs() {
			local d r=1
			for d in "${!host_fs_types[@]}"; do "$1" "$d" "${host_fs_types[$d]}" && r=0; done
			return $r
		}
		systemctl_stub() { echo "systemctl $*" >>"$log"; }
		# shellcheck source=/dev/null
		. "$here/initrd/dracut/module-setup.sh"
		"$fn"
	)
}

mkroot "$T/root"
rm -rf "$T/initdir"; : >"$T/d.log"
FAKE_PARMS=$PARMS_NEW dracut_run "$T/d.log" install
if has "$T/d.log" "lib /usr/lib64/cryptsetup/libcryptsetup-token-aurora-sep.so"; then pass "dracut: token plugin"; else fail "dracut: token plugin"; fi
if has "$T/d.log" "file /usr/lib/systemd/system/systemd-cryptsetup@.service.d/aurora-sep.conf"; then pass "dracut: cryptsetup wait drop-in"; else fail "dracut: drop-in"; fi
if has "$T/d.log" "file /etc/aurora-sep/fde.conf"; then pass "dracut: fde.conf (boot-chain policy)"; else fail "dracut: fde.conf"; fi
if has "$T/d.log" "file /var/lib/aurora-sep-keybag.bin" && has "$T/d.log" "file /var/lib/aurora-sep-refkey.bin"; then pass "dracut: key store copies"; else fail "dracut: key store copies"; fi
if grep -q "refkey-v2" "$T/d.log"; then fail "dracut: absent refkey-v2 must be skipped"; else pass "dracut: absent refkey-v2 skipped"; fi
if [ "$(stat -c %a "$T/initdir/var/lib/aurora-sep-keybag.bin" 2>/dev/null || stat -f %Lp "$T/initdir/var/lib/aurora-sep-keybag.bin")" = 600 ]; then pass "dracut: key bag copy is 0600"; else fail "dracut: key bag mode"; fi
if has "$T/d.log" "file /usr/lib/systemd/system/aurora-sep-initrd.service" && has "$T/d.log" "script /usr/lib/aurora-sep/aurora-sep-initrd-load"; then pass "dracut: initrd unit and loader"; else fail "dracut: unit/loader"; fi
if has "$T/d.log" "systemctl -q --root $T/initdir add-wants cryptsetup-pre.target aurora-sep-initrd.service"; then pass "dracut: unit wanted by cryptsetup-pre.target"; else fail "dracut: add-wants"; fi
if has "$T/d.log" "systemctl -q --root $T/initdir add-wants sysinit.target aurora-sep-initrd.service"; then pass "dracut: unit started from sysinit.target (cryptsetup-pre.target is passive)"; else fail "dracut: sysinit wants"; fi
sums=$T/initdir/usr/lib/aurora-sep/initrd-keystore.sha256
if [ "$(wc -l <"$sums")" = 2 ] && grep -q '  /var/lib/aurora-sep-keybag.bin$' "$sums"; then pass "dracut: key store hashes recorded"; else fail "dracut: hashes"; fi
if (cd "$T/root" && sed 's|  /|  |' "$sums" | sha256sum -c --status); then pass "dracut: recorded hashes match the copies"; else fail "dracut: hash mismatch"; fi

: >"$T/d.log"; FAKE_PARMS=$PARMS_NEW dracut_run "$T/d.log" installkernel
if grep -q "^mod apple_sep$" "$T/d.log" && grep -q "^mod algif_aead ccm" "$T/d.log"; then pass "dracut: apple_sep and AF_ALG ccm modules"; else fail "dracut: modules"; fi

rm -rf "$T/initdir"; : >"$T/d.log"
FAKE_PARMS=$PARMS_OLD dracut_run "$T/d.log" install
FAKE_PARMS=$PARMS_OLD dracut_run "$T/d.log" installkernel
if grep -q "^mod apple_sep$" "$T/d.log" || grep -q "aurora-sep-initrd.service" "$T/d.log" || grep -q "keybag" "$T/d.log"; then
	fail "dracut: a kernel without keystore_only must not get the driver, unit or key store"
else
	pass "dracut: kernel without keystore_only gets the plugin only"
fi
if grep -q "^warn aurora-sep: apple_sep in 7.3.0-test has no key-store-only phase" "$T/d.log"; then pass "dracut: says why"; else fail "dracut: warning"; fi
if has "$T/d.log" "lib /usr/lib64/cryptsetup/libcryptsetup-token-aurora-sep.so"; then pass "dracut: plugin still installed on an old kernel"; else fail "dracut: plugin on old kernel"; fi

rm -rf "$T/initdir"; : >"$T/d.log"; rm "$T/root/var/lib/aurora-sep-keybag.bin"
FAKE_PARMS=$PARMS_NEW dracut_run "$T/d.log" install
if grep -q "aurora-sep-initrd.service\|refkey" "$T/d.log"; then fail "dracut: no key bag means no unit"; else pass "dracut: no key store, no unit"; fi
mkroot "$T/root"

r=0; hostonly=1 FAKE_TOKEN_DEV=/dev/nvme0n1p5 dracut_run /dev/null check || r=$?
if [ "$r" = 0 ]; then pass "dracut check: host-only image with a SEP token includes the module"; else fail "dracut check with token ($r)"; fi
r=0; hostonly=1 FAKE_TOKEN_DEV=/dev/sdz dracut_run /dev/null check || r=$?
if [ "$r" = 255 ]; then pass "dracut check: no SEP token, only on request"; else fail "dracut check without token ($r)"; fi
r=0; hostonly='' dracut_run /dev/null check || r=$?
if [ "$r" = 255 ]; then pass "dracut check: generic image, only on request"; else fail "dracut check generic ($r)"; fi
rm "$T/root/usr/lib64/cryptsetup/libcryptsetup-token-aurora-sep.so" "$T/root/usr/lib/cryptsetup/libcryptsetup-token-aurora-sep.so"
r=0; hostonly=1 FAKE_TOKEN_DEV=/dev/nvme0n1p5 dracut_run /dev/null check || r=$?
if [ "$r" = 1 ]; then pass "dracut check: no plugin, no module"; else fail "dracut check without plugin ($r)"; fi

# ---- mkinitcpio ----
cpio_run() { # <log> ; env: FAKE_PARMS ; the fake root is the real / here, so use a chroot-free stub set
	local log=$1
	(
		PATH="$T/bin:$PATH"
		KERNELVERSION=7.3.0-test
		BUILDROOT=$T/build
		AURORA_SEP_INITRD_DIR=$here/initrd
		add_binary() { echo "bin $1" >>"$log"; }
		add_module() { echo "mod $1" >>"$log"; }
		add_file() { echo "file ${2:-$1} ${3:-}" >>"$log"; }
		add_dir() { mkdir -p "$BUILDROOT$1"; echo "dir $1" >>"$log"; }
		add_symlink() { echo "link $1 -> $2" >>"$log"; }
		error() { echo "error $*" >>"$log"; }
		warning() { echo "warn $*" >>"$log"; }
		# The hook reads the live system's paths; point them at the fake root.
		# shellcheck source=/dev/null
		. <(sed -e "s|/usr/lib/cryptsetup/|$T/root/usr/lib/cryptsetup/|" \
			-e "s|\[\[ ! -s /var/lib|[[ ! -s $T/root/var/lib|" \
			-e "s|\[\[ -s \$f \]\]|[[ -s $T/root\$f ]]|" \
			-e "s|<\"\$f\"|<\"$T/root\$f\"|" \
			-e "s|\[\[ -r /etc/aurora-sep/fde.conf \]\]|[[ -r $T/root/etc/aurora-sep/fde.conf ]]|" \
			"$here/initrd/mkinitcpio/aurora-sep")
		build
	)
}
mkroot "$T/root"
rm -rf "$T/build"; : >"$T/m.log"
FAKE_PARMS=$PARMS_NEW cpio_run "$T/m.log"
if grep -q "^bin .*/libcryptsetup-token-aurora-sep.so$" "$T/m.log"; then pass "mkinitcpio: token plugin"; else fail "mkinitcpio: plugin"; fi
if has "$T/m.log" "mod apple_sep" && has "$T/m.log" "mod algif_aead?" && has "$T/m.log" "mod ccm?"; then pass "mkinitcpio: apple_sep and AF_ALG ccm modules"; else fail "mkinitcpio: modules"; fi
if has "$T/m.log" "file /var/lib/aurora-sep-keybag.bin 0600" && has "$T/m.log" "file /var/lib/aurora-sep-refkey.bin 0600"; then pass "mkinitcpio: key store copies 0600"; else fail "mkinitcpio: key store"; fi
if has "$T/m.log" "link /usr/lib/systemd/system/cryptsetup-pre.target.wants/aurora-sep-initrd.service -> ../aurora-sep-initrd.service"; then pass "mkinitcpio: unit wanted by cryptsetup-pre.target"; else fail "mkinitcpio: wants link"; fi
if has "$T/m.log" "link /usr/lib/systemd/system/sysinit.target.wants/aurora-sep-initrd.service -> ../aurora-sep-initrd.service"; then pass "mkinitcpio: unit started from sysinit.target"; else fail "mkinitcpio: sysinit link"; fi
if has "$T/m.log" "file /usr/lib/systemd/system/systemd-cryptsetup@.service.d/aurora-sep.conf "; then pass "mkinitcpio: cryptsetup wait drop-in"; else fail "mkinitcpio: drop-in"; fi
if has "$T/m.log" "file /etc/aurora-sep/fde.conf "; then pass "mkinitcpio: fde.conf (boot-chain policy)"; else fail "mkinitcpio: fde.conf"; fi
if [ "$(wc -l <"$T/build/usr/lib/aurora-sep/initrd-keystore.sha256")" = 2 ]; then pass "mkinitcpio: key store hashes recorded"; else fail "mkinitcpio: hashes"; fi

rm -rf "$T/build"; : >"$T/m.log"
FAKE_PARMS=$PARMS_OLD cpio_run "$T/m.log"
if grep -q "mod apple_sep$\|keybag\|aurora-sep-initrd.service" "$T/m.log"; then fail "mkinitcpio: old kernel must get the plugin only"; else pass "mkinitcpio: kernel without keystore_only gets the plugin only"; fi

# ---- password mode (keystore_only=2) ----
mkroot "$T/root"
conf=$T/initdir/usr/lib/aurora-sep/initrd.conf
rm -rf "$T/initdir"; : >"$T/d.log"
FAKE_PARMS=$PARMS_NEW dracut_run "$T/d.log" install
if [ "$(cat "$conf")" = AURORA_SEP_KEYSTORE_ONLY=1 ]; then pass "dracut: machine tokens only -> keystore_only=1"; else fail "dracut: mode 1 conf"; fi
rm -rf "$T/initdir"; : >"$T/d.log"
hostonly=1 FAKE_PW_DEV=/dev/nvme0n1p5 FAKE_PARMS=$PARMS_BAGS dracut_run "$T/d.log" install
if [ "$(cat "$conf")" = AURORA_SEP_KEYSTORE_ONLY=2 ]; then pass "dracut: host password token -> keystore_only=2"; else fail "dracut: mode 2 from host token"; fi
rm -rf "$T/initdir"; : >"$T/d.log"; rm "$T/root/var/lib/aurora-sep-keybag.bin"
aurora_sep_password_unlock=yes FAKE_PARMS=$PARMS_BAGS dracut_run "$T/d.log" install
if [ "$(cat "$conf" 2>/dev/null)" = AURORA_SEP_KEYSTORE_ONLY=2 ] && has "$T/d.log" "file /usr/lib/systemd/system/aurora-sep-initrd.service"; then
	pass "dracut: password unlock needs no key store copy"
else
	fail "dracut: password unlock without key store"
fi
mkroot "$T/root"
rm -rf "$T/initdir"; : >"$T/d.log"
aurora_sep_password_unlock=yes FAKE_PARMS=$PARMS_NEW dracut_run "$T/d.log" install
if [ "$(cat "$conf")" = AURORA_SEP_KEYSTORE_ONLY=1 ] && grep -q "^warn aurora-sep: apple_sep in 7.3.0-test cannot unlock a user's key bag" "$T/d.log"; then
	pass "dracut: kernel without user bags stays at 1 and says why"
else
	fail "dracut: old kernel with password unlock"
fi
rm -rf "$T/build"; : >"$T/m.log"
AURORA_SEP_PASSWORD_UNLOCK=yes FAKE_PARMS=$PARMS_BAGS cpio_run "$T/m.log"
if [ "$(cat "$T/build/usr/lib/aurora-sep/initrd.conf")" = AURORA_SEP_KEYSTORE_ONLY=2 ]; then pass "mkinitcpio: password unlock -> keystore_only=2"; else fail "mkinitcpio: mode 2"; fi

# ---- units and loader ----
u=$here/initrd/aurora-sep-initrd.service
if grep -qx 'Before=cryptsetup-pre.target' "$u" && grep -qx 'DefaultDependencies=no' "$u" && grep -qx 'ConditionPathExists=/etc/initrd-release' "$u"; then pass "initrd unit ordering"; else fail "initrd unit ordering"; fi
if grep -q 'modprobe apple_sep keystore_only="$mode"' "$here/initrd/aurora-sep-initrd-load"; then pass "loader asks for the key-store-only phase"; else fail "loader params"; fi
if grep -q 'xart_writes\|provision_keybag' "$here/initrd/aurora-sep-initrd-load"; then fail "loader must not pass write options"; else pass "loader passes no write options"; fi

# The loader never fails the boot, with or without a working modprobe.
mkdir -p "$T/lbin"
printf '#!/bin/sh\necho "$*" >>"%s/modprobe.calls"\nexit 1\n' "$T" >"$T/lbin/modprobe"; chmod +x "$T/lbin/modprobe"
printf '#!/bin/sh\nprintf "%%s\\n" "$FAKE_PARMS"\n' >"$T/lbin/modinfo"; chmod +x "$T/lbin/modinfo"
if [ -e /sys/module/apple_sep ]; then
	echo "SKIP loader checks: apple_sep is loaded on this machine"
else
	if FAKE_PARMS=$PARMS_NEW PATH="$T/lbin:$PATH" sh "$here/initrd/aurora-sep-initrd-load" 2>/dev/null; then pass "loader exits 0 when modprobe fails"; else fail "loader exit status"; fi
	if grep -qx 'apple_sep keystore_only=1' "$T/modprobe.calls"; then pass "loader modprobes with keystore_only=1"; else fail "loader modprobe call"; fi
	rm -f "$T/modprobe.calls"
	printf 'AURORA_SEP_KEYSTORE_ONLY=2\n' >"$T/initrd.conf"
	AURORA_SEP_INITRD_CONF=$T/initrd.conf FAKE_PARMS=$PARMS_BAGS PATH="$T/lbin:$PATH" sh "$here/initrd/aurora-sep-initrd-load" 2>/dev/null
	if grep -qx 'apple_sep keystore_only=2' "$T/modprobe.calls"; then pass "loader modprobes with keystore_only=2 for password unlock"; else fail "loader mode 2"; fi
	rm -f "$T/modprobe.calls"
	printf 'AURORA_SEP_KEYSTORE_ONLY=7\n' >"$T/initrd.conf"
	AURORA_SEP_INITRD_CONF=$T/initrd.conf FAKE_PARMS=$PARMS_BAGS PATH="$T/lbin:$PATH" sh "$here/initrd/aurora-sep-initrd-load" 2>/dev/null
	if grep -qx 'apple_sep keystore_only=1' "$T/modprobe.calls"; then pass "loader falls back to keystore_only=1 for an unknown mode"; else fail "loader unknown mode"; fi
	rm -f "$T/modprobe.calls"
	if FAKE_PARMS=$PARMS_OLD PATH="$T/lbin:$PATH" sh "$here/initrd/aurora-sep-initrd-load" 2>/dev/null && [ ! -e "$T/modprobe.calls" ]; then
		pass "loader leaves a driver without keystore_only alone"
	else
		fail "loader must not load an old driver"
	fi
fi

# The real-root check: matching and stale copies.
mkdir -p "$T/run"
printf 'abc' >"$T/kb"
sha256sum "$T/kb" >"$T/run/sums"
sed "s|/run/aurora-sep/initrd-keystore.sha256|$T/run/sums|" "$here/initrd/aurora-sep-initrd-check" >"$T/check"
if sh "$T/check" 2>&1 | grep -q 'matches'; then pass "check: current copy"; else fail "check: current copy"; fi
printf 'abd' >"$T/kb"
if sh "$T/check" 2>&1 | grep -q '^<4>aurora-sep: the initramfs carries an old copy'; then pass "check: stale copy warns"; else fail "check: stale copy"; fi

# ---- shipped unit UnsetEnvironment= coverage ----
check_shipped_units_unset_env() {
	python3 - "$1" "$2" <<'PY'
import os, re, shlex, sys

luks_dir = sys.argv[1]
initrd_dir = sys.argv[2]

unit_suffixes = (".service", ".service.in", ".conf")

# Discover every shipped unit/drop-in and every shipped runtime script under initrd/.
shipped_units = []
shipped_scripts = []
for fn in sorted(os.listdir(initrd_dir)):
    p = os.path.join(initrd_dir, fn)
    if not os.path.isfile(p):
        continue
    if fn.endswith(unit_suffixes):
        shipped_units.append(fn)
    else:
        shipped_scripts.append(fn)

if not shipped_units or not shipped_scripts:
    print(f"scanner discovery failure: units={shipped_units} scripts={shipped_scripts}", file=sys.stderr)
    sys.exit(1)

# Sanity: ensure the shipped units and runtime scripts were discovered automatically.
for must_unit in (
    "aurora-sep-initrd-check.service.in",
    "aurora-sep-initrd.service",
    "aurora-sep-cryptsetup.conf",
):
    if must_unit not in shipped_units:
        print(f"scanner sanity failure: shipped unit {must_unit} not discovered in {shipped_units}", file=sys.stderr)
        sys.exit(1)
for must_script in (
    "aurora-sep-initrd-load",
    "aurora-sep-initrd-check",
):
    if must_script not in shipped_scripts:
        print(f"scanner sanity failure: shipped script {must_script} not discovered in {shipped_scripts}", file=sys.stderr)
        sys.exit(1)

# 1. Shipped initrd scripts must never contain mock or test switches.
for fn in shipped_scripts:
    p = os.path.join(initrd_dir, fn)
    txt = open(p, "r", encoding="utf-8").read()
    m = re.findall(r"\bAURORA_SEP_[A-Z0-9_]*MOCK[A-Z0-9_]*\b", txt)
    if m:
        print(f"{fn} contains mock env switch(es): {sorted(set(m))}", file=sys.stderr)
        sys.exit(1)

# 2. Dynamically discover all production secure_getenv("AURORA_SEP_*") calls in luks/*.c.
c_vars = set()
for fn in sorted(os.listdir(luks_dir)):
    if not fn.endswith(".c"):
        continue
    txt = open(os.path.join(luks_dir, fn), "r", encoding="utf-8").read()
    for var in re.findall(r'secure_getenv\s*\(\s*"(AURORA_SEP_[A-Z0-9_]+)"\s*\)', txt):
        c_vars.add(var)

# 3. Dynamically discover all AURORA_SEP_* variables referenced in shipped runtime scripts.
sh_vars = set()
for fn in shipped_scripts:
    p = os.path.join(initrd_dir, fn)
    txt = open(p, "r", encoding="utf-8").read()
    for line in txt.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            continue
        for var in re.findall(r"\bAURORA_SEP_[A-Z0-9_]+\b", line):
            sh_vars.add(var)

required = c_vars | sh_vars
if not required:
    print("scanner discovered zero AURORA_SEP_* variables", file=sys.stderr)
    sys.exit(1)

# Sanity: core variables from both C tools/plugin and initrd-load must be discovered.
for must_have in (
    "AURORA_SEP_FDE_CONF",
    "AURORA_SEP_FDE_STATE_DIR",
    "AURORA_SEP_FDE_LOCK_TIMEOUT_MS",
    "AURORA_SEP_TOKEN_DIR",
    "AURORA_SEP_INITRD_CONF",
    "AURORA_SEP_KEYSTORE_ONLY",
    "AURORA_SEP_WAIT",
):
    if must_have not in required:
        print(f"scanner sanity failure: {must_have} not discovered in {sorted(required)}", file=sys.stderr)
        sys.exit(1)

# 4. Verify every shipped unit lists every discovered variable in [Service] UnsetEnvironment=,
#    except variables that unit intentionally assigns via [Service] Environment=VAR=...
#    (and verify no intentionally set variable is simultaneously listed in UnsetEnvironment=,
#    which systemd applies last and would wipe out).
missing_any = False
for u in shipped_units:
    up = os.path.join(initrd_dir, u)
    in_service = False
    saw_service = False
    unset_vars = set()
    set_vars = set()
    for line in open(up, "r", encoding="utf-8"):
        st = line.strip()
        if not st or st.startswith("#") or st.startswith(";"):
            continue
        if st.startswith("[") and st.endswith("]"):
            in_service = (st == "[Service]")
            if in_service:
                saw_service = True
            continue
        if not in_service:
            continue
        if st.startswith("UnsetEnvironment="):
            unset_vars.update(st[len("UnsetEnvironment="):].split())
        elif st.startswith("Environment="):
            val = st[len("Environment="):].strip()
            for tok in shlex.split(val):
                if "=" in tok:
                    k, _ = tok.split("=", 1)
                    if k.startswith("AURORA_SEP_"):
                        set_vars.add(k)
    if not saw_service:
        print(f"{u} has no [Service] section", file=sys.stderr)
        missing_any = True
        continue
    need = required - set_vars
    missing = sorted(need - unset_vars)
    if missing:
        print(f"{u} missing UnsetEnvironment= entries: {missing}", file=sys.stderr)
        missing_any = True
    clobbered = sorted(set_vars & unset_vars)
    if clobbered:
        print(f"{u} unsets Environment= variable(s) it intentionally sets: {clobbered}", file=sys.stderr)
        missing_any = True

if missing_any:
    sys.exit(1)
PY
}

if check_shipped_units_unset_env "$here" "$here/initrd" >"$T/unset-chk.out" 2>&1; then
	pass "shipped units: zero mock switches in initrd/ and every shipped unit unsets all AURORA_SEP_* overrides except intentional Environment= values"
else
	cat "$T/unset-chk.out" >&2
	fail "shipped units: missing UnsetEnvironment= coverage, clobbered Environment=, or mock switch left in initrd/"
fi

# Mutant proof for static checker:
# 1. Adding a new AURORA_SEP_* variable to aurora-sep-initrd-check must fail the check.
# 2. Dropping an entry from aurora-sep-initrd-check.service.in UnsetEnvironment= must fail the check.
# 3. Adding a new shipped .service unit without UnsetEnvironment= must fail the check.
# 4. Adding intentionally set AURORA_SEP_WAIT to aurora-sep-cryptsetup.conf UnsetEnvironment= must fail the check.
rm -rf "$T/mut-initrd"
cp -a "$here/initrd" "$T/mut-initrd"
printf '\nEXTRA="${AURORA_SEP_NEW_UNDOCUMENTED_VAR:-}"\n' >>"$T/mut-initrd/aurora-sep-initrd-check"
mut1_ok=0
if ! check_shipped_units_unset_env "$here" "$T/mut-initrd" >/dev/null 2>&1; then mut1_ok=1; fi
rm -rf "$T/mut-initrd"
cp -a "$here/initrd" "$T/mut-initrd"
sed -i 's/AURORA_SEP_FDE_CONF//g' "$T/mut-initrd/aurora-sep-initrd-check.service.in"
mut2_ok=0
if ! check_shipped_units_unset_env "$here" "$T/mut-initrd" >/dev/null 2>&1; then mut2_ok=1; fi
rm -rf "$T/mut-initrd"
cp -a "$here/initrd" "$T/mut-initrd"
printf '[Unit]\nDescription=Mutant\n[Service]\nType=oneshot\nExecStart=/bin/true\n' >"$T/mut-initrd/aurora-sep-mutant.service"
mut3_ok=0
if ! check_shipped_units_unset_env "$here" "$T/mut-initrd" >/dev/null 2>&1; then mut3_ok=1; fi
rm -rf "$T/mut-initrd"
cp -a "$here/initrd" "$T/mut-initrd"
printf 'UnsetEnvironment=AURORA_SEP_WAIT\n' >>"$T/mut-initrd/aurora-sep-cryptsetup.conf"
mut4_ok=0
if ! check_shipped_units_unset_env "$here" "$T/mut-initrd" >/dev/null 2>&1; then mut4_ok=1; fi
rm -rf "$T/mut-initrd"
if [ "$mut1_ok" -eq 1 ] && [ "$mut2_ok" -eq 1 ] && [ "$mut3_ok" -eq 1 ] && [ "$mut4_ok" -eq 1 ]; then
	pass "shipped units mutant: checker catches new script env var, dropped UnsetEnvironment= entry, uncovered new unit, and clobbered Environment="
else
	fail "shipped units mutant: static UnsetEnvironment= checker failed to catch mutation ($mut1_ok/$mut2_ok/$mut3_ok/$mut4_ok)"
fi

echo "test-initrd: $fails failure(s)"
[ "$fails" = 0 ]
