#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Usage: test_touchid_accounts.sh path/to/aurora-touchid-accounts
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/storage"
# Redirect only the two system files, without requiring a mount namespace
# in the RPM build or adding configuration overrides to the installed unit.
sed "s|/etc/passwd|$work/passwd|g; s|/etc/nsswitch.conf|$work/nsswitch.conf|g" \
	"$1" >"$work/cleanup"

# Only the reader is a stand-in. Deleting dave's prints fails once.
cat >"$work/bin/fprintd-delete" <<EOF_DELETE
#!/bin/sh
echo "\$1" >>"$work/deleted"
[ "\$1" != dave ] || [ -e "$work/retry" ] || exit 1
rm -rf "$work/storage/\$1/apple-sep"
EOF_DELETE
chmod +x "$work/bin/fprintd-delete"
export PATH="$work/bin:$PATH" STATE_DIRECTORY="$work/storage:/unused"

account() {
	# account NAME UID [true|false]. "legacy" means no account record.
	mkdir -p "$work/storage/$1/apple-sep/serial"
	echo print >"$work/storage/$1/apple-sep/serial/7"
	[ "$2" = legacy ] && return 0
	{
		printf '[Account]\nUID=%s\n' "$2"
		[ -z "${3-}" ] || printf 'Local=%s\n' "$3"
		printf 'Instance=11111111-1111-4111-8111-111111111111\n\n[Prints]\napple-sep/serial/7=11111111-1111-4111-8111-111111111111\n'
	} >"$work/storage/$1/account"
}

fail() { echo "FAIL: $*"; cat "$work/out"; exit 1; }

cleanup() {
	: >"$work/deleted"
	status=0
	sh "$work/cleanup" >"$work/out" 2>&1 || status=$?
	[ "$status" -eq "$1" ] || fail "exit status $status, expected $1"
	deleted=$(sort "$work/deleted" | tr '\n' ' ')
	[ "$deleted" = "$2" ] || fail "deleted '$deleted', expected '$2'"
}

# A real glibc passwd provider. Record that getent actually called it.
cat >"$work/nss.c" <<'EOF_NSS'
#include <errno.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>

enum nss_status
_nss_auroratest_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
                           size_t len, int *err)
{
    if (getenv("TRY_AGAIN")) {
        fputs("TRYAGAIN\n", stderr);
        *err = EAGAIN;
        return NSS_STATUS_TRYAGAIN;
    }
    fputs("UNAVAIL\n", stderr);
    *err = ECONNREFUSED;
    return NSS_STATUS_UNAVAIL;
}
EOF_NSS
cc -shared -fPIC "$work/nss.c" -o "$work/libnss_auroratest.so.2"
lookup() {
	rc=0
	LD_LIBRARY_PATH="$work" getent -s "$1" passwd "$2" >"$work/out" 2>"$work/err" || rc=$?
	[ "$rc" -eq "$3" ] || fail "getent -s '$1' passwd $2 returned $rc"
	case "$1" in
		*auroratest*) grep -qx "$4" "$work/err" || fail "expected NSS $4" ;;
	esac
}

cat >"$work/passwd" <<'EOF_PASSWD'
root:x:0:0::/root:/bin/sh
alice:x:1001:1001::/home/alice:/bin/sh
carol:x:1004:1004::/home/carol:/bin/sh
frank:x:1006:1006::/home/frank:/bin/sh
EOF_PASSWD
account alice 1001 true
account aurora-test-remote 1007 false
account aurora-test-unknown 1008
account root 1009
account gina legacy

# The same status for an absent name, a missing module and both kinds of
# provider failure. A failed provider can even reveal a different uid.
lookup files aurora-test-unknown 2
lookup auroramissing aurora-test-unknown 2
lookup auroratest aurora-test-unknown 2 UNAVAIL
TRY_AGAIN=1 lookup 'auroratest files' aurora-test-unknown 2 TRYAGAIN
lookup 'auroratest files' root 0 UNAVAIL
grep -q '^root:[^:]*:0:' "$work/out" || fail "no fallback account"

# Boot and later passwd changes must neither delete nor invalidate these
# prints. This also covers unmarked records and pre-record prints.
snapshot() {
	(cd "$work/storage" && sha256sum */account */apple-sep/serial/7)
}
before=$(snapshot)
for providers in 'files auroratest' 'auroratest files' 'files auroramissing' \
	'files systemd' 'sss files' 'files ldap' 'files winbind' 'files [SUCCESS=return] sss'; do
	echo "passwd: $providers" >"$work/nsswitch.conf"
	cleanup 0 ""
	[ "$(snapshot)" = "$before" ] || fail "storage changed with $providers"
done

# Local evidence is sufficient even on a mixed-source machine.
account bob 1002 true
echo 'bob:x:1002:1002::/home/bob:/bin/sh' >>"$work/passwd"
cleanup 0 ""
sed -i '/^bob:/d' "$work/passwd"
account carol 1003 true
account dave 1005 true
cleanup 1 "bob carol dave "
for user in bob carol; do
	[ ! -e "$work/storage/$user" ] || fail "$user's storage is still there"
done

# dave's prints could not be deleted: they stay, bound to nothing.
[ -f "$work/storage/dave/apple-sep/serial/7" ] || fail "dave's print vanished"
grep -q '^UID=$' "$work/storage/dave/account" || fail "dave's record kept a uid"
if grep -q '11111111-1111-4111-8111-111111111111' "$work/storage/dave/account"; then
	fail "dave's record kept its instance"
fi
[ "$(stat -c %a "$work/storage/dave/account")" = 600 ] || fail "dave's record is not 0600"
touch "$work/retry"
cleanup 0 "dave "
[ "$(snapshot)" = "$before" ] || fail "unrelated account changed"

# An empty, missing or damaged file cannot authorize deletion.
account bob 1002 true
mv "$work/passwd" "$work/saved"
cleanup 0 ""
: >"$work/passwd"
cleanup 0 ""
echo 'root:x:0:0::/root:/bin/sh' >"$work/passwd"
echo 'bob:x:' >>"$work/passwd"
cleanup 0 ""
mv "$work/saved" "$work/passwd"
rm "$work/nsswitch.conf"
cleanup 0 "bob "
printf 'passwd: files\npasswd: files sss\n' >"$work/nsswitch.conf"
cleanup 0 ""

# With files alone, older records can be cleaned too. A known non-local
# account stays protected even if its provider is no longer configured.
account frank legacy
echo 'passwd: files  # local accounts only' >"$work/nsswitch.conf"
cleanup 0 "aurora-test-unknown gina root "
for user in alice frank aurora-test-remote; do
	[ -f "$work/storage/$user/apple-sep/serial/7" ] || fail "$user lost a print"
done
[ ! -e "$work/storage/frank/account" ] || fail "frank's prints got a record"
echo "aurora-touchid-accounts: all checks passed"
