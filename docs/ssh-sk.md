# SSH keys that live in the Secure Enclave

`libaurora-sep-sk.so` is an OpenSSH security-key provider. It makes `ecdsa-sk` keys whose private key is created
inside the Mac's Secure Enclave and never leaves it. Every signature is computed by the enclave. It needs an
Aurora kernel with `/dev/sep-key` (version 4 with `SEP_KEY_FEATURE_PASSWORD` for default per-user `presence`
keys; version 2+ for root-created Touch-ID-only `current-set` or `any` keys; version 1 supports only
`-O no-touch-required` enrolment and signing with existing keys).

## Try it

On a `/dev/sep-key` version 4 kernel with an unlocked per-user Secure Enclave key bag (regular user account,
`uid >= 10`). Today that means the MacBook Neo and the M4 Pro, whose key store has per-user bags:

    sudo usermod -aG sep-key $USER          # once; log in again
    ssh-keygen -t ecdsa-sk -w /usr/lib64/libaurora-sep-sk.so -f ~/.ssh/id_ecdsa_sep
    export SSH_SK_PROVIDER=/usr/lib64/libaurora-sep-sk.so   # or SecurityKeyProvider in ~/.ssh/config
    ssh -i ~/.ssh/id_ecdsa_sep host                          # Touch ID (or password fallback) per login

That creates a `presence` key under your own per-user key bag (`SEP_KEY_CREATE_USER`). On a version 2 or 3
kernel without per-user key bags (or if you specifically want a Touch-ID-only `current-set` or `any` key, or a
`-O no-touch-required` key), `SEP_KEY_CREATE` is restricted to root on current kernels: enrol as root and give
the key files to your user:

    sudo env AURORA_SEP_SK_POLICY=current-set ssh-keygen -t ecdsa-sk -w /usr/lib64/libaurora-sep-sk.so -f "$HOME/.ssh/id_ecdsa_sep"
    sudo chown "$USER:$USER" "$HOME/.ssh/id_ecdsa_sep" "$HOME/.ssh/id_ecdsa_sep.pub"

`current-set` ties the key to the fingers enrolled now: changing them kills the key. Signing with that key still
works as your ordinary user once you are in the `sep-key` group. The policies are
[below](#touch-id-and-access-policies).

Sign git commits:

    git config gpg.format ssh
    git config user.signingkey ~/.ssh/id_ecdsa_sep
    git commit -S -m test

With `ssh-agent`, allowlist the provider on `ssh-agent` with `-P` **and** name it for `ssh-add` with `-S` (or
with `SSH_SK_PROVIDER=/usr/lib64/libaurora-sep-sk.so` exported when running `ssh-add`; `ssh-agent` itself ignores
`SSH_SK_PROVIDER`, and without `-S` or `SSH_SK_PROVIDER`, `ssh-add` records OpenSSH's `internal` provider instead
of `libaurora-sep-sk.so`):

    eval "$(ssh-agent -s -P /usr/lib64/libaurora-sep-sk.so)"
    ssh-add -S /usr/lib64/libaurora-sep-sk.so ~/.ssh/id_ecdsa_sep

For password fallback through `ssh-agent` or `git commit -S`, see
[Password fallback and OpenSSH clients](#password-fallback-and-openssh-clients).

## How it works

- `ssh-keygen -t ecdsa-sk` asks the provider to enrol. For the default `presence` policy on `/dev/sep-key`
  version 4, the provider calls `SEP_KEY_CREATE_USER` to make a new P-256 key under the calling user's own
  Secure Enclave key bag (returning a version 2 handle tagged with that `uid`). For `current-set`, `any`, or
  `-O no-touch-required`, it calls `SEP_KEY_CREATE` under the machine identity key bag (returning a version 1
  handle). In both cases the private half stays in the enclave and OpenSSH stores the opaque handle in the
  private key file.
- For each signature OpenSSH hands the handle back. The provider builds the digest OpenSSH verifies for
  `sk-ecdsa-sha2-nistp256@openssh.com` keys (SHA-256 of the application hash, flags, counter and message hash)
  and the enclave signs it.
- The handle works only on the Mac that made it, under the Linux install (and for `presence` keys, the user key
  bag) that made it. Anywhere else the enclave refuses it (`EKEYREJECTED`).
- Only P-256 (`ecdsa-sk`): the enclave makes no Ed25519 keys. No resident keys: the handle is in the key file. The
  signature counter is always 0 (the enclave keeps none for these keys).

## Touch ID and access policies

A key asks for user presence unless it was made with `-O no-touch-required` (as with any security key). On a kernel
with `/dev/sep-key` version 2+ such a key gets an access policy that **the Secure Enclave enforces**, the same ones
macOS offers through `SecAccessControl`. The kernel runs the Touch ID match (or on version 4 `presence` keys,
verifies your login password) inside the Secure Enclave; without a fresh enclave-verified credential the
enclave refuses to sign, root included. One verification gives one signature.

Pick the policy at enrolment with `AURORA_SEP_SK_POLICY`:

| policy | macOS name | who can sign | after you enrol or remove a finger | Linux status |
|---|---|---|---|---|
| `presence` (default) | `.userPresence` | Touch ID **or** your login password | still works | yes on `/dev/sep-key` v4 (`SEP_KEY_CREATE_USER`, regular users `uid >= 10`) |
| `current-set` | `.biometryCurrentSet` | only the fingers enrolled when the key was made | **the key is dead for good** | yes on v2+ (`SEP_KEY_CREATE` flag `0x1`, root only to create) |
| `any` | `.biometryAny` | any enrolled finger | still works, new fingers too | yes on v2+ (`SEP_KEY_CREATE` flag `0x2`, root only to create) |
| `passcode` | `.devicePasscode` | your password only | still works | reserved (not offered) |

    sudo env AURORA_SEP_SK_POLICY=any ssh-keygen -t ecdsa-sk -w /usr/lib64/libaurora-sep-sk.so -f "$HOME/.ssh/id_ecdsa_sep"
    sudo chown "$USER:$USER" "$HOME/.ssh/id_ecdsa_sep" "$HOME/.ssh/id_ecdsa_sep.pub"

The default is `presence`, as on macOS. It uses `SEP_KEY_CREATE_USER` for the caller's own `uid` when the kernel
reports `/dev/sep-key` version 4 and `SEP_KEY_FEATURE_PASSWORD`. A kernel that does not offer it fails the
enrolment without falling back to another policy. Root (`uid 0`) and system accounts (`uid < 10`) have no per-user
key bag: run `ssh-keygen` as your own user for `presence`, or explicitly choose `current-set` or `any` as root.
An unknown policy, or one the kernel does not offer, also fails the enrolment; there is no software fallback.

**Root-only `SEP_KEY_CREATE` policies.** Current Aurora kernels restrict `SEP_KEY_CREATE` (machine identity-bag
keys: `current-set`, `any`, and `-O no-touch-required`) to root (`CAP_SYS_ADMIN` / `uid 0`). Running
`ssh-keygen` with those policies as an ordinary user fails with `EPERM`, and the provider tells you that the
kernel allows only root to make that kind of key. `SEP_KEY_CREATE_USER` (`presence`) is allowed for the key bag's
own user (as well as root, for a user's `uid >= 10`).

**How the password fallback works.** On `/dev/sep-key` version 4, `presence` keys live under your per-user
password-keyed Secure Enclave key bag, whose secret is your login password. When you enter it at OpenSSH's PIN prompt,
the provider sends it to the kernel via `SEP_KEY_SIGN_PASSWORD`, and the Secure Enclave itself verifies it against
your user key bag before signing (root cannot forge it and nothing is checked in software). The provider wipes its
copy of the password from memory immediately after the ioctl on every exit path and never logs it. Password-only
(`passcode`) keys remain reserved until the kernel offers that policy.

The enclave counts wrong passwords, but unless the kernel reports `SEP_KEY_FEATURE_PERSISTENT_ATTEMPTS` the count
starts again after a reboot. Use a login password that is strong enough without a limit on guesses.

## Password fallback and OpenSSH clients

When signing with a version 4 `presence` key, the provider first tries Touch ID (`SEP_KEY_SIGN`). If Touch ID
times out (`ETIMEDOUT`) or does not match / is locked out / is not ready for your user bag (`EACCES`), the
provider returns `SSH_SK_ERR_PIN_REQUIRED` so OpenSSH can prompt for your login password (OpenSSH calls
this prompt "PIN") and retry via `SEP_KEY_SIGN_PASSWORD`. If the user key bag is locked (`EKEYREJECTED`) or
missing (`ENOENT`), or if Touch ID is cancelled (`ECANCELED`) or busy (`EBUSY`), the provider returns a terminal
error instead of asking for a password; log in again to unlock your user key bag. On a wrong password (or password
lockout), the enclave refuses `SEP_KEY_SIGN_PASSWORD` with `EACCES`, and the provider returns
`SSH_SK_ERR_PIN_REQUIRED` (which OpenSSH reports as an incorrect passphrase and stops after that single attempt
without looping).

OpenSSH's own client programs differ in whether they prompt when a provider returns `SSH_SK_ERR_PIN_REQUIRED`
(verified against OpenSSH 9.6):

| client path | Touch ID works | password fallback on Touch ID failure/timeout | how password is prompted | wrong password behavior |
|---|---|---|---|---|
| `ssh` (direct key, no agent) | yes | **yes** (retries once) | controlling `/dev/tty`, or `SSH_ASKPASS` | stops cleanly after 1 attempt |
| `ssh-agent` (for `ssh` or `ssh-keygen -Y sign` / `git commit -S`) | yes | **only with `SSH_ASKPASS`** (retries once) | `SSH_ASKPASS` only (never reads `/dev/tty`) | stops cleanly after 1 attempt |
| `ssh-keygen -Y sign` / `git commit -S` (direct, standard key, no agent) | yes | **no** — OpenSSH does not prompt or retry | none | n/a (fails right after Touch ID fails) |
| `ssh-keygen -Y sign` / `git commit -S` (direct, `-O verify-required` key) | no — asks for the password instead | **yes** — prompts for it once, before calling the provider | TTY or stdin (`read_passphrase`) | stops cleanly after 1 attempt |

Important client caveats:

- **`ssh-agent` requires `SSH_ASKPASS` for password fallback.** OpenSSH's `ssh-agent` passes `RP_USE_ASKPASS`
  when prompting for a security-key PIN and never falls back to a terminal. Without `SSH_ASKPASS` configured in
  the agent's environment (for example `ksshaskpass`, `ssh-askpass`, or a graphical askpass helper), Touch ID
  still works through the agent, but password fallback will fail.
- **Direct `ssh-keygen -Y sign` (and `git commit -S` without `ssh-agent`) does not support password fallback on a
  standard `ecdsa-sk` key.** OpenSSH's `ssh-keygen` does not retry on `SSH_SK_ERR_PIN_REQUIRED`. If you want
  password fallback when signing files or git commits, either load the key into `ssh-agent` (with `SSH_ASKPASS`
  configured), or enrol a key with `-O verify-required` (which makes direct `ssh-keygen -Y sign` ask for the
  password once, before it calls the provider; an empty password is refused without asking the Secure Enclave).

**Lockout.** After five failed matches Touch ID locks out (as on macOS) and Touch ID signing refuses (`EACCES`)
until Touch ID is unlocked again. With a version 4 `presence` key, your login password is the way back in
(in clients that support password fallback, above); with `any`/`current-set` keys, keep a second way in.

**Keep a backup key (recovery).** No Secure Enclave key can be exported, copied or recovered: a lost Mac, a
reinstalled Linux, a recreated user key bag, or (for `current-set` keys) enrolling or removing any Touch ID finger
invalidates the key permanently. Before relying on a Secure Enclave key, make a second key (another Mac, a
hardware FIDO key, or an ordinary SSH key kept offline) and add it to `authorized_keys` (and git allowed signers)
alongside this one. If you change your enrolled fingers, log in with the backup key, enrol a fresh Secure Enclave
key, and replace the old public key.

**Version 1 kernels.** On a `/dev/sep-key` version 1 kernel (no enclave-enforced policies offered), the provider
**refuses** to enrol new keys that ask for user presence or verification: version 1 checks presence on the host
only and cannot enforce Touch ID in the Secure Enclave. Upgrade to a version 2+ kernel (version 4 for default
`presence` keys), or pass `-O no-touch-required` for a key that does not claim enclave-checked presence. Existing
keys already enrolled on a version 1 kernel continue to sign via `fprintd-verify` on the host so existing setups
keep working; **that host check** can be bypassed by root or anything that can open `/dev/sep-key` with your key
file. What an existing v1 key still guarantees:

| | this provider (sep-key v1) | the earlier sealed key (`aurora-sep-ssh`) |
|---|---|---|
| Private key readable by root or in a memory dump | never | yes, once loaded into the agent |
| Key file or backup usable on another machine | no | no |
| Signing after the attacker loses access to this Mac | no | yes, with a copied key |
| Signing without a touch, by root | yes | yes |

`AURORA_SEP_SK_PRESENCE=deny` refuses every signature that asks for presence (for tests). `AURORA_SEP_SK_DEBUG=1`
prints what the provider does (never passwords). `AURORA_SEP_SK_DEVICE` overrides `/dev/sep-key` (tests).

## Access

The kernel creates `/dev/sep-key` mode 0600. The package installs a udev rule giving the `sep-key` group read/write
and a sysusers entry creating the group.

- **Per-user `presence` keys (`SEP_KEY_CREATE_USER`, version 4):** a member of the `sep-key` group (`uid >= 10`)
  can create keys under their own unlocked user key bag and sign with them. Both the kernel and the provider check
  that the handle's `uid` matches the caller (the kernel additionally allows `CAP_SYS_ADMIN`; the provider
  requires the calling `euid` to match).
- **Machine identity-bag keys (`SEP_KEY_CREATE`: `current-set`, `any`, `-O no-touch-required`):** creation is
  root-only (`CAP_SYS_ADMIN` / `uid 0`) on current kernels. Once created, any member of the `sep-key` group who
  holds the key file can sign with it (subject to Touch ID for `current-set` and `any`).

A handle is a capability on this Mac: keep the key file private, as with any SSH key.

## Tests

`make -C sk check` checks the exported OpenSSH ABI symbols, runs a hermetic fake `/dev/sep-key` suite against the
production `libaurora-sep-sk.so` (`test/test-fake-device` with `LD_PRELOAD=test/fake-sep-key.so`, covering
version 1–4 ioctls, root-only `SEP_KEY_CREATE` vs per-user `SEP_KEY_CREATE_USER`, `SEP_KEY_SIGN_PASSWORD`, error
paths, password secrecy, and returned-handle verification), and runs the OpenSSH end-to-end flow
(`tests/test-sk.sh`) against a test build in which software P-256 keys stand in for the enclave: enrol,
`ssh-keygen -Y sign/verify`, tampered message, distinct keys, presence denied and stubbed, rejected handle,
Ed25519 and resident keys refused, `git commit -S` + `verify-commit`, an ssh login through a private `sshd -i`,
and policy selection. None of the test targets under `sk/test/` are installed.
`sk/tests/test-sk.sh <real provider> hw` runs the same against the enclave (no finger: only no-touch-required keys sign).
