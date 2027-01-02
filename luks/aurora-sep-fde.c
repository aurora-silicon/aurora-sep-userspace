// SPDX-License-Identifier: MIT
/*
 * aurora-sep-fde: FileVault-style LUKS2 unlock. The keyslot secret is sealed
 * by the Secure Enclave to a key under a per-user key bag that only the user's
 * password unlocks; a recovery key is a second bag with its own keyslot.
 *
 *   aurora-sep-fde enroll   --user U [--owner|--no-owner] --unlock-key-file F [--password-file P] DEVICE
 *   aurora-sep-fde add-user --user U [--owner|--no-owner] [--auth-user A] [--auth-password-file F]
 *                           [--password-file P] DEVICE
 *   aurora-sep-fde remove-user --user U [--auth-user A] [--auth-password-file F] DEVICE
 *   aurora-sep-fde set-owner --user U --owner|--no-owner [--auth-user A] [--auth-password-file F] DEVICE
 *   aurora-sep-fde recovery [--uid N] [--unlock-key-file F | [--auth-user A]
 *                           [--auth-password-file F]] [--recovery-key-file OUT]
 *                           [--sep-only|--offline] [--replace] DEVICE
 *   aurora-sep-fde change-password --user U [--old-file O --new-file P] [DEVICE]
 *   aurora-sep-fde reset-password  --user U (--recovery-key-file R | [--auth-user A]
 *                           [--auth-password-file F]) [--new-file P] DEVICE
 *   aurora-sep-fde passwd-hook --user U   (old and new password on stdin, NUL-terminated)
 *   aurora-sep-fde sync     --user U
 *   aurora-sep-fde test     [--password-file P | --recovery-key-file R] [--name MAPPING] DEVICE
 *   aurora-sep-fde remove-passphrase --unlock-key-file F DEVICE
 *   aurora-sep-fde gate-check --user U [--password-file P] DEVICE
 *   aurora-sep-fde status   [DEVICE]
 *   aurora-sep-fde boot-chain [audit | require [--force]] [--no-initramfs]
 *       no mode: what the gate before every Secure Enclave volume unlock
 *       decides on this boot; a mode sets it in fde.conf and rebuilds the
 *       initramfs. require needs this boot verified from an enforcing
 *       Stage 1 on (--force: lab testing).
 *
 * Recovery keys are a choice, like Touch ID after boot: by default
 * (recovery = offline in fde.conf, or --offline) the key also opens a plain
 * LUKS2 keyslot, so the volume never depends on the enclave alone; --sep-only
 * (or recovery = sep-only) keeps every unlock inside the enclave, FileVault's
 * strict form. --replace makes a new recovery key and removes the old one
 * with its keyslots (the way to switch an existing key between the two).
 *
 * Each sealed secret is bound to the OS install it was made under (the key
 * store OS identity): another install on the same Mac cannot open it with
 * the password, only with the recovery key's offline keyslot or a passphrase.
 *
 * --uid N names an enclave bag uid directly (tests, enrolments made before
 * --user existed). --auth-user defaults to $SUDO_USER: changes to other users
 * need an owner's password, checked by the enclave (fde-owner.h).
 *
 * Root only (the key-bag ioctls are on the root-only re-arm node). Secrets
 * come from files (tests, installers) or the terminal with echo off; they are
 * never logged or stored.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <json-c/json.h>
#include <libcryptsetup.h>

#include "fde-lock.h"
#include "fde-owner.h"
#include "sep-fde.h"
#include "sep-seal.h"
#include "sep-boot.h"

#define SECRET_MAX 1024

struct opts {
	const char *cmd, *device, *unlock_key_file, *password_file, *old_file, *new_file,
		*recovery_key_file, *label, *name, *user, *auth_user, *auth_password_file;
	long uid;
	int quiet, sep_only, offline, replace, owner, force, no_initramfs;	/* owner: -1 default, 0 no, 1 yes */
	struct fde_conf conf;
};

static void die_usage(void)
{
	fputs("usage: aurora-sep-fde enroll|add-user|remove-user|set-owner|recovery|change-password|\n"
	      "       reset-password|passwd-hook|sync|test|remove-passphrase|gate-check|status|\n"
	      "       boot-chain [audit|require [--force]] [--no-initramfs]\n"
	      "       [options] [DEVICE]\n", stderr);
	exit(2);
}

static int read_file(const char *path, char *buf, size_t size, size_t *len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = read(fd, buf, size);
	close(fd);
	if (n < 0)
		return -EIO;
	if ((size_t)n == size)
		return -E2BIG;
	*len = (size_t)n;
	return 0;
}

static int read_tty(const char *prompt, char *buf, size_t size, size_t *len)
{
	struct termios old, raw;
	FILE *tty = fopen("/dev/tty", "r+");
	int r = 0;

	if (!tty)
		return -ENOTTY;
	fputs(prompt, tty);
	fflush(tty);
	tcgetattr(fileno(tty), &old);
	raw = old;
	raw.c_lflag &= ~(tcflag_t)ECHO;
	tcsetattr(fileno(tty), TCSAFLUSH, &raw);
	if (!fgets(buf, (int)size, tty))
		r = -EIO;
	tcsetattr(fileno(tty), TCSAFLUSH, &old);
	fputc('\n', tty);
	fclose(tty);
	if (r)
		return r;
	*len = strcspn(buf, "\n");
	buf[*len] = '\0';
	return 0;
}

/* A secret from a file (as is, a trailing newline dropped) or the terminal. */
static int get_secret(const char *file, const char *prompt, int confirm, char *buf, size_t *len)
{
	char again[SECRET_MAX];
	size_t n2 = 0;
	int r;

	if (file) {
		r = read_file(file, buf, SECRET_MAX, len);
		if (!r && *len && buf[*len - 1] == '\n')
			(*len)--;
		return r ? r : (*len ? 0 : -EINVAL);
	}
	r = read_tty(prompt, buf, SECRET_MAX, len);
	if (r || !confirm)
		return r ? r : (*len ? 0 : -EINVAL);
	r = read_tty("Verify: ", again, sizeof(again), &n2);
	if (!r && (n2 != *len || memcmp(again, buf, n2)))
		r = -EINVAL;
	sep_wipe(again, sizeof(again));
	return r ? r : (*len ? 0 : -EINVAL);
}

/*
 * An existing LUKS passphrase from --unlock-key-file is a key file in the
 * cryptsetup sense: every byte counts, a trailing newline included (as with
 * "cryptsetup luksFormat DEV FILE" and systemd-cryptenroll --unlock-key-file).
 */
static int get_key(const char *file, const char *prompt, char *buf, size_t *len)
{
	int r;

	if (!file)
		return get_secret(NULL, prompt, 0, buf, len);
	r = read_file(file, buf, SECRET_MAX, len);
	return r ? r : (*len ? 0 : -EINVAL);
}

#define load fde_load
#define token_keyslot fde_token_keyslot
#define find_token fde_find_token
#define replace_token fde_replace_token

static void hex_pass(const uint8_t secret[SEP_FDE_SECRET_BYTES], char out[SEP_FDE_PASS_LEN + 1])
{
	sep_hex_encode(secret, SEP_FDE_SECRET_BYTES, out, SEP_FDE_PASS_LEN + 1);
}

/* Adds a keyslot for secret (high entropy: minimal PBKDF2) and its token. */
static int add_slot_and_token(struct crypt_device *cd, const char *existing, size_t elen,
			      const uint8_t secret[SEP_FDE_SECRET_BYTES], const struct fde_token *t)
{
	struct crypt_pbkdf_type pbkdf = {
		.type = CRYPT_KDF_PBKDF2, .hash = "sha512", .iterations = 1000,
		.flags = CRYPT_PBKDF_NO_BENCHMARK,
	};
	char pass[SEP_FDE_PASS_LEN + 1];
	char *json;
	int ks, tok, r;

	r = crypt_set_pbkdf_type(cd, &pbkdf);
	if (r < 0)
		return r;
	hex_pass(secret, pass);
	ks = crypt_keyslot_add_by_passphrase(cd, CRYPT_ANY_SLOT, existing, elen, pass, SEP_FDE_PASS_LEN);
	sep_wipe(pass, sizeof(pass));
	if (ks < 0)
		return ks;
	json = fde_token_build(t);
	if (!json) {
		crypt_keyslot_destroy(cd, ks);
		return -ENOMEM;
	}
	tok = crypt_token_json_set(cd, CRYPT_ANY_TOKEN, json);
	free(json);
	if (tok < 0 || (r = crypt_token_assign_keyslot(cd, tok, ks)) < 0) {
		if (tok >= 0)
			crypt_token_json_set(cd, tok, NULL);
		crypt_keyslot_destroy(cd, ks);
		return tok < 0 ? tok : r;
	}
	return ks;
}

/* Proves a keyslot opens with secret before the tool reports success. */
static int verify_slot(struct crypt_device *cd, int ks, const uint8_t secret[SEP_FDE_SECRET_BYTES])
{
	char pass[SEP_FDE_PASS_LEN + 1];
	int r;

	hex_pass(secret, pass);
	r = crypt_activate_by_passphrase(cd, NULL, ks, pass, SEP_FDE_PASS_LEN, 0);
	sep_wipe(pass, sizeof(pass));
	return r < 0 ? r : 0;
}

/*
 * The recovery key also opens a plain LUKS2 keyslot (the distribution's
 * default PBKDF), so the volume opens at the passphrase prompt when this
 * Mac's SEP cannot answer at all (no driver, a refused key store, another OS
 * identity after a reinstall). The key has about 120 bits of entropy, so an
 * offline slot does not weaken it. --sep-only leaves it out (FileVault's
 * strict form: every unlock goes through the enclave).
 */
static int add_offline_recovery_slot(struct crypt_device *cd, long uid, const char *existing,
				     size_t elen, const char *rk)
{
	struct fde_token t;
	int tok, ks, r;

	r = crypt_set_pbkdf_type(cd, NULL);
	if (r < 0)
		return r;
	ks = crypt_keyslot_add_by_passphrase(cd, CRYPT_ANY_SLOT, existing, elen, rk, strlen(rk));
	if (ks < 0)
		return ks;
	r = crypt_activate_by_passphrase(cd, NULL, ks, rk, strlen(rk), 0);
	tok = find_token(cd, uid, SEP_FDE_ROLE_RECOVERY, &t);
	if (r >= 0 && tok >= 0) {
		t.offline_keyslot = ks;
		r = replace_token(cd, tok, &t);
	} else if (r >= 0) {
		r = tok;
	}
	if (tok >= 0)
		fde_token_free(&t);
	if (r < 0) {
		crypt_keyslot_destroy(cd, ks);
		return r;
	}
	return ks;
}

/*
 * Takes back a recovery enrolment whose key nobody was given. The token goes
 * first: remove-passphrase must never count it as a way into the volume.
 */
static void drop_recovery(struct crypt_device *cd, long uid, int ks, int offline_ks)
{
	struct fde_token t;
	int tok = find_token(cd, uid, SEP_FDE_ROLE_RECOVERY, &t);
	int r = tok;

	if (tok >= 0) {
		fde_token_free(&t);
		r = crypt_token_json_set(cd, tok, NULL);
	}
	if (r >= 0 && offline_ks >= 0)
		r = crypt_keyslot_destroy(cd, offline_ks);
	if (r >= 0)
		r = crypt_keyslot_destroy(cd, ks);
	if (r < 0)
		fprintf(stderr, "aurora-sep-fde: removing the unfinished recovery key failed (%s); it opens "
			"nothing you have, make a new one with recovery --replace\n", strerror(-r));
}

static int cmd_enroll(struct crypt_device *cd, const struct opts *o, int recovery,
		      const char *have, size_t have_len)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	char existing[SECRET_MAX], pw[SECRET_MAX], rk[SEP_FDE_RK_LEN + 1];
	struct fde_token t, other;
	size_t elen = 0, plen = 0;
	int ks = -1, oks = -1, rkfd = -1, r;

	if (o->uid < SEP_FDE_UID_MIN)
		return -EINVAL;
	if (find_token(cd, o->uid, recovery ? SEP_FDE_ROLE_RECOVERY : SEP_FDE_ROLE_USER, &other) >= 0) {
		fde_token_free(&other);
		fprintf(stderr, "aurora-sep-fde: uid %ld already has a %s token on this volume\n",
			o->uid, recovery ? "recovery" : "password");
		return -EEXIST;
	}
	if (have) {
		if (have_len > sizeof(existing))
			return -EINVAL;
		memcpy(existing, have, have_len);
		elen = have_len;
	} else {
		r = get_key(o->unlock_key_file, "Existing LUKS passphrase: ", existing, &elen);
		if (r)
			return r;
	}
	/* Before the enclave or the header change: a key that cannot be saved is not made. */
	if (recovery && o->recovery_key_file) {
		rkfd = open(o->recovery_key_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (rkfd < 0) {
			r = -errno;
			fprintf(stderr, "aurora-sep-fde: cannot create the recovery key file %s (%s)\n",
				o->recovery_key_file, strerror(-r));
			sep_wipe(existing, sizeof(existing));
			return r;
		}
	}
	if (recovery) {
		r = fde_recovery_key_new(rk);
		memcpy(pw, rk, strlen(rk));
		plen = strlen(rk);
	} else {
		r = get_secret(o->password_file, "New password: ", 1, pw, &plen);
		if (!r && fde_recovery_key_normalize(pw, plen, rk) == 0) {
			fprintf(stderr, "aurora-sep-fde: that password has the shape of a recovery key; choose another\n");
			r = -EINVAL;
		}
	}
	if (!r && getrandom(secret, sizeof(secret), 0) != (ssize_t)sizeof(secret))
		r = -EIO;
	if (!r)
		r = fde_enroll((uint32_t)o->uid, recovery ? SEP_FDE_ROLE_RECOVERY : SEP_FDE_ROLE_USER,
			       pw, plen, secret, &t);
	sep_wipe(pw, sizeof(pw));
	if (r) {
		fprintf(stderr, "aurora-sep-fde: the Secure Enclave refused the enrolment (%s)\n", strerror(-r));
		goto out;
	}
	if (o->label)
		snprintf(t.label, sizeof(t.label), "%s", o->label);
	ks = add_slot_and_token(cd, existing, elen, secret, &t);
	fde_token_free(&t);
	if (ks < 0) {
		r = ks;
		fprintf(stderr, "aurora-sep-fde: adding the keyslot failed (%s)\n", strerror(-r));
		goto out;
	}
	r = verify_slot(cd, ks, secret);
	if (r)
		goto out;
	if (recovery && !o->sep_only) {
		oks = add_offline_recovery_slot(cd, o->uid, existing, elen, rk);
		if (oks < 0) {
			r = oks;
			fprintf(stderr, "aurora-sep-fde: adding the offline recovery keyslot failed (%s)\n",
				strerror(-r));
			goto out;
		}
		if (!o->quiet)
			printf("offline recovery keyslot %d (opens at the passphrase prompt without the SEP)\n", oks);
	} else if (recovery && !o->quiet) {
		printf("SEP-only recovery key: it opens the volume only through this Mac's Secure Enclave\n");
	}
	if (recovery) {
		if (o->recovery_key_file) {
			int bad = write(rkfd, rk, strlen(rk)) != (ssize_t)strlen(rk);

			bad |= close(rkfd) != 0;
			rkfd = -1;
			if (bad) {
				r = -EIO;
				unlink(o->recovery_key_file);
				fprintf(stderr, "aurora-sep-fde: cannot write the recovery key file\n");
			}
		} else {
			printf("Recovery key (write it down; it is shown once):\n\n    %s\n\n", rk);
		}
	}
	if (!r && !o->quiet)
		printf("enrolled: keyslot %d, %s, bag uid %ld\n", ks,
		       recovery ? "recovery key" : "password", o->uid);
out:
	if (r && recovery && ks >= 0)
		drop_recovery(cd, o->uid, ks, oks);
	if (rkfd >= 0) {
		close(rkfd);
		unlink(o->recovery_key_file);
	}
	sep_wipe(secret, sizeof(secret));
	sep_wipe(existing, sizeof(existing));
	sep_wipe(rk, sizeof(rk));
	return r;
}

#define FDE_ERR_PARTIAL 1000

static const char *errname(int r)
{
	switch (r) {
	case -EACCES: return "wrong password (the Secure Enclave counted the attempt)";
	case -EPERM: return "not allowed";
	case -ENOENT: return "no such token";
	case -EEXIST: return "already enrolled";
	case -EBUSY: return "that is the last owner of this volume";
	case -ENODEV: return "no Secure Enclave key store";
	case -EXDEV: return "this disk key belongs to another OS install on this Mac; use the recovery key "
			    "or the volume's passphrase";
	case -ENOKEY: return "this kernel names no OS identity for this install, so the disk key cannot be "
			     "bound to it (check the apple_sep os_uuid pin)";
	case -ENOSPC: return "the volume's LUKS2 metadata area is full; each password token takes about "
			     "3 KB, so volumes for several users need a larger area "
			     "(cryptsetup luksFormat --luks2-metadata-size 256k)";
	case -ETIMEDOUT: return "timed out waiting for lock (another aurora-sep process may be running "
				"or waiting at a password prompt)";
	case -EDEADLK: return "lock ordering conflict";
	case -ENOLCK: return "could not open the lock file";
	case -EMFILE: return "too many volumes to lock at once";
	default: return strerror(-r);
	}
}

/* The target user (--user, or a bare enclave bag uid with --uid). */
static int target_user(const struct opts *o, struct fde_user *u)
{
	int r;

	memset(u, 0, sizeof(*u));
	if (o->user) {
		r = fde_user_lookup(&o->conf, o->user, u);
		if (r)
			fprintf(stderr, "aurora-sep-fde: no user '%s'\n", o->user);
		return r;
	}
	if (o->uid < SEP_FDE_UID_MIN) {
		fprintf(stderr, "aurora-sep-fde: name the user with --user\n");
		return -EINVAL;
	}
	u->bag_uid = (uint32_t)o->uid;
	return 0;
}

/*
 * The owner authorizing a change: --auth-user, else the user who ran sudo.
 * The enclave checks that owner's password by opening their token; the
 * secret it yields is the existing key the change is made with.
 */
static int authorize(struct crypt_device *cd, const struct opts *o, uint8_t secret[SEP_FDE_SECRET_BYTES],
		     struct fde_user *auth)
{
	const char *who = o->auth_user ? o->auth_user : getenv("SUDO_USER");
	char pw[SECRET_MAX], prompt[160];
	size_t plen = 0;
	int r;

	if (!who || !*who) {
		fprintf(stderr, "aurora-sep-fde: name the volume owner who authorizes this with --auth-user\n");
		return -EPERM;
	}
	r = fde_user_lookup(&o->conf, who, auth);
	if (r) {
		fprintf(stderr, "aurora-sep-fde: no user '%s'\n", who);
		return r;
	}
	snprintf(prompt, sizeof(prompt), "Password of volume owner %s: ", auth->name);
	r = get_secret(o->auth_password_file, prompt, 0, pw, &plen);
	if (r)
		return r;
	r = fde_auth_owner(cd, auth, pw, plen, 1, secret);
	sep_wipe(pw, sizeof(pw));
	if (r == -ENOENT)
		fprintf(stderr, "aurora-sep-fde: %s cannot unlock this volume, so cannot authorize changes\n",
			auth->name);
	else if (r == -EPERM)
		fprintf(stderr, "aurora-sep-fde: %s is not an owner of this volume\n", auth->name);
	else if (r)
		fprintf(stderr, "aurora-sep-fde: %s's password was not accepted (%s)\n", auth->name, errname(r));
	return r;
}

static int want_owner(const struct opts *o, const struct fde_user *u)
{
	return o->owner >= 0 ? o->owner : u->admin;
}

/* First users, with the installer's LUKS passphrase. The first user token on
 * a volume is always an owner. */
static int cmd_enroll_user(struct crypt_device *cd, const struct opts *o)
{
	char existing[SECRET_MAX], pw[SECRET_MAX];
	size_t elen = 0, plen = 0;
	struct fde_user u;
	int owner, ks = -1, r;

	r = target_user(o, &u);
	if (r)
		return r;
	owner = fde_count_owners(cd) == 0 ? 1 : want_owner(o, &u);
	if (!u.name[0] && o->owner < 0)
		owner = 1;
	r = get_key(o->unlock_key_file, "Existing LUKS passphrase: ", existing, &elen);
	if (!r)
		r = get_secret(o->password_file, "Password: ", 1, pw, &plen);
	if (!r) {
		r = fde_add_user(cd, &o->conf, existing, elen, &u, pw, plen, owner, o->label, &ks);
		if (r >= 0)
			r = 0;
	}
	sep_wipe(existing, sizeof(existing));
	sep_wipe(pw, sizeof(pw));
	if (ks >= 0 && u.name[0] && fde_volumes_add(&o->conf, o->device))
		fprintf(stderr, "aurora-sep-fde: could not register %s in %s\n", o->device, o->conf.volumes_file);
	if (r) {
		if (ks < 0)
			fprintf(stderr, "aurora-sep-fde: enrolment failed (%s)\n",
				r == -EINVAL ? "the password is empty, too long or shaped like a recovery key" : errname(r));
		return ks >= 0 ? -FDE_ERR_PARTIAL : r;
	}
	if (!o->quiet)
		printf("enrolled: keyslot %d, %s%s, bag uid %u, %s\n", ks, u.name[0] ? "user " : "password",
		       u.name, u.bag_uid, owner ? "volume owner" : "unlock only");
	return 0;
}

static int cmd_add_user(struct crypt_device *cd, const struct opts *o)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	char existing[SEP_FDE_PASS_LEN + 1], pw[SECRET_MAX], prompt[160];
	struct fde_user u, auth;
	size_t plen = 0;
	int owner, ks = -1, r;

	r = target_user(o, &u);
	if (r)
		return r;
	owner = want_owner(o, &u);
	r = authorize(cd, o, secret, &auth);
	if (r)
		return r;
	snprintf(prompt, sizeof(prompt), "Password of %s: ", u.name[0] ? u.name : "the new user");
	r = get_secret(o->password_file, prompt, 0, pw, &plen);
	if (!r) {
		sep_hex_encode(secret, SEP_FDE_SECRET_BYTES, existing, sizeof(existing));
		r = fde_add_user(cd, &o->conf, existing, SEP_FDE_PASS_LEN, &u, pw, plen, owner, o->label, &ks);
		if (r >= 0)
			r = 0;
	}
	sep_wipe(secret, sizeof(secret));
	sep_wipe(existing, sizeof(existing));
	sep_wipe(pw, sizeof(pw));
	if (ks >= 0 && u.name[0] && fde_volumes_add(&o->conf, o->device))
		fprintf(stderr, "aurora-sep-fde: could not register %s in %s\n", o->device, o->conf.volumes_file);
	if (r) {
		if (ks < 0)
			fprintf(stderr, "aurora-sep-fde: adding %s failed (%s)\n", u.name,
				r == -EINVAL ? "the password is empty, too long or shaped like a recovery key" : errname(r));
		return ks >= 0 ? -FDE_ERR_PARTIAL : r;
	}
	if (!o->quiet)
		printf("added %s: keyslot %d, bag uid %u, %s (authorized by %s)\n", u.name, ks, u.bag_uid,
		       owner ? "volume owner" : "unlock only", auth.name);
	return 0;
}

static int cmd_remove_user(struct crypt_device *cd, const struct opts *o)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	struct fde_user u, auth;
	struct fde_token t;
	int r;

	r = target_user(o, &u);
	if (r)
		return r;
	if (fde_find_user_token(cd, &u, &t) < 0) {
		fprintf(stderr, "aurora-sep-fde: %s has no password on this volume\n", u.name);
		return -ENOENT;
	}
	fde_token_free(&t);
	r = authorize(cd, o, secret, &auth);
	sep_wipe(secret, sizeof(secret));
	if (r)
		return r;
	r = fde_remove_user(cd, &u);
	if (r) {
		fprintf(stderr, "aurora-sep-fde: removing %s failed (%s)\n", u.name, errname(r));
		return r;
	}
	if (!o->quiet)
		printf("removed %s (authorized by %s)\n", u.name, auth.name);
	return 0;
}

static int cmd_set_owner(struct crypt_device *cd, const struct opts *o)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	struct fde_user u, auth;
	struct fde_token t;
	int tok, r;

	if (o->owner < 0)
		die_usage();
	r = target_user(o, &u);
	if (r)
		return r;
	tok = fde_find_user_token(cd, &u, &t);
	if (tok < 0) {
		fprintf(stderr, "aurora-sep-fde: %s has no password on this volume\n", u.name);
		return -ENOENT;
	}
	r = authorize(cd, o, secret, &auth);
	sep_wipe(secret, sizeof(secret));
	if (!r && !o->owner && t.owner != 0 && fde_count_owners(cd) <= 1)
		r = -EBUSY;
	if (!r) {
		t.owner = o->owner;
		r = replace_token(cd, tok, &t);
	}
	fde_token_free(&t);
	if (r) {
		fprintf(stderr, "aurora-sep-fde: changing %s failed (%s)\n", u.name, errname(r));
		return r;
	}
	if (!o->quiet)
		printf("%s is %s (authorized by %s)\n", u.name, o->owner ? "a volume owner" : "no longer a volume owner",
		       auth.name);
	return 0;
}

static int cmd_change(const struct opts *o)
{
	char old[SECRET_MAX], nw[SECRET_MAX];
	size_t olen = 0, nlen = 0;
	struct fde_user u;
	int up = 0, partial = 0, r;

	r = target_user(o, &u);
	if (r)
		return r;
	r = get_secret(o->old_file, "Current password: ", 0, old, &olen);
	if (!r)
		r = get_secret(o->new_file, "New password: ", 1, nw, &nlen);
	if (!r)
		r = fde_change_password(&o->conf, o->device, &u, old, olen, nw, nlen, &up, &partial);
	sep_wipe(old, sizeof(old));
	sep_wipe(nw, sizeof(nw));
	if (r && partial) {
		fprintf(stderr,
			"aurora-sep-fde: password change for %s is incomplete "
			"(updated %d volume(s), failed to update one or more volumes); "
			"run 'aurora-sep-fde sync --user %s'\n",
			u.name[0] ? u.name : "bag", up, u.name[0] ? u.name : "<user>");
		return -FDE_ERR_PARTIAL;
	}
	if (r)
		fprintf(stderr, "aurora-sep-fde: password change failed (%s)\n",
			r == -EINVAL ? "the new password is empty, too long or shaped like a recovery key"
				     : errname(r));
	else if (!o->quiet)
		printf("password changed for %s (bag uid %u) on %d volume(s)\n", u.name[0] ? u.name : "bag",
		       u.bag_uid, up);
	return r;
}

/*
 * PAM password-change hook (pam_aurora_sep_fde): the old and new passwords
 * arrive on stdin, each NUL-terminated. A user without tokens is not an
 * error. Exit 0 changed or nothing to do, 1 failed before change,
 * 3 timed out before change, 4 incomplete (bag changed, >= 1 volume failed).
 */
static int read_nul(int fd, char *buf, size_t size, size_t *len)
{
	size_t n = 0;

	while (n < size) {
		ssize_t k = read(fd, buf + n, 1);

		if (k <= 0)
			return -EIO;
		if (!buf[n]) {
			*len = n;
			return 0;
		}
		n++;
	}
	return -E2BIG;
}

static int cmd_passwd_hook(const struct opts *o)
{
	char old[SECRET_MAX], nw[SECRET_MAX];
	size_t olen = 0, nlen = 0;
	struct fde_user u;
	int up = 0, partial = 0, r;

	r = target_user(o, &u);
	if (r)
		return r;
	r = read_nul(0, old, sizeof(old), &olen);
	if (!r)
		r = read_nul(0, nw, sizeof(nw), &nlen);
	if (!r)
		r = fde_change_password(&o->conf, NULL, &u, old, olen, nw, nlen, &up, &partial);
	sep_wipe(old, sizeof(old));
	sep_wipe(nw, sizeof(nw));
	if (r == -ENOENT)
		return 0;
	if (r && partial) {
		fprintf(stderr,
			"aurora-sep-fde: disk password change for %s is incomplete "
			"(updated %d volume(s), failed to update one or more volumes); "
			"run 'aurora-sep-fde sync --user %s'\n",
			u.name, up, u.name);
		return -FDE_ERR_PARTIAL;
	}
	if (r)
		fprintf(stderr, "aurora-sep-fde: the disk password of %s was not changed (%s)\n", u.name,
			errname(r));
	else
		printf("aurora-sep-fde: disk password of %s changed on %d volume(s)\n", u.name, up);
	return r;
}

static int cmd_sync(const struct opts *o)
{
	struct fde_user u;
	int up = 0, r;

	r = target_user(o, &u);
	if (!r)
		r = fde_sync_bag(&o->conf, &u, &up);
	if (r == -ENOENT)
		fprintf(stderr, "aurora-sep-fde: the enclave holds no key bag for %s this boot; "
			"unlock or change the password first\n", u.name);
	else if (r)
		fprintf(stderr, "aurora-sep-fde: sync failed (%s)\n", errname(r));
	else if (!o->quiet)
		printf("key bag of %s written to %d volume(s)\n", u.name, up);
	return r;
}

/* FileVault "reset password with the recovery key": a new bag and keyslot for
 * the user, opened with the recovery keyslot; the old ones are removed. */
static int reset_with_recovery(struct crypt_device *cd, const struct opts *o, const struct fde_user *u)
{
	uint8_t rsecret[SEP_FDE_SECRET_BYTES];
	char in[SECRET_MAX], rk[SEP_FDE_RK_LEN + 1], nw[SECRET_MAX];
	struct fde_token rt;
	size_t ilen = 0, nlen = 0;
	int rtok, r;

	rtok = find_token(cd, -1, SEP_FDE_ROLE_RECOVERY, &rt);
	if (rtok < 0) {
		fprintf(stderr, "aurora-sep-fde: no recovery key on this volume\n");
		return rtok;
	}
	r = get_secret(o->recovery_key_file, "Recovery key: ", 0, in, &ilen);
	if (!r)
		r = fde_recovery_key_normalize(in, ilen, rk);
	sep_wipe(in, sizeof(in));
	if (!r)
		r = fde_open_token(&rt, rk, strlen(rk), rsecret);
	sep_wipe(rk, sizeof(rk));
	fde_token_free(&rt);
	if (r) {
		fprintf(stderr, "aurora-sep-fde: the recovery key was not accepted (%s)\n", errname(r));
		return r;
	}
	r = get_secret(o->new_file, "New password: ", 1, nw, &nlen);
	if (!r)
		r = fde_reset_by_owner(cd, &o->conf, rsecret, u, nw, nlen);
	sep_wipe(nw, sizeof(nw));
	sep_wipe(rsecret, sizeof(rsecret));
	return r;
}

static int cmd_reset(struct crypt_device *cd, const struct opts *o)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	char nw[SECRET_MAX];
	struct fde_user u, auth;
	size_t nlen = 0;
	const char *by = "the recovery key";
	int r;

	r = target_user(o, &u);
	if (r)
		return r;
	if (o->recovery_key_file) {
		r = reset_with_recovery(cd, o, &u);
	} else {
		r = authorize(cd, o, secret, &auth);
		if (!r) {
			by = auth.name;
			r = get_secret(o->new_file, "New password: ", 1, nw, &nlen);
			if (!r)
				r = fde_reset_by_owner(cd, &o->conf, secret, &u, nw, nlen);
			sep_wipe(nw, sizeof(nw));
		}
		sep_wipe(secret, sizeof(secret));
	}
	if (r)
		fprintf(stderr, "aurora-sep-fde: password reset failed (%s)\n", errname(r));
	else if (!o->quiet)
		printf("password reset for %s (bag uid %u) by %s\n", u.name[0] ? u.name : "bag", u.bag_uid, by);
	return r;
}

static int cmd_test(struct crypt_device *cd, const struct opts *o)
{
	char in[SECRET_MAX];
	size_t n = 0;
	int r;

	r = get_secret(o->recovery_key_file ? o->recovery_key_file : o->password_file,
		       o->recovery_key_file ? "Recovery key: " : "Password: ", 0, in, &n);
	if (r)
		return r;
	r = crypt_activate_by_token_pin(cd, o->name, SEP_SEAL_TOKEN_TYPE, CRYPT_ANY_TOKEN, in, n, NULL, 0);
	sep_wipe(in, sizeof(in));
	if (r >= 0) {
		printf("opens keyslot %d through the Secure Enclave%s%s\n", r,
		       o->name ? ", active as /dev/mapper/" : "", o->name ? o->name : "");
		return 0;
	}
	printf("refused (%s)\n", r == -ENOANO   ? "wrong password or recovery key"
				  : r == -ENOENT ? "no token opened this volume"
						 : strerror(-r));
	return r;
}

/* Removes the plain passphrase slot once a password and a recovery token
 * exist and both are assigned, as FileVault has no unlock that bypasses the
 * enclave. */
static int cmd_remove_passphrase(struct crypt_device *cd, const struct opts *o)
{
	struct fde_token t;
	char pass[SECRET_MAX];
	size_t n = 0;
	int ks, r;

	r = find_token(cd, -1, SEP_FDE_ROLE_USER, &t);
	if (r < 0)
		goto refuse;
	fde_token_free(&t);
	r = find_token(cd, -1, SEP_FDE_ROLE_RECOVERY, &t);
	if (r < 0)
		goto refuse;
	fde_token_free(&t);
	r = get_key(o->unlock_key_file, "Passphrase to remove: ", pass, &n);
	if (r)
		return r;
	ks = crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, pass, n, 0);
	sep_wipe(pass, sizeof(pass));
	if (ks < 0)
		return ks;
	for (int tok = 0; tok < 32; tok++)
		if (crypt_token_is_assigned(cd, tok, ks) == 0) {
			fprintf(stderr, "aurora-sep-fde: keyslot %d belongs to a token; not removing it\n", ks);
			return -EBUSY;
		}
	if (find_token(cd, -1, SEP_FDE_ROLE_RECOVERY, &t) >= 0) {
		int offline = t.offline_keyslot;

		fde_token_free(&t);
		if (offline == ks) {
			fprintf(stderr, "aurora-sep-fde: keyslot %d is the offline recovery keyslot; not removing it\n", ks);
			return -EBUSY;
		}
	}
	r = crypt_keyslot_destroy(cd, ks);
	if (!r && !o->quiet) {
		printf("removed passphrase keyslot %d\n", ks);
		if (find_token(cd, -1, SEP_FDE_ROLE_RECOVERY, &t) >= 0) {
			if (t.offline_keyslot < 0)
				printf("the recovery key is SEP only: this volume now opens only through this Mac's "
				       "Secure Enclave (FileVault's strict form)\n");
			fde_token_free(&t);
		}
	}
	return r;
refuse:
	fprintf(stderr, "aurora-sep-fde: enrol a password and a recovery key first\n");
	return -EPERM;
}

/*
 * The enclave's own gate, for hardware qualification: with the bag LOCKED the
 * enclave must refuse to open the sealed secret; after the password unlocks
 * it, the same request must succeed. The secret is compared to nothing and
 * never printed; it is wiped at once.
 */
#define GATE_WAIT_S 120

static int cmd_gate_check(struct crypt_device *cd, const struct opts *o)
{
	uint8_t out[SEP_FDE_SECRET_BYTES];
	char pw[SECRET_MAX];
	struct fde_state st;
	struct fde_token t;
	size_t plen = 0, n = 0;
	int locked_r, open_r, r;

	{
		struct fde_user u;

		if (target_user(o, &u) || fde_find_user_token(cd, &u, &t) < 0)
			return -ENOENT;
	}
	r = get_secret(o->password_file, "Password: ", 0, pw, &plen);
	if (r)
		goto out;
	if (fde_bag_state(t.uid, &st) < 0 && fde_bag_import(t.uid, t.bag, t.bag_len) < 0) {
		r = -EPERM;
		goto out;
	}
	/* Start from an unlocked bag, so the lock below is a real transition. */
	if (fde_bag_unlock(t.uid, pw, plen) < 0) {
		r = -EPERM;
		goto out;
	}
	fde_bag_lock(t.uid);
	/*
	 * The key store keeps a bag in its locking phase (class keys usable)
	 * for a grace period after the lock transition, whatever the reason,
	 * and reports it locked when that ends. Wait for that, bounded.
	 */
	{
		struct timespec t0, t1;
		int waited = -1;

		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (int i = 0; i < GATE_WAIT_S * 2; i++) {
			if (fde_bag_state(t.uid, &st) == 0 && st.lock_phase == 1) {
				clock_gettime(CLOCK_MONOTONIC, &t1);
				waited = (int)(t1.tv_sec - t0.tv_sec);
				break;
			}
			usleep(500000);
		}
		if (waited < 0)
			printf("gate: the enclave did not report the bag locked within %d s\n", GATE_WAIT_S);
		else
			printf("gate: the enclave reported the bag locked %d s after the lock\n", waited);
	}
	locked_r = fde_unseal(t.uid, t.record, t.record_len, t.sealed, t.sealed_len,
			      out, sizeof(out), &n);
	sep_wipe(out, sizeof(out));
	printf("gate: unseal with the bag locked: %s\n",
	       locked_r ? "REFUSED by the enclave (correct)" : "OPENED (gate FAILED)");
	r = fde_bag_unlock(t.uid, pw, plen);
	open_r = r ? r : fde_unseal(t.uid, t.record, t.record_len, t.sealed, t.sealed_len,
				    out, sizeof(out), &n);
	sep_wipe(out, sizeof(out));
	fde_bag_lock(t.uid);
	printf("gate: unseal after the password unlocked the bag: %s\n",
	       open_r ? "refused (FAILED)" : "opened (correct)");
	r = (locked_r && !open_r) ? 0 : -EIO;
	printf("gate-check: %s\n", r ? "FAIL" : "PASS");
out:
	sep_wipe(pw, sizeof(pw));
	fde_token_free(&t);
	return r;
}

static int status_one(struct crypt_device *cd, const char *device)
{
	char os[SEP_BOOT_UUID_LEN + 1];
	int found = 0, have_os = sep_boot_os_uuid(os) == 0;

	if (device)
		printf("%s: %d volume owner(s)\n", device, fde_count_owners(cd));
	for (int tok = 0; tok < FDE_TOKENS_MAX; tok++) {
		const char *type, *json;
		struct fde_token t;
		struct fde_state st;
		int ks;

		if (crypt_token_status(cd, tok, &type) == CRYPT_TOKEN_INACTIVE || !type ||
		    strcmp(type, SEP_SEAL_TOKEN_TYPE) || crypt_token_json_get(cd, tok, &json) < 0)
			continue;
		if (fde_token_parse(json, &t) < 0) {
			if (strstr(json, "\"aurora_sep_mode\""))
				printf("token %d: DAMAGED password token (ignored at unlock; remove it with "
				       "cryptsetup token remove --token-id %d)\n", tok, tok);
			continue;
		}
		found++;
		ks = token_keyslot(cd, tok);
		printf("token %d: keyslot %d, %s", tok, ks, t.role);
		if (!strcmp(t.role, SEP_FDE_ROLE_USER)) {
			int lbl = t.label[0] && strcmp(t.label, t.user);

			printf(" %s%s%s, %s", t.user, t.user[0] && lbl ? " " : "", lbl ? t.label : "",
			       t.owner != 0 ? "owner" : "unlock only");
		} else if (t.label[0]) {
			printf(" %s", t.label);
		}
		printf(", bag uid %u, bag %zu B, record %zu B, sealed %zu B", t.uid, t.bag_len,
		       t.record_len, t.sealed_len);
		if (ks < 0)
			printf(", NO KEYSLOT (damaged)");
		if (t.offline_keyslot >= 0)
			printf(", offline recovery keyslot %d", t.offline_keyslot);
		else if (!strcmp(t.role, SEP_FDE_ROLE_RECOVERY))
			printf(", SEP only (no offline keyslot)");
		if (t.os_uuid[0])
			printf(", OS install %s%s", t.os_uuid,
			       have_os && strcmp(t.os_uuid, os) ? " (another OS install)" : "");
		if (fde_bag_state(t.uid, &st) == 0)
			printf(", enclave: bag state %u, failed attempts %u\n", st.bag_state, st.failed_attempts);
		else
			printf(", enclave: bag not loaded\n");
		fde_token_free(&t);
	}
	if (!found)
		printf("no aurora-sep password tokens\n");
	return 0;
}

/* The boot record and what the gate does with it, for status and boot-chain. */
static void print_chain(const struct sep_boot_chain *c, enum sep_boot_chain_policy p)
{
	printf("boot chain: %s%s", c->state, c->advisory == 1 ? ", advisory" : "");
	if (!c->verified)
		printf(", first unverified link: %s", c->first_gap);
	printf("\nboot-chain = %s: ", sep_boot_chain_policy_name(p));
	if (c->verified)
		printf("the Secure Enclave unlocks volumes (chain verified from Stage 1 on)\n");
	else if (p == SEP_BOOT_CHAIN_REQUIRE)
		printf("the Secure Enclave unlocks nothing on this boot; volumes ask for their "
		       "passphrase or recovery key\n");
	else
		printf("the Secure Enclave unlocks volumes; each unlock logs that require would refuse it\n");
}

/* This boot's gate lines from the journal (initramfs and real root). */
static void print_gate_log(void)
{
	pid_t pid;
	int st;

	if (secure_getenv("AURORA_SEP_FDE_ROOT"))
		return;		/* a test root has no journal */
	printf("gate lines this boot (journalctl -b -t %s):\n", SEP_BOOT_LOG_IDENT);
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		execlp("journalctl", "journalctl", "-b", "-q", "--no-pager", "-o", "short-monotonic",
		       "-t", SEP_BOOT_LOG_IDENT, (char *)NULL);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) == 127)
		printf("  (journal not available)\n");
}

static void status_policy(const struct opts *o)
{
	char os[SEP_BOOT_UUID_LEN + 1];
	struct sep_boot_chain c;

	printf("recovery keys: %s\n", o->conf.recovery_sep_only ?
	       "SEP only (recovery = sep-only)" : "offline keyslot too (recovery = offline, the default)");
	sep_boot_chain_read(&c);
	print_chain(&c, sep_boot_chain_policy());
	if (!c.verified)
		print_gate_log();
	if (sep_boot_os_uuid(os) == 0)
		printf("OS install: %s\n", os);
	else
		printf("OS install: unknown (no OS identity on this boot)\n");
}

/* Keyslots that open at the passphrase prompt with no enclave: not bound to
 * an aurora-sep token, or a recovery key's offline keyslot. */
static int plain_keyslots(struct crypt_device *cd)
{
	int n = 0, max = crypt_keyslot_max(CRYPT_LUKS2);

	for (int ks = 0; ks < max; ks++) {
		crypt_keyslot_info ki = crypt_keyslot_status(cd, ks);
		int sep = 0, offline = 0;

		if (ki != CRYPT_SLOT_ACTIVE && ki != CRYPT_SLOT_ACTIVE_LAST)
			continue;
		for (int tok = 0; tok < FDE_TOKENS_MAX; tok++) {
			const char *type, *json;
			struct fde_token t;

			if (crypt_token_status(cd, tok, &type) == CRYPT_TOKEN_INACTIVE || !type ||
			    strcmp(type, SEP_SEAL_TOKEN_TYPE))
				continue;
			if (crypt_token_is_assigned(cd, tok, ks) == 0)
				sep = 1;
			if (crypt_token_json_get(cd, tok, &json) >= 0 && fde_token_parse(json, &t) >= 0) {
				if (t.offline_keyslot == ks)
					offline = 1;
				fde_token_free(&t);
			}
		}
		if (!sep || offline)
			n++;
	}
	return n;
}

/* Registered volumes that would open only through the enclave: under
 * require on an unverified boot nothing could open them. */
static int sep_only_volumes(const struct opts *o)
{
	char **v = fde_volumes_list(&o->conf);
	int bad = 0;

	for (char **p = v; v && *p; p++) {
		struct crypt_device *cd;

		if (fde_load(&cd, *p))
			continue;
		if (plain_keyslots(cd) == 0) {
			fprintf(stderr, "aurora-sep-fde: %s has no passphrase or offline recovery keyslot\n", *p);
			bad++;
		}
		crypt_free(cd);
	}
	fde_strv_free(v);
	return bad;
}

/* Rebuild the initramfs images, which carry fde.conf. */
static int regenerate_initramfs(void)
{
	const char *cmd = secure_getenv("AURORA_SEP_FDE_INITRAMFS_CMD");
	char *argv[4] = { NULL };
	pid_t pid;
	int st;

	if (cmd && *cmd) {
		argv[0] = (char *)cmd;
	} else if (access("/usr/bin/dracut", X_OK) == 0 || access("/usr/sbin/dracut", X_OK) == 0) {
		argv[0] = "dracut";
		argv[1] = "--regenerate-all";
		argv[2] = "--force";
	} else if (access("/usr/bin/mkinitcpio", X_OK) == 0) {
		argv[0] = "mkinitcpio";
		argv[1] = "-P";
	} else {
		fprintf(stderr, "aurora-sep-fde: no dracut or mkinitcpio here; rebuild the initramfs yourself "
			"(it carries fde.conf)\n");
		return -ENOENT;
	}
	printf("rebuilding the initramfs: %s%s%s%s%s\n", argv[0], argv[1] ? " " : "", argv[1] ? argv[1] : "",
	       argv[2] ? " " : "", argv[2] ? argv[2] : "");
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0)
		return -errno;
	return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -EIO;
}

/*
 * aurora-sep-fde boot-chain [audit | require [--force]] [--no-initramfs]
 * With no mode: what the gate decides on this boot. A mode writes fde.conf
 * and rebuilds the initramfs. require is refused unless this boot's chain is
 * verified from an enforcing Stage 1 on (state verified, not advisory): on a
 * Mac that does not boot that way every boot would ask for the passphrase.
 * --force skips that check (lab testing); it never switches a registered
 * volume that only the enclave can open.
 */
static int cmd_boot_chain(const struct opts *o, const char *mode)
{
	enum sep_boot_chain_policy want, have = sep_boot_chain_policy();
	char conf[4096];
	struct sep_boot_chain c;
	struct stat sb;
	int r;

	sep_boot_chain_read(&c);
	if (!mode || !strcmp(mode, "show")) {
		print_chain(&c, have);
		printf("require can be switched on here: %s\n", c.verified ? "yes" :
		       "no (needs a boot verified from an enforcing Stage 1 on; --force for lab tests)");
		return 0;
	}
	if (!strcmp(mode, "audit") || !strcmp(mode, "warn"))
		want = SEP_BOOT_CHAIN_AUDIT;
	else if (!strcmp(mode, "require"))
		want = SEP_BOOT_CHAIN_REQUIRE;
	else
		die_usage();
	if (want == SEP_BOOT_CHAIN_REQUIRE && !c.verified) {
		if (!o->force) {
			fprintf(stderr,
				"aurora-sep-fde: refusing boot-chain = require: this boot's chain is %s%s "
				"(first unverified link: %s).\n"
				"With require, every boot that is not verified from an enforcing Stage 1 on asks "
				"for the passphrase or recovery key. Switch it on after this Mac boots verified "
				"(enforcing Stage 1, signed UKI); --force switches anyway (lab testing).\n",
				c.state, c.advisory == 1 ? ", advisory" : "", c.first_gap);
			return -EPERM;
		}
		if (sep_only_volumes(o)) {
			fprintf(stderr, "aurora-sep-fde: refusing boot-chain = require even with --force: on this "
				"unverified boot nothing could open the volume(s) above; add a passphrase or an "
				"offline recovery key first\n");
			return -EPERM;
		}
		fprintf(stderr, "aurora-sep-fde: --force: boot-chain = require on a boot whose chain is %s; "
			"until this Mac boots verified the enclave unlocks no volume\n", c.state);
	}
	sep_boot_conf_path(conf, sizeof(conf));
	if (lstat(conf, &sb) == 0 && S_ISLNK(sb.st_mode)) {
		fprintf(stderr, "aurora-sep-fde: %s is a link (managed by the system configuration, e.g. "
			"NixOS); set boot-chain there\n", conf);
		return -EROFS;
	}
	if (want == have) {
		printf("boot-chain is already %s\n", sep_boot_chain_policy_name(want));
	} else {
		r = sep_boot_chain_policy_write(want);
		if (r) {
			fprintf(stderr, "aurora-sep-fde: cannot write %s (%s)\n", conf, strerror(-r));
			return r;
		}
		printf("boot-chain = %s in %s\n", sep_boot_chain_policy_name(want), conf);
	}
	if (o->no_initramfs) {
		printf("initramfs not rebuilt (--no-initramfs): the root volume's unlock keeps the old "
		       "policy until it is\n");
		return 0;
	}
	r = regenerate_initramfs();
	if (r && want != have) {
		sep_boot_chain_policy_write(have);
		fprintf(stderr, "aurora-sep-fde: rebuilding the initramfs failed; boot-chain is back to %s\n",
			sep_boot_chain_policy_name(have));
	}
	return r;
}

static int cmd_status(struct crypt_device *cd, const struct opts *o)
{
	char **v;

	status_policy(o);
	if (cd)
		return status_one(cd, NULL);
	v = fde_volumes_list(&o->conf);
	for (char **p = v; v && *p; p++) {
		struct crypt_device *c2;

		if (fde_load(&c2, *p)) {
			printf("%s: not available\n", *p);
			continue;
		}
		status_one(c2, *p);
		crypt_free(c2);
	}
	if (!v || !*v)
		printf("no registered volumes (%s)\n", o->conf.volumes_file);
	fde_strv_free(v);
	return 0;
}

/* Recovery tokens get their own bag uid per volume, so two volumes can have
 * recovery keys made in the same boot. */
static long recovery_bag_uid(struct crypt_device *cd, const struct fde_conf *c, long avoid)
{
	const char *uuid = crypt_get_uuid(cd);
	uint32_t h = 2166136261u;
	long u;

	for (const char *p = uuid ? uuid : ""; *p; p++)
		h = (h ^ (uint8_t)*p) * 16777619u;
	u = (long)c->bag_uid_base - 1 - (long)(h % 9000);
	/* A replacement takes the other uid of the pair: the enclave keeps the
	 * old bag until reboot and cannot make a second one under its uid. */
	if (u == avoid)
		u = (long)c->bag_uid_base - 1 - (long)((h + 4500) % 9000);
	return u;
}

/*
 * A recovery key for the volume, offline (default) or SEP only. With
 * --replace an existing one is replaced: the new key is made first, then the
 * old token and its keyslots go. The existing key to add keyslots with is
 * --unlock-key-file, else a volume owner's password (installs where the
 * installer passphrase was removed).
 */
static int cmd_recovery(struct crypt_device *cd, struct opts *o)
{
	uint8_t secret[SEP_FDE_SECRET_BYTES];
	char have[SEP_FDE_PASS_LEN + 1];
	struct fde_token old;
	struct fde_user auth;
	struct fde_state st;
	int old_tok, old_ks = -1, old_off = -1, use_auth = 0, r;
	long old_uid = -1;

	old_tok = find_token(cd, -1, SEP_FDE_ROLE_RECOVERY, &old);
	if (old_tok >= 0) {
		old_ks = token_keyslot(cd, old_tok);
		old_off = old.offline_keyslot;
		old_uid = old.uid;
		fde_token_free(&old);
		if (!o->replace) {
			fprintf(stderr, "aurora-sep-fde: this volume has a recovery key; --replace makes a new one "
				"and removes the old one\n");
			return -EEXIST;
		}
	}
	if (o->uid < 0) {
		o->uid = recovery_bag_uid(cd, &o->conf, old_uid);
		/* Held since a failed attempt this boot: take the other uid. */
		if (old_tok < 0 && fde_bag_state((uint32_t)o->uid, &st) == 0)
			o->uid = recovery_bag_uid(cd, &o->conf, o->uid);
	}
	if (!o->unlock_key_file && (o->auth_user || o->auth_password_file || old_tok >= 0)) {
		r = authorize(cd, o, secret, &auth);
		if (r)
			return r;
		sep_hex_encode(secret, SEP_FDE_SECRET_BYTES, have, sizeof(have));
		sep_wipe(secret, sizeof(secret));
		use_auth = 1;
	}
	r = cmd_enroll(cd, o, 1, use_auth ? have : NULL, use_auth ? SEP_FDE_PASS_LEN : 0);
	sep_wipe(have, sizeof(have));
	if (r || old_tok < 0)
		return r;
	r = crypt_token_json_set(cd, old_tok, NULL);
	if (r >= 0 && old_off >= 0 && old_off != old_ks)
		r = crypt_keyslot_destroy(cd, old_off);
	if (r >= 0 && old_ks >= 0)
		r = crypt_keyslot_destroy(cd, old_ks);
	if (r < 0) {
		fprintf(stderr, "aurora-sep-fde: the new recovery key works, but removing the old one failed (%s)\n",
			strerror(-r));
		return r;
	}
	if (!o->quiet)
		printf("old recovery key removed (token %d, keyslot %d%s)\n", old_tok, old_ks,
		       old_off >= 0 ? " and its offline keyslot" : "");
	return 0;
}

static int cmd_needs_bag_lock(const char *cmd)
{
	return !strcmp(cmd, "enroll") ||
	       !strcmp(cmd, "add-user") ||
	       !strcmp(cmd, "change-password") ||
	       !strcmp(cmd, "reset-password") ||
	       !strcmp(cmd, "passwd-hook") ||
	       !strcmp(cmd, "sync");
}

static int cmd_mutates_volume(const char *cmd)
{
	return !strcmp(cmd, "enroll") ||
	       !strcmp(cmd, "recovery") ||
	       !strcmp(cmd, "add-user") ||
	       !strcmp(cmd, "remove-user") ||
	       !strcmp(cmd, "set-owner") ||
	       !strcmp(cmd, "reset-password") ||
	       !strcmp(cmd, "remove-passphrase");
}

int main(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "uid", required_argument, NULL, 'u' },
		{ "user", required_argument, NULL, 'U' },
		{ "auth-user", required_argument, NULL, 'A' },
		{ "auth-password-file", required_argument, NULL, 'a' },
		{ "owner", no_argument, NULL, 'O' },
		{ "no-owner", no_argument, NULL, 'X' },
		{ "label", required_argument, NULL, 'l' },
		{ "unlock-key-file", required_argument, NULL, 'k' },
		{ "password-file", required_argument, NULL, 'p' },
		{ "old-file", required_argument, NULL, 'o' },
		{ "new-file", required_argument, NULL, 'n' },
		{ "recovery-key-file", required_argument, NULL, 'r' },
		{ "name", required_argument, NULL, 'N' },
		{ "quiet", no_argument, NULL, 'q' },
		{ "sep-only", no_argument, NULL, 'S' },
		{ "offline", no_argument, NULL, 'F' },
		{ "replace", no_argument, NULL, 'R' },
		{ "force", no_argument, NULL, 'f' },
		{ "no-initramfs", no_argument, NULL, 'I' },
		{ NULL, 0, NULL, 0 },
	};
	struct opts o = { .uid = -1, .owner = -1 };
	struct crypt_device *cd = NULL;
	struct fde_bag_lock block = { 0 };
	struct fde_vol_lock vlock = { .slot = -1 };
	int c, r, need_dev;

	if (argc < 2)
		die_usage();
	o.cmd = argv[1];
	optind = 2;
	while ((c = getopt_long(argc, argv, "q", lo, NULL)) != -1) {
		switch (c) {
		case 'u': o.uid = strtol(optarg, NULL, 10); break;
		case 'U': o.user = optarg; break;
		case 'A': o.auth_user = optarg; break;
		case 'a': o.auth_password_file = optarg; break;
		case 'O': o.owner = 1; break;
		case 'X': o.owner = 0; break;
		case 'l': o.label = optarg; break;
		case 'k': o.unlock_key_file = optarg; break;
		case 'p': o.password_file = optarg; break;
		case 'o': o.old_file = optarg; break;
		case 'n': o.new_file = optarg; break;
		case 'r': o.recovery_key_file = optarg; break;
		case 'N': o.name = optarg; break;
		case 'q': o.quiet = 1; break;
		case 'S': o.sep_only = 1; break;
		case 'F': o.offline = 1; break;
		case 'R': o.replace = 1; break;
		case 'f': o.force = 1; break;
		case 'I': o.no_initramfs = 1; break;
		default: die_usage();
		}
	}
	if (!strcmp(o.cmd, "passwd-hook"))
		fde_set_lock_timeout_ms(FDE_LOCK_TIMEOUT_PASSWD_HOOK_MS);
	r = fde_conf_load(&o.conf);
	if (r)
		fprintf(stderr, "aurora-sep-fde: cannot read the configuration (%s)\n", strerror(-r));
	if (o.sep_only && o.offline) {
		fprintf(stderr, "aurora-sep-fde: --sep-only and --offline exclude each other\n");
		return 2;
	}
	/* recovery = sep-only in fde.conf, unless --offline asks otherwise */
	if (o.conf.recovery_sep_only && !o.offline)
		o.sep_only = 1;
	need_dev = strcmp(o.cmd, "change-password") && strcmp(o.cmd, "passwd-hook") &&
		   strcmp(o.cmd, "sync") && strcmp(o.cmd, "status") && strcmp(o.cmd, "boot-chain");
	if (!strcmp(o.cmd, "boot-chain")) {
		if (argc - optind > 1)
			die_usage();
		return cmd_boot_chain(&o, optind < argc ? argv[optind] : NULL) ? 1 : 0;
	}
	if (optind == argc - 1)
		o.device = argv[optind];
	else if (optind != argc || need_dev)
		die_usage();
	if (o.user && strcmp(o.cmd, "recovery")) {
		struct fde_user u;

		if (fde_user_lookup(&o.conf, o.user, &u)) {
			fprintf(stderr, "aurora-sep-fde: no user '%s'\n", o.user);
			return 1;
		}
		o.uid = u.bag_uid;
	}
	if (o.device && strcmp(o.cmd, "change-password") && strcmp(o.cmd, "passwd-hook") &&
	    strcmp(o.cmd, "sync")) {
		if (cmd_mutates_volume(o.cmd)) {
			char locked_uuid[37], sdir_buf[4096];
			const char *sdir, *cur_uuid;

			r = fde_probe_luks_uuid(o.device, locked_uuid);
			if (r < 0) {
				fprintf(stderr, "aurora-sep-fde: %s is not a LUKS2 volume (%s)\n",
					o.device, strerror(-r));
				return 1;
			}
			sdir = fde_resolve_state_dir(sdir_buf, sizeof(sdir_buf));
			if (cmd_needs_bag_lock(o.cmd)) {
				r = fde_bag_lock_acquire(sdir, &block);
				if (r < 0) {
					fprintf(stderr,
						"aurora-sep-fde: failed to acquire global bag lock before %s (%s%s)\n",
						o.cmd, strerror(-r),
						r == -ETIMEDOUT ? "; another aurora-sep process may be running or waiting at a password prompt" : "");
					return r == -ETIMEDOUT ? FDE_EXIT_TIMEOUT : FDE_EXIT_ERROR;
				}
			}
			r = fde_vol_lock_acquire(sdir, locked_uuid, &vlock);
			if (r < 0) {
				fprintf(stderr,
					"aurora-sep-fde: failed to acquire exclusive volume lock for %s (%s%s)\n",
					o.device, strerror(-r),
					r == -ETIMEDOUT ? "; another aurora-sep process may be running or waiting at a password prompt" : "");
				fde_bag_lock_release(&block);
				return r == -ETIMEDOUT ? FDE_EXIT_TIMEOUT : FDE_EXIT_ERROR;
			}
			/* Load the LUKS2 header fresh AFTER acquiring the lock(s). */
			r = load(&cd, o.device);
			if (r < 0) {
				fprintf(stderr, "aurora-sep-fde: %s is not a LUKS2 volume (%s)\n",
					o.device, strerror(-r));
				fde_vol_lock_release(&vlock);
				fde_bag_lock_release(&block);
				return 1;
			}
			cur_uuid = crypt_get_uuid(cd);
			if (!cur_uuid || strcasecmp(cur_uuid, locked_uuid) != 0) {
				fprintf(stderr,
					"aurora-sep-fde: REFUSED: volume UUID changed while waiting for lock on %s\n",
					o.device);
				crypt_free(cd);
				fde_vol_lock_release(&vlock);
				fde_bag_lock_release(&block);
				return 1;
			}
		} else {
			r = load(&cd, o.device);
			if (r < 0) {
				fprintf(stderr, "aurora-sep-fde: %s is not a LUKS2 volume (%s)\n",
					o.device, strerror(-r));
				return 1;
			}
		}
	}
	if (!strcmp(o.cmd, "enroll"))
		r = cmd_enroll_user(cd, &o);
	else if (!strcmp(o.cmd, "recovery")) {
		r = cmd_recovery(cd, &o);
		if (!r)
			fde_volumes_add(&o.conf, o.device);
	} else if (!strcmp(o.cmd, "add-user"))
		r = cmd_add_user(cd, &o);
	else if (!strcmp(o.cmd, "remove-user"))
		r = cmd_remove_user(cd, &o);
	else if (!strcmp(o.cmd, "set-owner"))
		r = cmd_set_owner(cd, &o);
	else if (!strcmp(o.cmd, "change-password"))
		r = cmd_change(&o);
	else if (!strcmp(o.cmd, "passwd-hook"))
		r = cmd_passwd_hook(&o);
	else if (!strcmp(o.cmd, "sync"))
		r = cmd_sync(&o);
	else if (!strcmp(o.cmd, "reset-password"))
		r = cmd_reset(cd, &o);
	else if (!strcmp(o.cmd, "test"))
		r = cmd_test(cd, &o);
	else if (!strcmp(o.cmd, "remove-passphrase"))
		r = cmd_remove_passphrase(cd, &o);
	else if (!strcmp(o.cmd, "gate-check"))
		r = cmd_gate_check(cd, &o);
	else if (!strcmp(o.cmd, "status"))
		r = cmd_status(cd, &o);
	else
		die_usage();
	if (cd)
		crypt_free(cd);
	fde_vol_lock_release(&vlock);
	fde_bag_lock_release(&block);
	if (!r)
		return FDE_EXIT_OK;
	if (r == -ETIMEDOUT)
		return FDE_EXIT_TIMEOUT;
	if (r == -FDE_ERR_PARTIAL)
		return FDE_EXIT_PARTIAL;
	return FDE_EXIT_ERROR;
}
