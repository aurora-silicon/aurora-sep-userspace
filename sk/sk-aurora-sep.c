// SPDX-License-Identifier: MIT
/*
 * OpenSSH security-key provider for keys that live in the Apple Secure
 * Enclave (/dev/sep-key, Aurora kernels).
 *
 *   ssh-keygen -t ecdsa-sk -w /usr/lib64/libaurora-sep-sk.so
 *
 * The enclave creates a P-256 key and keeps the private half. The opaque
 * handle the kernel returns becomes the security-key "key handle", which
 * OpenSSH stores in the private key file and hands back for every signature.
 * The handle works only on the Mac that made it.
 *
 * Signatures follow the FIDO/U2F layout OpenSSH verifies for
 * sk-ecdsa-sha2-nistp256@openssh.com:
 *   ECDSA-P256( SHA-256( SHA-256(application) || flags || counter || SHA-256(data) ) )
 * The enclave signs that outer digest.
 *
 * User presence: a key that asks for presence or verification (the default for
 * ecdsa-sk keys) gets an access policy the Secure Enclave enforces, as macOS's
 * SecAccessControl flags do. AURORA_SEP_SK_POLICY at enrolment picks it:
 *   presence     Touch ID or your login password (.userPresence;
 *                the default). Created under the caller's own user key bag via
 *                SEP_KEY_CREATE_USER on /dev/sep-key version 4 with
 *                SEP_KEY_FEATURE_PASSWORD. When Touch ID fails, is locked out,
 *                or times out, the provider returns SSH_SK_ERR_PIN_REQUIRED so
 *                OpenSSH can prompt for the login password and sign via
 *                SEP_KEY_SIGN_PASSWORD. Nothing stands in for it when absent.
 *   current-set  only the fingers enrolled now (.biometryCurrentSet);
 *                enrolling or removing a finger makes the key unusable.
 *                Created via SEP_KEY_CREATE (root only on current kernels).
 *   any          any enrolled finger, now or later (.biometryAny).
 *                Created via SEP_KEY_CREATE (root only on current kernels).
 *   passcode     password only (.devicePasscode; reserved).
 * An explicit or unknown policy, or one the kernel does not offer, fails the
 * enrolment without weakening. On a version 1 kernel (no enclave-enforced
 * policies offered), creating a new key that asks for presence or verification
 * is refused; -O no-touch-required keys remain allowed, and existing version 1
 * keys continue to sign via fprintd-verify on the host. docs/ssh-sk.md has
 * the details.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "sk-api.h"
#include "sep-key.h"

#define SK_EXPORT __attribute__((visibility("default")))

static void dbg(const char *fmt, ...)
{
	va_list ap;

	if (!getenv("AURORA_SEP_SK_DEBUG"))
		return;
	va_start(ap, fmt);
	fputs("aurora-sep-sk: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("aurora-sep-sk: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static int sha256(const void *a, size_t alen, uint8_t out[32])
{
	unsigned int n = 32;

	return EVP_Digest(a, alen, out, &n, EVP_sha256(), NULL) == 1 && n == 32 ? 0 : -1;
}

/* Handle header layout from drivers/soc/apple/key.rs. */
#define SEP_HANDLE_HDR_V1	12
#define SEP_HANDLE_HDR_V2	16
#define SEP_HANDLE_BIOMETRY	0x01
#define SEP_HANDLE_BIOMETRY_ANY	0x02
#define SEP_HANDLE_USER_BAG	0x04
#define SEP_HANDLE_USER_PLAIN	0x08
#define SEP_BAG_MIN_UID		10u

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int valid_v1_handle(const uint8_t *h, size_t len)
{
	return len > SEP_HANDLE_HDR_V1 && len <= SEP_KEY_HANDLE_MAX &&
	       memcmp(h, "SEPK", 4) == 0 && h[4] == 1 &&
	       h[6] == 0 && h[7] == 0 &&
	       get_le32(h + 8) == len - SEP_HANDLE_HDR_V1;
}

static int is_v2_handle(const uint8_t *h, size_t len)
{
	return len >= 5 && memcmp(h, "SEPK", 4) == 0 && h[4] == 2;
}

/*
 * Exact v2 gated user-bag header ("SEPK", 2, 0x04, 0, 0, blob_len, uid, blob)
 * for the calling user. Refuses plain user-bag handles (0x0c), non-zero
 * reserved bytes, mismatched lengths, and handles stamped for another uid.
 */
static int user_presence_handle(const uint8_t *h, size_t len)
{
	return len > SEP_HANDLE_HDR_V2 && len <= SEP_KEY_HANDLE_MAX &&
	       memcmp(h, "SEPK", 4) == 0 && h[4] == 2 &&
	       h[5] == SEP_HANDLE_USER_BAG &&
	       h[6] == 0 && h[7] == 0 &&
	       get_le32(h + 8) == len - SEP_HANDLE_HDR_V2 &&
	       get_le32(h + 12) == (uint32_t)geteuid();
}

/*
 * Whether the handle carries an access-control policy the Secure Enclave
 * enforces itself, so no host presence check is needed:
 *   v1 header ("SEPK", 1, flags, ...): bit 0 (biometric ACL)
 *   v2 header ("SEPK", 2, 0x04, ...): gated user-bag ACL for this user
 */
static int enclave_enforced(const uint8_t *handle, size_t len)
{
	if (user_presence_handle(handle, len))
		return 1;
	if (valid_v1_handle(handle, len))
		return (handle[5] & SEP_HANDLE_BIOMETRY) != 0;
	return 0;
}

/* ---------- backend: the enclave, or software keys in test builds ---------- */

#ifndef AURORA_SEP_SK_TEST

static int open_device(void)
{
	const char *path = getenv("AURORA_SEP_SK_DEVICE");
	int fd = open(path && *path ? path : SEP_KEY_DEVICE, O_RDWR | O_CLOEXEC);

	if (fd < 0)
		dbg("open %s: %s", path && *path ? path : SEP_KEY_DEVICE, strerror(errno));
	return fd;
}

static int device_error(int err)
{
	switch (err) {
	case ENOENT:
	case ENODEV:
	case ENXIO:
		return SSH_SK_ERR_DEVICE_NOT_FOUND;
	case EKEYREJECTED:
		say("the Secure Enclave refused this key: it was made on another Mac or by an earlier Linux install");
		return SSH_SK_ERR_GENERAL;
	case EACCES:
	case EPERM:
		say("no access to %s (is your user in the sep-key group?)", SEP_KEY_DEVICE);
		return SSH_SK_ERR_DEVICE_NOT_FOUND;
	default:
		return SSH_SK_ERR_GENERAL;
	}
}

/*
 * Query SEP_KEY_CREATE_* policies the kernel can enforce. Returns 0 on success
 * (*offered is 0 on a version 1 kernel or when SEP_KEY_GET_INFO is not
 * supported), or an SSH_SK_ERR_* code if /dev/sep-key could not be opened or
 * queried.
 *
 * Real kernels never accept USER_PRESENCE or DEVICE_PASSCODE on SEP_KEY_CREATE;
 * user-presence keys exist only through SEP_KEY_CREATE_USER when version >= 4
 * and info.features carries SEP_KEY_FEATURE_PASSWORD.
 */
static int backend_create_flags(uint32_t *offered)
{
	struct sep_key_info info = { 0 };
	int fd = open_device();
	int ret = 0;

	*offered = 0;
	if (fd < 0)
		return device_error(errno);
	if (ioctl(fd, SEP_KEY_GET_INFO, &info) != 0) {
		if (errno != ENOTTY && errno != EINVAL)
			ret = device_error(errno);
	} else if (info.version >= 2) {
		*offered = info.flags_supported &
			   (SEP_KEY_CREATE_BIOMETRY_CURRENT_SET | SEP_KEY_CREATE_BIOMETRY_ANY);
		if (info.version >= 4 && (info.features & SEP_KEY_FEATURE_PASSWORD))
			*offered |= SEP_KEY_CREATE_USER_PRESENCE;
	}
	close(fd);
	return ret;
}

/*
 * Verify that the returned "SEPK" handle carries exactly the requested enclave
 * access-control policy. A different one is refused even if it is stricter: a
 * current-set key returned for any would stop working for good when a finger is
 * enrolled or removed, which the user did not ask for. Ref-key handles from
 * /dev/sep-key are stateless wrapped blobs (there is no delete ioctl and no
 * slot allocated in the enclave store), so discarding a rejected handle leaves
 * no orphan key behind in the enclave.
 */
static int handle_matches_policy(uint32_t requested, const uint8_t *handle, size_t len)
{
	switch (requested) {
	case 0:
		return valid_v1_handle(handle, len) && handle[5] == 0;
	case SEP_KEY_CREATE_BIOMETRY_CURRENT_SET:
		return valid_v1_handle(handle, len) && handle[5] == SEP_HANDLE_BIOMETRY;
	case SEP_KEY_CREATE_BIOMETRY_ANY:
		return valid_v1_handle(handle, len) &&
		       handle[5] == (SEP_HANDLE_BIOMETRY | SEP_HANDLE_BIOMETRY_ANY);
	case SEP_KEY_CREATE_USER_PRESENCE:
		return user_presence_handle(handle, len);
	case SEP_KEY_CREATE_DEVICE_PASSCODE:
	default:
		return 0;
	}
}

static int backend_create_user(int fd, uint8_t pub[SEP_KEY_PUB_LEN], uint8_t **handle,
			       size_t *handle_len)
{
	struct sep_key_create_user *ureq;
	int ret;

	ureq = calloc(1, sizeof(*ureq));
	if (!ureq)
		return SSH_SK_ERR_GENERAL;
	ureq->flags = SEP_KEY_CREATE_USER_PRESENCE;
	ureq->uid = (uint32_t)geteuid();
	if (ioctl(fd, SEP_KEY_CREATE_USER, ureq) != 0) {
		int err = errno;

		dbg("SEP_KEY_CREATE_USER: %s", strerror(err));
		switch (err) {
		case EINVAL:
			if (ureq->uid < SEP_BAG_MIN_UID) {
				say("cannot create a presence key for uid %u: per-user Secure "
				    "Enclave key bags exist only for regular user accounts "
				    "(uid >= %u); run as your own user, or set "
				    "AURORA_SEP_SK_POLICY=current-set or any as root",
				    ureq->uid, SEP_BAG_MIN_UID);
				ret = SSH_SK_ERR_UNSUPPORTED;
			} else {
				say("invalid Secure Enclave user-bag key request for uid %u",
				    ureq->uid);
				ret = SSH_SK_ERR_GENERAL;
			}
			break;
		case EPERM:
			say("not allowed to create a key under uid %u's Secure Enclave user key bag",
			    ureq->uid);
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENOTTY:
		case EOPNOTSUPP:
			say("this kernel does not support per-user Secure Enclave key bags");
			ret = SSH_SK_ERR_UNSUPPORTED;
			break;
		case ENOENT:
			say("no Secure Enclave user key bag exists for uid %u (create and unlock "
			    "your user key bag first)", ureq->uid);
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EACCES:
		case EKEYREJECTED:
			say("your Secure Enclave user key bag is locked (log in again to unlock it)");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EIO:
			say("the Secure Enclave could not create a key under uid %u's user key bag: "
			    "no user key bag exists for this account or the bag is locked (log in "
			    "again to unlock it)", ureq->uid);
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENODEV:
			say("the Secure Enclave key store is not ready");
			ret = SSH_SK_ERR_DEVICE_NOT_FOUND;
			break;
		default:
			say("the Secure Enclave could not create a presence key under uid %u's "
			    "user key bag (%s)", ureq->uid, strerror(err));
			ret = SSH_SK_ERR_GENERAL;
			break;
		}
		goto out;
	}
	if (ureq->handle_len == 0 || ureq->handle_len > SEP_KEY_HANDLE_MAX ||
	    ureq->public_key[0] != 0x04) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	if (!handle_matches_policy(SEP_KEY_CREATE_USER_PRESENCE, ureq->handle, ureq->handle_len)) {
		say("refusing key handle: kernel did not enforce the requested enclave policy (0x%x)",
		    SEP_KEY_CREATE_USER_PRESENCE);
		ret = SSH_SK_ERR_UNSUPPORTED;
		goto out;
	}
	*handle = malloc(ureq->handle_len);
	if (!*handle) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	memcpy(*handle, ureq->handle, ureq->handle_len);
	*handle_len = ureq->handle_len;
	memcpy(pub, ureq->public_key, SEP_KEY_PUB_LEN);
	ret = 0;
out:
	OPENSSL_cleanse(ureq, sizeof(*ureq));
	free(ureq);
	return ret;
}

static int backend_create(uint8_t pub[SEP_KEY_PUB_LEN], uint8_t **handle, size_t *handle_len,
			  uint32_t flags)
{
	struct sep_key_create *req;
	int fd, ret;

	fd = open_device();
	if (fd < 0)
		return device_error(errno);
	if (flags == SEP_KEY_CREATE_USER_PRESENCE) {
		ret = backend_create_user(fd, pub, handle, handle_len);
		close(fd);
		return ret;
	}
	req = calloc(1, sizeof(*req));
	if (!req) {
		close(fd);
		return SSH_SK_ERR_GENERAL;
	}
	req->flags = flags;
	if (ioctl(fd, SEP_KEY_CREATE, req) != 0) {
		int err = errno;

		dbg("SEP_KEY_CREATE: %s", strerror(err));
		switch (err) {
		case EPERM:
			say("this kernel lets only root create current-set, any, or "
			    "no-touch-required keys; use the default presence policy "
			    "(under your user key bag) or run as root");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EOPNOTSUPP:
			say("this kernel does not support key policy 0x%x", flags);
			ret = SSH_SK_ERR_UNSUPPORTED;
			break;
		case ENODEV:
			say("the Secure Enclave key store or Touch ID is not ready");
			ret = SSH_SK_ERR_DEVICE_NOT_FOUND;
			break;
		default:
			say("the Secure Enclave could not create the key (%s)", strerror(err));
			ret = SSH_SK_ERR_GENERAL;
			break;
		}
		goto out;
	}
	if (req->handle_len == 0 || req->handle_len > SEP_KEY_HANDLE_MAX ||
	    req->public_key[0] != 0x04) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	if (!handle_matches_policy(flags, req->handle, req->handle_len)) {
		say("refusing key handle: kernel did not enforce the requested enclave policy (0x%x)",
		    flags);
		ret = SSH_SK_ERR_UNSUPPORTED;
		goto out;
	}
	*handle = malloc(req->handle_len);
	if (!*handle) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	memcpy(*handle, req->handle, req->handle_len);
	*handle_len = req->handle_len;
	memcpy(pub, req->public_key, SEP_KEY_PUB_LEN);
	ret = 0;
out:
	OPENSSL_cleanse(req, sizeof(*req));
	free(req);
	close(fd);
	return ret;
}

static int backend_sign_password(const uint8_t *handle, size_t handle_len,
				 const uint8_t digest[32], uint8_t *der, size_t *der_len,
				 const char *pin)
{
	struct sep_key_sign_password *pw = NULL;
	size_t n;
	int fd, ioctl_rc, err, ret = SSH_SK_ERR_GENERAL;

	if (!*pin) {
		say("empty password refused");
		return SSH_SK_ERR_PIN_REQUIRED;
	}
	n = strnlen(pin, SEP_KEY_PASSWORD_MAX + 1);
	if (n > SEP_KEY_PASSWORD_MAX) {
		say("password is too long (maximum %u bytes)", (unsigned)SEP_KEY_PASSWORD_MAX);
		return SSH_SK_ERR_GENERAL;
	}
	fd = open_device();
	if (fd < 0)
		return device_error(errno);
	pw = calloc(1, sizeof(*pw));
	if (!pw) {
		close(fd);
		return SSH_SK_ERR_GENERAL;
	}
	pw->sign.handle_len = (uint32_t)handle_len;
	memcpy(pw->sign.handle, handle, handle_len);
	memcpy(pw->sign.digest, digest, 32);
	pw->password.len = (uint32_t)n;
	memcpy(pw->password.bytes, pin, n);

	ioctl_rc = ioctl(fd, SEP_KEY_SIGN_PASSWORD, pw);
	err = errno;
	OPENSSL_cleanse(&pw->password, sizeof(pw->password));

	if (ioctl_rc != 0) {
		dbg("SEP_KEY_SIGN_PASSWORD: %s", strerror(err));
		switch (err) {
		case EACCES:
			say("the Secure Enclave refused the password (wrong password, password "
			    "lockout, or user key bag missing/locked)");
			/*
			 * Maps to SSH_ERR_KEY_WRONG_PASSPHRASE in OpenSSH (matching sk-usbhid.c
			 * on FIDO_ERR_PIN_INVALID). Both ssh and ssh-agent guard retry on
			 * (!retried && pin == NULL), so this ends cleanly without looping.
			 */
			ret = SSH_SK_ERR_PIN_REQUIRED;
			break;
		case EKEYREJECTED:
			say("the Secure Enclave refused this key: your user key bag is locked "
			    "(log in again to unlock it) or the key was made on another Mac or "
			    "Linux install");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENOENT:
			say("no Secure Enclave user key bag exists for your account");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EPERM:
			say("this key belongs to another user's Secure Enclave key bag");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENOTTY:
		case EOPNOTSUPP:
			say("this kernel does not support password signing for Secure Enclave keys");
			ret = SSH_SK_ERR_UNSUPPORTED;
			break;
		case ENODEV:
			say("the Secure Enclave key store is not ready");
			ret = SSH_SK_ERR_DEVICE_NOT_FOUND;
			break;
		case ETIMEDOUT:
			say("the Secure Enclave timed out");
			ret = SSH_SK_ERR_GENERAL;
			break;
		default:
			say("the Secure Enclave could not sign with the password (%s)",
			    strerror(err));
			ret = SSH_SK_ERR_GENERAL;
			break;
		}
		goto out;
	}
	if (pw->sign.sig_len == 0 || pw->sign.sig_len > SEP_KEY_SIG_MAX) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	memcpy(der, pw->sign.signature, pw->sign.sig_len);
	*der_len = pw->sign.sig_len;
	ret = 0;
out:
	OPENSSL_cleanse(pw, sizeof(*pw));
	free(pw);
	close(fd);
	return ret;
}

static int backend_sign(const uint8_t *handle, size_t handle_len, const uint8_t digest[32],
			uint8_t *der, size_t *der_len, const char *pin)
{
	struct sep_key_sign *req;
	int fd, ret, is_user;

	if (handle_len == 0 || handle_len > SEP_KEY_HANDLE_MAX)
		return SSH_SK_ERR_GENERAL;
	is_user = user_presence_handle(handle, handle_len);
	if (is_user && pin != NULL)
		return backend_sign_password(handle, handle_len, digest, der, der_len, pin);

	fd = open_device();
	if (fd < 0)
		return device_error(errno);
	req = calloc(1, sizeof(*req));
	if (!req) {
		close(fd);
		return SSH_SK_ERR_GENERAL;
	}
	req->handle_len = (uint32_t)handle_len;
	memcpy(req->handle, handle, handle_len);
	memcpy(req->digest, digest, 32);
	if (ioctl(fd, SEP_KEY_SIGN, req) != 0) {
		int err = errno;

		dbg("SEP_KEY_SIGN: %s", strerror(err));
		switch (err) {
		case ETIMEDOUT:
			if (is_user) {
				say("Touch ID timed out (no touch in time); enter your login "
				    "password at the PIN prompt");
				ret = SSH_SK_ERR_PIN_REQUIRED;
			} else {
				say("Touch ID timed out (no touch in time); the Secure Enclave "
				    "did not sign");
				ret = SSH_SK_ERR_GENERAL;
			}
			break;
		case EACCES:
			if (is_user) {
				say("Touch ID did not match, is locked out, or is not ready for "
				    "your user key bag; enter your login password at the PIN "
				    "prompt");
				ret = SSH_SK_ERR_PIN_REQUIRED;
			} else {
				say("no Touch ID match or Touch ID is locked out; the Secure "
				    "Enclave did not sign");
				ret = SSH_SK_ERR_GENERAL;
			}
			break;
		case EKEYREJECTED:
			if (is_user)
				say("the Secure Enclave refused this key: your user key bag is "
				    "locked (log in again to unlock it) or the key was made on "
				    "another Mac or Linux install");
			else
				say("the Secure Enclave refused this key: it was made on another "
				    "Mac or by an earlier Linux install");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENOENT:
			say("no Secure Enclave user key bag exists for your account");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EPERM:
			say("this key belongs to another user's Secure Enclave key bag");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ECANCELED:
			say("Touch ID request was cancelled");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EBUSY:
		case EAGAIN:
			say("Touch ID sensor is busy with another request; try again");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case EINTR:
			say("Touch ID request was interrupted");
			ret = SSH_SK_ERR_GENERAL;
			break;
		case ENODEV:
			say("the Secure Enclave key store or Touch ID is not ready");
			ret = SSH_SK_ERR_DEVICE_NOT_FOUND;
			break;
		default:
			say("the Secure Enclave did not sign (%s)", strerror(err));
			ret = SSH_SK_ERR_GENERAL;
			break;
		}
		goto out;
	}
	if (req->sig_len == 0 || req->sig_len > SEP_KEY_SIG_MAX) {
		ret = SSH_SK_ERR_GENERAL;
		goto out;
	}
	memcpy(der, req->signature, req->sig_len);
	*der_len = req->sig_len;
	ret = 0;
out:
	OPENSSL_cleanse(req, sizeof(*req));
	free(req);
	close(fd);
	return ret;
}

#else /* AURORA_SEP_SK_TEST: software P-256 keys stand in for the enclave */

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/param_build.h>

/* Test handle: "TSTK" || private scalar (32) || public point (65). Never shipped. */
#define TEST_HANDLE_LEN (4 + 32 + SEP_KEY_PUB_LEN)

/* Test only: pretend the kernel offers these SEP_KEY_CREATE_* bits. */
static int backend_create_flags(uint32_t *offered)
{
	const char *o = getenv("AURORA_SEP_SK_TEST_OFFER");

	*offered = o ? (uint32_t)strtoul(o, NULL, 0) : 0;
	return 0;
}

static int backend_create(uint8_t pub[SEP_KEY_PUB_LEN], uint8_t **handle, size_t *handle_len,
			  uint32_t flags)
{
	EVP_PKEY *pkey = EVP_EC_gen("P-256");
	BIGNUM *priv = NULL;
	size_t publen = 0;
	uint8_t *h = NULL;
	int ret = SSH_SK_ERR_GENERAL;

	(void)flags;
	if (!pkey)
		return ret;
	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub,
					     SEP_KEY_PUB_LEN, &publen) || publen != SEP_KEY_PUB_LEN)
		goto out;
	if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv))
		goto out;
	h = calloc(1, TEST_HANDLE_LEN);
	if (!h || BN_bn2binpad(priv, h + 4, 32) != 32)
		goto out;
	memcpy(h, "TSTK", 4);
	memcpy(h + 36, pub, SEP_KEY_PUB_LEN);
	*handle = h;
	*handle_len = TEST_HANDLE_LEN;
	h = NULL;
	ret = 0;
out:
	free(h);
	BN_clear_free(priv);
	EVP_PKEY_free(pkey);
	return ret;
}

static int backend_sign(const uint8_t *handle, size_t handle_len, const uint8_t digest[32],
			uint8_t *der, size_t *der_len, const char *pin)
{
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	BIGNUM *priv = NULL;
	size_t len = SEP_KEY_SIG_MAX;
	int ret = SSH_SK_ERR_GENERAL;

	(void)pin;
	if (getenv("AURORA_SEP_SK_TEST_REJECT"))
		return SSH_SK_ERR_GENERAL; /* stands in for EKEYREJECTED */
	if (handle_len != TEST_HANDLE_LEN || memcmp(handle, "TSTK", 4) != 0)
		return ret;
	priv = BN_bin2bn(handle + 4, 32, NULL);
	bld = OSSL_PARAM_BLD_new();
	if (!priv || !bld ||
	    !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) ||
	    !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) ||
	    !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, handle + 36,
					      SEP_KEY_PUB_LEN))
		goto out;
	params = OSSL_PARAM_BLD_to_param(bld);
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
		goto out;
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!ctx || EVP_PKEY_sign_init(ctx) <= 0 ||
	    EVP_PKEY_sign(ctx, der, &len, digest, 32) <= 0)
		goto out;
	*der_len = len;
	ret = 0;
out:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	BN_clear_free(priv);
	return ret;
}

#endif

/* ---------- user presence ---------- */

/*
 * 0 when presence was shown, -1 when it was refused or could not be asked.
 * AURORA_SEP_SK_PRESENCE: unset or "fprintd" asks fprintd-verify; "deny"
 * refuses; test builds also accept "test-allow".
 */
static int ask_presence(const char *application)
{
	const char *mode = getenv("AURORA_SEP_SK_PRESENCE");
	int status, devnull;
	pid_t pid;

	if (mode && strcmp(mode, "deny") == 0)
		return -1;
#ifdef AURORA_SEP_SK_TEST
	if (mode && strcmp(mode, "test-allow") == 0)
		return 0;
#endif
	if (mode && *mode && strcmp(mode, "fprintd") != 0) {
		say("unknown AURORA_SEP_SK_PRESENCE=%s; refusing", mode);
		return -1;
	}
	say("touch Touch ID to sign with your Secure Enclave key (%s)", application);
	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, 0);
			dup2(devnull, 1);
		}
		execlp("fprintd-verify", "fprintd-verify", (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return 0;
	say("no Touch ID match; not signing");
	return -1;
}

/* ---------- DER signature to raw r, s ---------- */

static int der_int(const uint8_t **p, const uint8_t *end, uint8_t **out, size_t *out_len)
{
	size_t len;

	if (end - *p < 2 || (*p)[0] != 0x02)
		return -1;
	len = (*p)[1];
	*p += 2;
	if (len == 0 || len > 33 || (size_t)(end - *p) < len)
		return -1;
	while (len > 1 && (*p)[0] == 0x00) {
		(*p)++;
		len--;
	}
	*out = malloc(len);
	if (!*out)
		return -1;
	memcpy(*out, *p, len);
	*out_len = len;
	*p += len;
	return 0;
}

static int split_der_sig(const uint8_t *der, size_t der_len, struct sk_sign_response *r)
{
	const uint8_t *p = der, *end = der + der_len;

	if (der_len < 8 || p[0] != 0x30 || p[1] != der_len - 2)
		return -1;
	p += 2;
	if (der_int(&p, end, &r->sig_r, &r->sig_r_len) != 0 ||
	    der_int(&p, end, &r->sig_s, &r->sig_s_len) != 0 || p != end)
		return -1;
	return 0;
}

/* ---------- OpenSSH middleware ABI ---------- */

SK_EXPORT uint32_t sk_api_version(void)
{
	return SSH_SK_VERSION_MAJOR;
}

/*
 * The SEP_KEY_CREATE_* policy for a key that asks for presence or
 * verification, from AURORA_SEP_SK_POLICY and what the kernel offers. Never
 * falls back to a weaker policy or to a host-only check: returns the chosen
 * non-zero flag, or -1 if the policy is unknown or cannot be enforced by the
 * Secure Enclave on this kernel.
 */
static int64_t choose_policy(uint32_t offered)
{
	const char *p = getenv("AURORA_SEP_SK_POLICY");
	static const struct { const char *name; uint32_t flag; const char *what; } tab[] = {
		{ "presence", SEP_KEY_CREATE_USER_PRESENCE, "Touch ID or password" },
		{ "any", SEP_KEY_CREATE_BIOMETRY_ANY, "any enrolled finger" },
		{ "current-set", SEP_KEY_CREATE_BIOMETRY_CURRENT_SET, "the fingers enrolled now" },
		{ "passcode", SEP_KEY_CREATE_DEVICE_PASSCODE, "password only" },
	};
	size_t i;

	if (!p || !*p) {
		if (!offered) {
			say("this kernel's /dev/sep-key (version 1) cannot enforce Touch ID in the "
			    "Secure Enclave (presence is checked on the host only); refusing to "
			    "enrol a presence-required key. Upgrade to a /dev/sep-key version 2+ "
			    "kernel, or use -O no-touch-required for a key that does not claim "
			    "enclave-checked presence.");
			return -1;
		}
		if (offered & SEP_KEY_CREATE_USER_PRESENCE)
			return SEP_KEY_CREATE_USER_PRESENCE;
		say("this kernel does not offer the default policy, presence (Touch ID or password). "
		    "To make a key without a password fallback, set AURORA_SEP_SK_POLICY: "
		    "current-set (only the fingers enrolled now; enrolling or removing any finger "
		    "makes the key unusable for good) or any (any enrolled finger). Keep a backup "
		    "key.");
		return -1;
	}
	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		if (strcmp(p, tab[i].name) != 0)
			continue;
		if (!offered) {
			say("this kernel's /dev/sep-key (version 1) cannot enforce %s in the "
			    "Secure Enclave; upgrade to a /dev/sep-key version 2+ kernel",
			    tab[i].what);
			return -1;
		}
		if (!(offered & tab[i].flag)) {
			say("AURORA_SEP_SK_POLICY=%s (%s) is not offered by this kernel", p,
			    tab[i].what);
			return -1;
		}
		if (tab[i].flag == SEP_KEY_CREATE_BIOMETRY_CURRENT_SET)
			say("current-set key: enrolling or removing any finger makes this key "
			    "unusable for good. Keep a backup key.");
		return tab[i].flag;
	}
	say("AURORA_SEP_SK_POLICY=%s: use presence, any, current-set or passcode", p);
	return -1;
}

SK_EXPORT int sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len,
			const char *application, uint8_t flags, const char *pin,
			struct sk_option **options, struct sk_enroll_response **enroll_response)
{
	struct sk_enroll_response *resp;
	uint8_t pub[SEP_KEY_PUB_LEN];
	uint32_t kflags;
	int64_t policy;
	int ret;

	(void)challenge;
	(void)challenge_len;
	(void)pin;
	(void)options;
	if (!enroll_response || !application)
		return SSH_SK_ERR_GENERAL;
	*enroll_response = NULL;
	if (alg != SSH_SK_ECDSA) {
		say("the Secure Enclave makes P-256 keys only: use ssh-keygen -t ecdsa-sk");
		return SSH_SK_ERR_UNSUPPORTED;
	}
	if (flags & SSH_SK_RESIDENT_KEY) {
		say("resident keys are not supported; the key handle lives in the key file");
		return SSH_SK_ERR_UNSUPPORTED;
	}
	/*
	 * A key that wants presence or verification must receive an
	 * enclave-enforced policy; refuse if the kernel offers none or cannot
	 * satisfy the requested policy.
	 */
	kflags = 0;
	if (flags & (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD)) {
		uint32_t offered = 0;

		ret = backend_create_flags(&offered);
		if (ret != 0)
			return ret;
		policy = choose_policy(offered);
		if (policy < 0)
			return SSH_SK_ERR_UNSUPPORTED;
		kflags = (uint32_t)policy;
	}
	resp = calloc(1, sizeof(*resp));
	if (!resp)
		return SSH_SK_ERR_GENERAL;
	ret = backend_create(pub, &resp->key_handle, &resp->key_handle_len, kflags);
	if (ret != 0) {
		free(resp);
		return ret;
	}
	resp->public_key = malloc(SEP_KEY_PUB_LEN);
	if (!resp->public_key) {
		free(resp->key_handle);
		free(resp);
		return SSH_SK_ERR_GENERAL;
	}
	memcpy(resp->public_key, pub, SEP_KEY_PUB_LEN);
	resp->public_key_len = SEP_KEY_PUB_LEN;
	/* What every signature will ask for: presence and/or verification. */
	resp->flags = flags & (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD);
	dbg("enrolled %s, handle %zu bytes, flags 0x%02x, enclave policy 0x%x", application,
	    resp->key_handle_len, resp->flags, kflags);
	*enroll_response = resp;
	return 0;
}

SK_EXPORT int sk_sign(uint32_t alg, const uint8_t *data, size_t data_len,
		      const char *application, const uint8_t *key_handle, size_t key_handle_len,
		      uint8_t flags, const char *pin, struct sk_option **options,
		      struct sk_sign_response **sign_response)
{
	uint8_t apphash[32], msghash[32], signed_data[32 + 1 + 4 + 32], digest[32];
	uint8_t der[SEP_KEY_SIG_MAX];
	struct sk_sign_response *resp;
	uint8_t sig_flags = 0;
	size_t der_len = 0;
	int ret;

	(void)options;
	if (!sign_response || !application || !key_handle)
		return SSH_SK_ERR_GENERAL;
	*sign_response = NULL;
	if (alg != SSH_SK_ECDSA)
		return SSH_SK_ERR_UNSUPPORTED;
	if (is_v2_handle(key_handle, key_handle_len) &&
	    !user_presence_handle(key_handle, key_handle_len)) {
		if (key_handle_len > SEP_HANDLE_HDR_V2 &&
		    key_handle_len <= SEP_KEY_HANDLE_MAX &&
		    key_handle[5] == SEP_HANDLE_USER_BAG &&
		    key_handle[6] == 0 && key_handle[7] == 0 &&
		    get_le32(key_handle + 8) == key_handle_len - SEP_HANDLE_HDR_V2)
			say("this key belongs to uid %u's Secure Enclave key bag (running as uid %u)",
			    get_le32(key_handle + 12), (unsigned)geteuid());
		else
			say("refusing malformed or non-gated version 2 Secure Enclave key handle");
		return SSH_SK_ERR_UNSUPPORTED;
	}
	if (flags & (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD)) {
		if (enclave_enforced(key_handle, key_handle_len)) {
			const char *mode = getenv("AURORA_SEP_SK_PRESENCE");

			if (mode && strcmp(mode, "deny") == 0)
				return SSH_SK_ERR_GENERAL;
			if (!(user_presence_handle(key_handle, key_handle_len) && pin != NULL))
				say("touch Touch ID to sign with your Secure Enclave key (%s)",
				    application);
		} else if (ask_presence(application) != 0) {
			return SSH_SK_ERR_GENERAL;
		}
		sig_flags = flags & (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD);
	}
	if (sha256(application, strlen(application), apphash) != 0 ||
	    sha256(data, data_len, msghash) != 0)
		return SSH_SK_ERR_GENERAL;
	/* No signature counter: the enclave keeps none for these keys. */
	memcpy(signed_data, apphash, 32);
	signed_data[32] = sig_flags;
	memset(signed_data + 33, 0, 4);
	memcpy(signed_data + 37, msghash, 32);
	if (sha256(signed_data, sizeof(signed_data), digest) != 0)
		return SSH_SK_ERR_GENERAL;

	ret = backend_sign(key_handle, key_handle_len, digest, der, &der_len, pin);
	if (ret != 0)
		return ret;
	resp = calloc(1, sizeof(*resp));
	if (!resp)
		return SSH_SK_ERR_GENERAL;
	if (split_der_sig(der, der_len, resp) != 0) {
		free(resp->sig_r);
		free(resp->sig_s);
		free(resp);
		return SSH_SK_ERR_GENERAL;
	}
	resp->flags = sig_flags;
	resp->counter = 0;
	dbg("signed for %s, flags 0x%02x", application, sig_flags);
	*sign_response = resp;
	return 0;
}

SK_EXPORT int sk_load_resident_keys(const char *pin, struct sk_option **options,
				    struct sk_resident_key ***rks, size_t *nrks)
{
	(void)pin;
	(void)options;
	if (rks)
		*rks = NULL;
	if (nrks)
		*nrks = 0;
	return SSH_SK_ERR_UNSUPPORTED;
}
