// SPDX-License-Identifier: MIT
/*
 * LD_PRELOAD fake /dev/sep-key device for hermetic tests of the production
 * libaurora-sep-sk.so binary.
 *
 * Matches the kernel's drivers/soc/apple/key.rs ABI and access rules:
 * - SEP_KEY_GET_INFO reports version, flags_supported (3 on v2+, 0 on v1),
 *   and features (SEP_KEY_FEATURE_PASSWORD on v4).
 * - SEP_KEY_CREATE is root-only (CAP_SYS_ADMIN / euid 0, else EPERM) and never
 *   accepts SEP_KEY_CREATE_USER_PRESENCE or SEP_KEY_CREATE_DEVICE_PASSCODE
 *   (EOPNOTSUPP).
 * - SEP_KEY_CREATE_USER requires version >= 4, FEATURE_PASSWORD, root or
 *   euid == req.uid (else EPERM), and uid >= 10 (MIN_UID, else EINVAL).
 * - SEP_KEY_SIGN and SEP_KEY_SIGN_PASSWORD on v2 handles require root or
 *   euid == handle_uid (else EPERM).
 *
 * Generates ephemeral P-256 keys in memory at test time, never logs password
 * bytes, and never touches real /dev/sep-key, /var/lib/aurora-sep*, or any
 * biometric service. Never installed.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "../sep-key.h"

#define EXPORT __attribute__((visibility("default")))

#define MAX_TRACKED_FD 1024
#define BLOB_LEN (32 + SEP_KEY_PUB_LEN)
#define HANDLE_HDR_V1 12
#define HANDLE_HDR_V2 16
#define HANDLE_USER_BAG 0x04
#define HANDLE_USER_PLAIN 0x08
#define BAG_MIN_UID 10u

static volatile sig_atomic_t fake_fds[MAX_TRACKED_FD];

static int (*real_open_fn)(const char *, int, ...);
static int (*real_open64_fn)(const char *, int, ...);
static int (*real_ioctl_fn)(int, unsigned long, ...);
static int (*real_close_fn)(int);
static uid_t (*real_geteuid_fn)(void);

static void resolve_syms(void)
{
	if (!real_open_fn)
		real_open_fn = dlsym(RTLD_NEXT, "open");
	if (!real_open64_fn)
		real_open64_fn = dlsym(RTLD_NEXT, "open64");
	if (!real_ioctl_fn)
		real_ioctl_fn = dlsym(RTLD_NEXT, "ioctl");
	if (!real_close_fn)
		real_close_fn = dlsym(RTLD_NEXT, "close");
	if (!real_geteuid_fn)
		real_geteuid_fn = dlsym(RTLD_NEXT, "geteuid");
}

static uint32_t env_u32(const char *name, uint32_t fallback)
{
	const char *v = getenv(name);

	return (v && *v) ? (uint32_t)strtoul(v, NULL, 0) : fallback;
}

static uint32_t fake_euid(void)
{
	const char *v = getenv("AURORA_SEP_SK_FAKE_EUID");

	resolve_syms();
	if (v && *v)
		return (uint32_t)strtoul(v, NULL, 0);
	return (uint32_t)real_geteuid_fn();
}

static int fake_is_admin(void)
{
	const char *v = getenv("AURORA_SEP_SK_FAKE_ADMIN");

	if (v && *v)
		return atoi(v) != 0;
	return fake_euid() == 0;
}

static int parse_errno(const char *name)
{
	const char *v = getenv(name);

	if (!v || !*v)
		return 0;
	if (strcmp(v, "ENOENT") == 0)
		return ENOENT;
	if (strcmp(v, "ENODEV") == 0)
		return ENODEV;
	if (strcmp(v, "ENXIO") == 0)
		return ENXIO;
	if (strcmp(v, "EACCES") == 0)
		return EACCES;
	if (strcmp(v, "EPERM") == 0)
		return EPERM;
	if (strcmp(v, "ENOTTY") == 0)
		return ENOTTY;
	if (strcmp(v, "EINVAL") == 0)
		return EINVAL;
	if (strcmp(v, "EIO") == 0)
		return EIO;
	if (strcmp(v, "ETIMEDOUT") == 0)
		return ETIMEDOUT;
	if (strcmp(v, "EKEYREJECTED") == 0)
		return EKEYREJECTED;
	if (strcmp(v, "EOPNOTSUPP") == 0)
		return EOPNOTSUPP;
	if (strcmp(v, "ECANCELED") == 0)
		return ECANCELED;
	if (strcmp(v, "EBUSY") == 0)
		return EBUSY;
	if (strcmp(v, "EAGAIN") == 0)
		return EAGAIN;
	if (strcmp(v, "EINTR") == 0)
		return EINTR;
	return atoi(v);
}

static void log_event(const char *fmt, ...)
{
	const char *path = getenv("AURORA_SEP_SK_FAKE_LOG");
	char buf[256];
	va_list ap;
	int fd, n;

	if (!path || !*path)
		return;
	resolve_syms();
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if ((size_t)n >= sizeof(buf))
		n = (int)sizeof(buf) - 1;
	fd = real_open_fn(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (fd >= 0) {
		ssize_t unused = write(fd, buf, (size_t)n);
		(void)unused;
		real_close_fn(fd);
	}
}

static int is_fake_path(const char *pathname)
{
	const char *fake = getenv("AURORA_SEP_SK_DEVICE");

	return pathname && fake && *fake && strcmp(pathname, fake) == 0;
}

static int open_fake_device(void)
{
	int err = parse_errno("AURORA_SEP_SK_FAKE_OPEN_ERRNO");
	int fd;

	if (err) {
		errno = err;
		return -1;
	}
	fd = real_open_fn("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fd >= MAX_TRACKED_FD) {
		real_close_fn(fd);
		errno = EMFILE;
		return -1;
	}
	fake_fds[fd] = 1;
	return fd;
}

static int is_fake_fd(int fd)
{
	return fd >= 0 && fd < MAX_TRACKED_FD && fake_fds[fd];
}

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t fake_version(void)
{
	return env_u32("AURORA_SEP_SK_FAKE_VERSION", 4);
}

static uint32_t fake_features(uint32_t ver)
{
	return env_u32("AURORA_SEP_SK_FAKE_FEATURES",
		       ver >= 4 ? SEP_KEY_FEATURE_PASSWORD : 0);
}

static int fake_get_info(struct sep_key_info *info)
{
	int err = parse_errno("AURORA_SEP_SK_FAKE_INFO_ERRNO");
	uint32_t ver;

	if (err) {
		errno = err;
		return -1;
	}
	ver = fake_version();
	memset(info, 0, sizeof(*info));
	info->version = ver;
	info->flags_supported = env_u32("AURORA_SEP_SK_FAKE_OFFER", ver >= 2 ? 3 : 0);
	info->handle_max = SEP_KEY_HANDLE_MAX;
	info->features = fake_features(ver);
	return 0;
}

static int emit_handle(uint8_t pub[SEP_KEY_PUB_LEN], uint8_t handle[SEP_KEY_HANDLE_MAX],
		       uint32_t *handle_len, uint8_t hver, uint8_t hflags, uint32_t uid)
{
	const char *override = getenv("AURORA_SEP_SK_FAKE_HANDLE_OVERRIDE");
	EVP_PKEY *pkey = NULL;
	BIGNUM *priv = NULL;
	size_t publen = 0;
	size_t hdr_len = (hver == 2) ? HANDLE_HDR_V2 : HANDLE_HDR_V1;
	uint8_t magic[4] = { 'S', 'E', 'P', 'K' };
	uint8_t res0 = 0;
	uint32_t blob_len = BLOB_LEN;
	int truncated = 0;

	if (override && *override) {
		if (strcmp(override, "plain") == 0) {
			hver = 1;
			hflags = 0x00;
			hdr_len = HANDLE_HDR_V1;
		} else if (strcmp(override, "current-set") == 0) {
			hver = 1;
			hflags = 0x01;
			hdr_len = HANDLE_HDR_V1;
		} else if (strcmp(override, "any") == 0) {
			hver = 1;
			hflags = 0x03;
			hdr_len = HANDLE_HDR_V1;
		} else if (strcmp(override, "user-bag") == 0) {
			hver = 2;
			hflags = HANDLE_USER_BAG;
			hdr_len = HANDLE_HDR_V2;
		} else if (strcmp(override, "user-plain") == 0) {
			hver = 2;
			hflags = HANDLE_USER_BAG | HANDLE_USER_PLAIN;
			hdr_len = HANDLE_HDR_V2;
		} else if (strcmp(override, "wrong-uid") == 0) {
			hver = 2;
			hflags = HANDLE_USER_BAG;
			hdr_len = HANDLE_HDR_V2;
			uid = uid + 1;
		} else if (strcmp(override, "bad-reserved") == 0) {
			res0 = 1;
		} else if (strcmp(override, "bad-blob-len") == 0) {
			blob_len = BLOB_LEN - 1;
		} else if (strcmp(override, "bad-magic") == 0) {
			memcpy(magic, "BAD!", 4);
		} else if (strcmp(override, "truncated") == 0) {
			truncated = 1;
		}
	}

	pkey = EVP_EC_gen("P-256");
	if (!pkey) {
		errno = EIO;
		return -1;
	}
	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
					     pub, SEP_KEY_PUB_LEN, &publen) ||
	    publen != SEP_KEY_PUB_LEN ||
	    !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv)) {
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		errno = EIO;
		return -1;
	}

	memset(handle, 0, SEP_KEY_HANDLE_MAX);
	memcpy(handle, magic, 4);
	handle[4] = hver;
	handle[5] = hflags;
	handle[6] = res0;
	handle[7] = 0;
	if (truncated) {
		put_le32(handle + 8, 0);
		if (hdr_len == HANDLE_HDR_V2)
			put_le32(handle + 12, uid);
		*handle_len = (uint32_t)hdr_len;
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		return 0;
	}
	put_le32(handle + 8, blob_len);
	if (hdr_len == HANDLE_HDR_V2)
		put_le32(handle + 12, uid);
	if (BN_bn2binpad(priv, handle + hdr_len, 32) != 32) {
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		errno = EIO;
		return -1;
	}
	memcpy(handle + hdr_len + 32, pub, SEP_KEY_PUB_LEN);
	*handle_len = (uint32_t)(hdr_len + BLOB_LEN);

	BN_clear_free(priv);
	EVP_PKEY_free(pkey);
	return 0;
}

static int fake_create(struct sep_key_create *req)
{
	uint32_t ver = fake_version();
	uint32_t offer = ver >= 2 ? env_u32("AURORA_SEP_SK_FAKE_OFFER", 3) : 0;
	int err = parse_errno("AURORA_SEP_SK_FAKE_CREATE_ERRNO");
	uint8_t hflags = 0;

	log_event("create flags=0x%x\n", req->flags);

	/* may_create_machine_key: root / CAP_SYS_ADMIN only. */
	if (!fake_is_admin() && fake_euid() != 0) {
		errno = EPERM;
		return -1;
	}
	if (err) {
		errno = err;
		return -1;
	}
	if ((req->flags & ~0xfu) != 0 || (req->flags & (req->flags - 1)) != 0 ||
	    req->reserved[0] || req->reserved[1] || req->reserved[2]) {
		errno = EINVAL;
		return -1;
	}
	/* Real kernels never accept USER_PRESENCE or DEVICE_PASSCODE on CREATE. */
	if (req->flags == SEP_KEY_CREATE_USER_PRESENCE ||
	    req->flags == SEP_KEY_CREATE_DEVICE_PASSCODE) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (req->flags != 0 && (offer & req->flags) != req->flags) {
		errno = EOPNOTSUPP;
		return -1;
	}

	if (req->flags == SEP_KEY_CREATE_BIOMETRY_CURRENT_SET)
		hflags = 0x01;
	else if (req->flags == SEP_KEY_CREATE_BIOMETRY_ANY)
		hflags = 0x03;

	return emit_handle(req->public_key, req->handle, &req->handle_len, 1, hflags, 0);
}

static int fake_create_user(struct sep_key_create_user *req)
{
	uint32_t ver = fake_version();
	uint32_t features = fake_features(ver);
	int err = parse_errno("AURORA_SEP_SK_FAKE_CREATE_USER_ERRNO");
	uint8_t hflags;

	if (!err)
		err = parse_errno("AURORA_SEP_SK_FAKE_CREATE_ERRNO");

	log_event("create_user flags=0x%x uid=%u\n", req->flags, req->uid);

	if (ver < 4) {
		errno = ENOTTY;
		return -1;
	}
	/* require_admin_or(req->uid) */
	if (!fake_is_admin() && fake_euid() != req->uid) {
		errno = EPERM;
		return -1;
	}
	if (req->reserved[0] || req->reserved[1] || req->reserved[2] ||
	    (req->flags & ~SEP_KEY_CREATE_USER_PRESENCE) != 0) {
		errno = EINVAL;
		return -1;
	}
	/* bag_user(uid): MIN_UID = 10; root (uid 0) has no per-user bag. */
	if (req->uid < BAG_MIN_UID) {
		errno = EINVAL;
		return -1;
	}
	if (!(features & SEP_KEY_FEATURE_PASSWORD)) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (err) {
		errno = err;
		return -1;
	}

	hflags = (req->flags == SEP_KEY_CREATE_USER_PRESENCE)
		? HANDLE_USER_BAG
		: (HANDLE_USER_BAG | HANDLE_USER_PLAIN);
	return emit_handle(req->public_key, req->handle, &req->handle_len, 2, hflags, req->uid);
}

static int sign_with_blob(const uint8_t *blob, const uint8_t digest[SEP_KEY_DIGEST_LEN],
			  uint8_t signature[SEP_KEY_SIG_MAX], uint32_t *sig_len_out)
{
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	BIGNUM *priv = NULL;
	size_t sig_len = SEP_KEY_SIG_MAX;
	int ret = -1;

	priv = BN_bin2bn(blob, 32, NULL);
	bld = OSSL_PARAM_BLD_new();
	if (!priv || !bld ||
	    !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) ||
	    !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) ||
	    !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, blob + 32,
					      SEP_KEY_PUB_LEN)) {
		errno = EIO;
		goto out;
	}
	params = OSSL_PARAM_BLD_to_param(bld);
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
		errno = EIO;
		goto out;
	}
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!ctx || EVP_PKEY_sign_init(ctx) <= 0 ||
	    EVP_PKEY_sign(ctx, signature, &sig_len, digest, SEP_KEY_DIGEST_LEN) <= 0) {
		errno = EIO;
		goto out;
	}
	*sig_len_out = (uint32_t)sig_len;
	ret = 0;
out:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	BN_clear_free(priv);
	return ret;
}

static int decode_fake_handle(const uint8_t *handle, uint32_t handle_len,
			      size_t *hdr_len, uint8_t *hver, uint8_t *hflags, uint32_t *uid)
{
	if (handle_len < HANDLE_HDR_V1 || handle_len > SEP_KEY_HANDLE_MAX ||
	    memcmp(handle, "SEPK", 4) != 0 || handle[6] != 0 || handle[7] != 0)
		return -1;
	if (handle[4] == 1) {
		if (handle[5] != 0x00 && handle[5] != 0x01 && handle[5] != 0x03)
			return -1;
		*hdr_len = HANDLE_HDR_V1;
		*uid = 0;
	} else if (handle[4] == 2) {
		if (handle[5] != HANDLE_USER_BAG &&
		    handle[5] != (HANDLE_USER_BAG | HANDLE_USER_PLAIN))
			return -1;
		*hdr_len = HANDLE_HDR_V2;
		if (handle_len < HANDLE_HDR_V2)
			return -1;
		*uid = get_le32(handle + 12);
	} else {
		return -1;
	}
	if (handle_len != *hdr_len + BLOB_LEN || get_le32(handle + 8) != BLOB_LEN)
		return -1;
	*hver = handle[4];
	*hflags = handle[5];
	return 0;
}

static int fake_sign(struct sep_key_sign *req)
{
	int err = parse_errno("AURORA_SEP_SK_FAKE_SIGN_ERRNO");
	size_t hdr_len = 0;
	uint8_t hver = 0, hflags = 0;
	uint32_t uid = 0;

	if (req->flags != 0 ||
	    decode_fake_handle(req->handle, req->handle_len, &hdr_len, &hver, &hflags, &uid) != 0) {
		errno = EINVAL;
		return -1;
	}
	if (hver == 2) {
		if (!fake_is_admin() && fake_euid() != uid) {
			errno = EPERM;
			return -1;
		}
		log_event("sign ver=%u hflags=0x%02x uid=%u\n", (unsigned)hver,
			  (unsigned)hflags, uid);
	} else {
		log_event("sign ver=%u hflags=0x%02x\n", (unsigned)hver, (unsigned)hflags);
	}

	if (err) {
		errno = err;
		return -1;
	}
	return sign_with_blob(req->handle + hdr_len, req->digest, req->signature, &req->sig_len);
}

static int fake_sign_password(struct sep_key_sign_password *req)
{
	uint32_t ver = fake_version();
	int err = parse_errno("AURORA_SEP_SK_FAKE_PW_ERRNO");
	const char *expected = getenv("AURORA_SEP_SK_FAKE_PASSWORD");
	size_t hdr_len = 0, exp_len;
	uint8_t hver = 0, hflags = 0;
	uint32_t uid = 0;
	int match = 0;

	if (ver < 4) {
		OPENSSL_cleanse(req->password.bytes, sizeof(req->password.bytes));
		errno = ENOTTY;
		return -1;
	}
	if (req->sign.flags != 0 ||
	    decode_fake_handle(req->sign.handle, req->sign.handle_len,
			       &hdr_len, &hver, &hflags, &uid) != 0 ||
	    hver != 2 || hflags != HANDLE_USER_BAG ||
	    req->password.reserved != 0 || req->password.len == 0 ||
	    req->password.len > SEP_KEY_PASSWORD_MAX || uid < BAG_MIN_UID) {
		OPENSSL_cleanse(req->password.bytes, sizeof(req->password.bytes));
		errno = EINVAL;
		return -1;
	}
	if (!fake_is_admin() && fake_euid() != uid) {
		OPENSSL_cleanse(req->password.bytes, sizeof(req->password.bytes));
		errno = EPERM;
		return -1;
	}

	/* Never log password bytes. */
	log_event("sign_password ver=2 hflags=0x04 uid=%u pwlen=%u\n", uid, req->password.len);

	if (err) {
		OPENSSL_cleanse(req->password.bytes, sizeof(req->password.bytes));
		errno = err;
		return -1;
	}
	if (expected) {
		exp_len = strlen(expected);
		if (exp_len == req->password.len &&
		    CRYPTO_memcmp(req->password.bytes, expected, exp_len) == 0)
			match = 1;
	}
	OPENSSL_cleanse(req->password.bytes, sizeof(req->password.bytes));
	if (!match) {
		errno = EACCES;
		return -1;
	}
	return sign_with_blob(req->sign.handle + hdr_len, req->sign.digest,
			      req->sign.signature, &req->sign.sig_len);
}

EXPORT uid_t geteuid(void)
{
	const char *v = getenv("AURORA_SEP_SK_FAKE_EUID");

	resolve_syms();
	if (v && *v)
		return (uid_t)strtoul(v, NULL, 0);
	return real_geteuid_fn();
}

EXPORT int open(const char *pathname, int flags, ...)
{
	mode_t mode = 0;

	resolve_syms();
	if (flags & (O_CREAT | O_TMPFILE)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, unsigned int);
		va_end(ap);
	}
	if (is_fake_path(pathname))
		return open_fake_device();
	if (flags & (O_CREAT | O_TMPFILE))
		return real_open_fn(pathname, flags, mode);
	return real_open_fn(pathname, flags);
}

EXPORT int open64(const char *pathname, int flags, ...)
{
	mode_t mode = 0;

	resolve_syms();
	if (flags & (O_CREAT | O_TMPFILE)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, unsigned int);
		va_end(ap);
	}
	if (is_fake_path(pathname))
		return open_fake_device();
	if (flags & (O_CREAT | O_TMPFILE))
		return (real_open64_fn ? real_open64_fn : real_open_fn)(pathname, flags, mode);
	return (real_open64_fn ? real_open64_fn : real_open_fn)(pathname, flags);
}

EXPORT int __open_2(const char *pathname, int flags)
{
	resolve_syms();
	if (is_fake_path(pathname))
		return open_fake_device();
	return real_open_fn(pathname, flags);
}

EXPORT int __open64_2(const char *pathname, int flags)
{
	resolve_syms();
	if (is_fake_path(pathname))
		return open_fake_device();
	return (real_open64_fn ? real_open64_fn : real_open_fn)(pathname, flags);
}

EXPORT int ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	void *arg;

	resolve_syms();
	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);

	if (!is_fake_fd(fd))
		return real_ioctl_fn(fd, request, arg);

	switch (request) {
	case SEP_KEY_GET_INFO:
		return fake_get_info((struct sep_key_info *)arg);
	case SEP_KEY_CREATE:
		return fake_create((struct sep_key_create *)arg);
	case SEP_KEY_CREATE_USER:
		return fake_create_user((struct sep_key_create_user *)arg);
	case SEP_KEY_SIGN:
		return fake_sign((struct sep_key_sign *)arg);
	case SEP_KEY_SIGN_PASSWORD:
		return fake_sign_password((struct sep_key_sign_password *)arg);
	default:
		errno = ENOTTY;
		return -1;
	}
}

EXPORT int close(int fd)
{
	resolve_syms();
	if (is_fake_fd(fd))
		fake_fds[fd] = 0;
	return real_close_fn(fd);
}
