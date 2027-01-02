// SPDX-License-Identifier: MIT
/*
 * LD_PRELOAD fake /dev/sep-key device for hermetic tests of the production
 * libaurora-sep-sk.so binary.
 *
 * Intercepts open/ioctl/close only for the path in AURORA_SEP_SK_DEVICE,
 * generates ephemeral P-256 keys in memory at test time, and never touches
 * real /dev/sep-key, /var/lib/aurora-sep*, or any biometric service.
 * Never installed.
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
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "../sep-key.h"

#define EXPORT __attribute__((visibility("default")))

#define MAX_TRACKED_FD 1024
#define BLOB_LEN (32 + SEP_KEY_PUB_LEN)
#define HANDLE_HDR_V1 12
#define HANDLE_HDR_V2 16

static volatile sig_atomic_t fake_fds[MAX_TRACKED_FD];

static int (*real_open_fn)(const char *, int, ...);
static int (*real_open64_fn)(const char *, int, ...);
static int (*real_ioctl_fn)(int, unsigned long, ...);
static int (*real_close_fn)(int);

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
}

static uint32_t env_u32(const char *name, uint32_t fallback)
{
	const char *v = getenv(name);

	return (v && *v) ? (uint32_t)strtoul(v, NULL, 0) : fallback;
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

static int fake_get_info(struct sep_key_info *info)
{
	int err = parse_errno("AURORA_SEP_SK_FAKE_INFO_ERRNO");

	if (err) {
		errno = err;
		return -1;
	}
	memset(info, 0, sizeof(*info));
	info->version = env_u32("AURORA_SEP_SK_FAKE_VERSION", 2);
	info->flags_supported = env_u32("AURORA_SEP_SK_FAKE_OFFER", 3);
	info->handle_max = SEP_KEY_HANDLE_MAX;
	return 0;
}

static int fake_create(struct sep_key_create *req)
{
	uint32_t ver = env_u32("AURORA_SEP_SK_FAKE_VERSION", 2);
	uint32_t offer = ver >= 2 ? env_u32("AURORA_SEP_SK_FAKE_OFFER", 3) : 0;
	const char *override = getenv("AURORA_SEP_SK_FAKE_HANDLE_OVERRIDE");
	EVP_PKEY *pkey = NULL;
	BIGNUM *priv = NULL;
	size_t publen = 0, hdr_len = HANDLE_HDR_V1;
	uint8_t magic[4] = { 'S', 'E', 'P', 'K' };
	uint8_t hver = 1, hflags = 0;

	log_event("create flags=0x%x\n", req->flags);

	if ((req->flags & ~0xfu) != 0 || (req->flags & (req->flags - 1)) != 0) {
		errno = EINVAL;
		return -1;
	}
	if (req->flags != 0 && (offer & req->flags) != req->flags) {
		errno = EOPNOTSUPP;
		return -1;
	}

	if (req->flags == 0) {
		hver = 1;
		hflags = 0x00;
	} else if (req->flags == SEP_KEY_CREATE_BIOMETRY_CURRENT_SET) {
		hver = 1;
		hflags = 0x01;
	} else if (req->flags == SEP_KEY_CREATE_BIOMETRY_ANY) {
		hver = 1;
		hflags = 0x03;
	} else {
		hver = 2;
		hflags = 0x04;
		hdr_len = HANDLE_HDR_V2;
	}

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
			hflags = 0x04;
			hdr_len = HANDLE_HDR_V2;
		} else if (strcmp(override, "user-plain") == 0) {
			hver = 2;
			hflags = 0x0c;
			hdr_len = HANDLE_HDR_V2;
		} else if (strcmp(override, "bad-magic") == 0) {
			memcpy(magic, "BAD!", 4);
			hver = 1;
			hflags = 0x01;
			hdr_len = HANDLE_HDR_V1;
		} else if (strcmp(override, "truncated") == 0) {
			hver = 1;
			hflags = 0x01;
			hdr_len = HANDLE_HDR_V1;
		}
	}

	pkey = EVP_EC_gen("P-256");
	if (!pkey) {
		errno = EIO;
		return -1;
	}
	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
					     req->public_key, SEP_KEY_PUB_LEN, &publen) ||
	    publen != SEP_KEY_PUB_LEN ||
	    !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv)) {
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		errno = EIO;
		return -1;
	}

	memset(req->handle, 0, sizeof(req->handle));
	memcpy(req->handle, magic, 4);
	req->handle[4] = hver;
	req->handle[5] = hflags;
	if (override && strcmp(override, "truncated") == 0) {
		put_le32(req->handle + 8, 0);
		req->handle_len = HANDLE_HDR_V1;
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		return 0;
	}
	put_le32(req->handle + 8, BLOB_LEN);
	if (hdr_len == HANDLE_HDR_V2)
		put_le32(req->handle + 12, 1000);
	if (BN_bn2binpad(priv, req->handle + hdr_len, 32) != 32) {
		BN_clear_free(priv);
		EVP_PKEY_free(pkey);
		errno = EIO;
		return -1;
	}
	memcpy(req->handle + hdr_len + 32, req->public_key, SEP_KEY_PUB_LEN);
	req->handle_len = (uint32_t)(hdr_len + BLOB_LEN);

	BN_clear_free(priv);
	EVP_PKEY_free(pkey);
	return 0;
}

static int fake_sign(struct sep_key_sign *req)
{
	int err = parse_errno("AURORA_SEP_SK_FAKE_SIGN_ERRNO");
	size_t hdr_len;
	const uint8_t *blob;
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	BIGNUM *priv = NULL;
	size_t sig_len = SEP_KEY_SIG_MAX;
	int ret = -1;

	if (req->handle_len < HANDLE_HDR_V1 || memcmp(req->handle, "SEPK", 4) != 0) {
		errno = EINVAL;
		return -1;
	}
	if (req->handle[4] == 1)
		hdr_len = HANDLE_HDR_V1;
	else if (req->handle[4] == 2)
		hdr_len = HANDLE_HDR_V2;
	else {
		errno = EINVAL;
		return -1;
	}
	if (req->handle_len != hdr_len + BLOB_LEN || get_le32(req->handle + 8) != BLOB_LEN) {
		errno = EINVAL;
		return -1;
	}

	log_event("sign ver=%u hflags=0x%02x\n", (unsigned)req->handle[4], (unsigned)req->handle[5]);

	if (err) {
		errno = err;
		return -1;
	}

	blob = req->handle + hdr_len;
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
	    EVP_PKEY_sign(ctx, req->signature, &sig_len, req->digest, SEP_KEY_DIGEST_LEN) <= 0) {
		errno = EIO;
		goto out;
	}
	req->sig_len = (uint32_t)sig_len;
	ret = 0;
out:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	BN_clear_free(priv);
	return ret;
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
	case SEP_KEY_SIGN:
		return fake_sign((struct sep_key_sign *)arg);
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
