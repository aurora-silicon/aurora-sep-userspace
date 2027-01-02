// SPDX-License-Identifier: MIT
/*
 * Hermetic fake /dev/sep-key tests for the production libaurora-sep-sk.so.
 *
 *   LD_PRELOAD=./test/fake-sep-key.so ./test/test-fake-device ./libaurora-sep-sk.so
 *
 * Loads the real provider via dlopen() and exercises its OpenSSH sk-api.h
 * entry points against fake-sep-key.so. Ephemeral P-256 keys are generated in
 * memory at test time only; never accesses real /dev/sep-key,
 * /var/lib/aurora-sep*, or any biometric service. Never installed.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "../sep-key.h"
#include "../sk-api.h"

typedef uint32_t (*sk_api_version_fn)(void);
typedef int (*sk_enroll_fn)(uint32_t, const uint8_t *, size_t, const char *, uint8_t,
			    const char *, struct sk_option **, struct sk_enroll_response **);
typedef int (*sk_sign_fn)(uint32_t, const uint8_t *, size_t, const char *, const uint8_t *,
			  size_t, uint8_t, const char *, struct sk_option **,
			  struct sk_sign_response **);
typedef int (*sk_load_rk_fn)(const char *, struct sk_option **, struct sk_resident_key ***,
			     size_t *);

static sk_api_version_fn p_api_version;
static sk_enroll_fn p_enroll;
static sk_sign_fn p_sign;
static sk_load_rk_fn p_load_rk;

static int pass_cnt, fail_cnt;
static char tmpdir[256];
static char fake_dev_path[320];
static char fake_log_path[320];
static char fake_fprint_log[320];
static char err_capture_path[320];

static void ok(const char *fmt, ...)
{
	va_list ap;

	fputs("PASS ", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	pass_cnt++;
}

static void bad(const char *fmt, ...)
{
	va_list ap;

	fputs("FAIL ", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	fail_cnt++;
}

static void free_enroll_resp(struct sk_enroll_response *r)
{
	if (!r)
		return;
	free(r->public_key);
	free(r->key_handle);
	free(r->signature);
	free(r->attestation_cert);
	free(r->authdata);
	free(r);
}

static void free_sign_resp(struct sk_sign_response *r)
{
	if (!r)
		return;
	free(r->sig_r);
	free(r->sig_s);
	free(r);
}

static int ci_contains(const char *hay, const char *needle)
{
	size_t nlen = strlen(needle);
	const char *p;

	if (!hay || !needle)
		return 0;
	if (nlen == 0)
		return 1;
	for (p = hay; *p; p++) {
		size_t i = 0;

		while (i < nlen && p[i] &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
			i++;
		if (i == nlen)
			return 1;
	}
	return 0;
}

static void clear_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd >= 0)
		close(fd);
}

static void read_file_str(const char *path, char *buf, size_t sz)
{
	int fd;
	ssize_t n;

	if (sz == 0)
		return;
	buf[0] = '\0';
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	n = read(fd, buf, sz - 1);
	if (n > 0)
		buf[n] = '\0';
	close(fd);
}

static void reset_env(void)
{
	unsetenv("AURORA_SEP_SK_POLICY");
	unsetenv("AURORA_SEP_SK_PRESENCE");
	unsetenv("AURORA_SEP_SK_DEBUG");
	unsetenv("AURORA_SEP_SK_FAKE_VERSION");
	unsetenv("AURORA_SEP_SK_FAKE_OFFER");
	unsetenv("AURORA_SEP_SK_FAKE_OPEN_ERRNO");
	unsetenv("AURORA_SEP_SK_FAKE_INFO_ERRNO");
	unsetenv("AURORA_SEP_SK_FAKE_SIGN_ERRNO");
	unsetenv("AURORA_SEP_SK_FAKE_HANDLE_OVERRIDE");
	unsetenv("FAKE_FPRINTD_RC");
	setenv("AURORA_SEP_SK_DEVICE", fake_dev_path, 1);
	setenv("AURORA_SEP_SK_FAKE_LOG", fake_log_path, 1);
	setenv("FAKE_FPRINTD_LOG", fake_fprint_log, 1);
	clear_file(fake_log_path);
	clear_file(fake_fprint_log);
}

struct call_out {
	int rc;
	char err[2048];
	char devlog[512];
	char fprint[128];
};

static int begin_stderr_capture(void)
{
	int saved, fd;

	fflush(stderr);
	saved = dup(STDERR_FILENO);
	if (saved < 0)
		return -1;
	fd = open(err_capture_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0) {
		close(saved);
		return -1;
	}
	dup2(fd, STDERR_FILENO);
	close(fd);
	return saved;
}

static void end_stderr_capture(int saved, struct call_out *out)
{
	fflush(stderr);
	if (saved >= 0) {
		dup2(saved, STDERR_FILENO);
		close(saved);
	}
	read_file_str(err_capture_path, out->err, sizeof(out->err));
	read_file_str(fake_log_path, out->devlog, sizeof(out->devlog));
	read_file_str(fake_fprint_log, out->fprint, sizeof(out->fprint));
}

static void call_enroll(uint32_t alg, uint8_t flags, struct sk_enroll_response **resp,
			struct call_out *out)
{
	static const uint8_t ch[32] = { 1, 2, 3, 4 };
	int saved = begin_stderr_capture();

	*resp = (struct sk_enroll_response *)(uintptr_t)0x1; /* sentinel: must be cleared on err */
	out->rc = p_enroll(alg, ch, sizeof(ch), "ssh:", flags, NULL, NULL, resp);
	end_stderr_capture(saved, out);
}

static void call_sign(const uint8_t *handle, size_t handle_len, uint8_t flags,
		      const uint8_t *msg, size_t msg_len, struct sk_sign_response **resp,
		      struct call_out *out)
{
	int saved = begin_stderr_capture();

	*resp = (struct sk_sign_response *)(uintptr_t)0x1;
	out->rc = p_sign(SSH_SK_ECDSA, msg, msg_len, "ssh:", handle, handle_len,
			 flags, NULL, NULL, resp);
	end_stderr_capture(saved, out);
}

static int sha256_bytes(const void *data, size_t len, uint8_t out[32])
{
	unsigned int n = 32;

	return EVP_Digest(data, len, out, &n, EVP_sha256(), NULL) == 1 && n == 32 ? 0 : -1;
}

static int verify_sk_sig(const uint8_t *pub, size_t pub_len, const char *app,
			 const uint8_t *msg, size_t msg_len, const struct sk_sign_response *sig)
{
	uint8_t apphash[32], msghash[32], signed_data[32 + 1 + 4 + 32], digest[32];
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	ECDSA_SIG *esig = NULL;
	BIGNUM *r = NULL, *s = NULL;
	unsigned char *der = NULL;
	int der_len = 0, ret = 0;

	if (!pub || pub_len != SEP_KEY_PUB_LEN || !sig || !sig->sig_r || !sig->sig_s)
		return 0;
	if (sha256_bytes(app, strlen(app), apphash) != 0 ||
	    sha256_bytes(msg, msg_len, msghash) != 0)
		return 0;
	memcpy(signed_data, apphash, 32);
	signed_data[32] = sig->flags;
	signed_data[33] = (uint8_t)((sig->counter >> 24) & 0xff);
	signed_data[34] = (uint8_t)((sig->counter >> 16) & 0xff);
	signed_data[35] = (uint8_t)((sig->counter >> 8) & 0xff);
	signed_data[36] = (uint8_t)(sig->counter & 0xff);
	memcpy(signed_data + 37, msghash, 32);
	if (sha256_bytes(signed_data, sizeof(signed_data), digest) != 0)
		return 0;

	r = BN_bin2bn(sig->sig_r, (int)sig->sig_r_len, NULL);
	s = BN_bin2bn(sig->sig_s, (int)sig->sig_s_len, NULL);
	esig = ECDSA_SIG_new();
	if (!r || !s || !esig || ECDSA_SIG_set0(esig, r, s) != 1) {
		BN_free(r);
		BN_free(s);
		ECDSA_SIG_free(esig);
		return 0;
	}
	r = s = NULL;
	der_len = i2d_ECDSA_SIG(esig, &der);
	if (der_len <= 0 || !der)
		goto out;

	bld = OSSL_PARAM_BLD_new();
	if (!bld ||
	    !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) ||
	    !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, pub_len))
		goto out;
	params = OSSL_PARAM_BLD_to_param(bld);
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
		goto out;
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!ctx || EVP_PKEY_verify_init(ctx) <= 0)
		goto out;
	ret = EVP_PKEY_verify(ctx, der, (size_t)der_len, digest, 32) == 1;
out:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	OPENSSL_free(der);
	ECDSA_SIG_free(esig);
	return ret;
}

static void setup_fake_fprintd(void)
{
	char bindir[320], script[360], newpath[4096];
	const char *oldpath = getenv("PATH");
	FILE *f;

	snprintf(bindir, sizeof(bindir), "%s/bin", tmpdir);
	if (mkdir(bindir, 0700) != 0) {
		perror("mkdir bin");
		exit(1);
	}
	snprintf(script, sizeof(script), "%s/fprintd-verify", bindir);
	f = fopen(script, "w");
	if (!f) {
		perror("fopen fprintd-verify");
		exit(1);
	}
	fputs("#!/bin/sh\n"
	      "if [ -n \"${FAKE_FPRINTD_LOG:-}\" ]; then\n"
	      "\techo called >>\"$FAKE_FPRINTD_LOG\"\n"
	      "fi\n"
	      "exit \"${FAKE_FPRINTD_RC:-1}\"\n", f);
	fclose(f);
	if (chmod(script, 0700) != 0) {
		perror("chmod fprintd-verify");
		exit(1);
	}
	snprintf(newpath, sizeof(newpath), "%s:%s", bindir, oldpath ? oldpath : "/usr/bin:/bin");
	setenv("PATH", newpath, 1);
}

static void cleanup_tmpdir(void)
{
	char path[360];

	if (!tmpdir[0])
		return;
	snprintf(path, sizeof(path), "%s/bin/fprintd-verify", tmpdir);
	unlink(path);
	snprintf(path, sizeof(path), "%s/bin", tmpdir);
	rmdir(path);
	unlink(fake_log_path);
	unlink(fake_fprint_log);
	unlink(err_capture_path);
	rmdir(tmpdir);
}

static void check_refused_without_create(const char *label, const char *ver, const char *offer,
					 const char *policy, uint8_t sk_flags,
					 const char *expect_err_substr)
{
	struct sk_enroll_response *resp = NULL;
	struct call_out out;

	reset_env();
	if (ver)
		setenv("AURORA_SEP_SK_FAKE_VERSION", ver, 1);
	if (offer)
		setenv("AURORA_SEP_SK_FAKE_OFFER", offer, 1);
	if (policy)
		setenv("AURORA_SEP_SK_POLICY", policy, 1);
	call_enroll(SSH_SK_ECDSA, sk_flags, &resp, &out);

	if (out.rc == SSH_SK_ERR_UNSUPPORTED && resp == NULL && out.devlog[0] == '\0' &&
	    (!expect_err_substr || ci_contains(out.err, expect_err_substr))) {
		ok("%s", label);
	} else {
		bad("%s (rc=%d resp=%p log='%s' err='%s')", label, out.rc, (void *)resp,
		    out.devlog, out.err);
		free_enroll_resp(resp);
	}
}

int main(int argc, char **argv)
{
	void *dl;
	struct sk_enroll_response *k_v1_ntr = NULL, *k_v2_cs = NULL;
	struct sk_enroll_response *k_v2_any = NULL, *k_v4_up = NULL;
	struct sk_enroll_response *resp = NULL;
	struct sk_sign_response *sresp = NULL;
	struct call_out out;
	const uint8_t msg[] = "aurora fake sep-key test message\n";
	const uint8_t tampered[] = "aurora fake sep-key test messagX\n";

	if (argc != 2) {
		fprintf(stderr, "usage: %s <libaurora-sep-sk.so>\n", argv[0]);
		return 2;
	}

	dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	if (!dl) {
		fprintf(stderr, "dlopen(%s): %s\n", argv[1], dlerror());
		return 2;
	}
	p_api_version = (sk_api_version_fn)dlsym(dl, "sk_api_version");
	p_enroll = (sk_enroll_fn)dlsym(dl, "sk_enroll");
	p_sign = (sk_sign_fn)dlsym(dl, "sk_sign");
	p_load_rk = (sk_load_rk_fn)dlsym(dl, "sk_load_resident_keys");
	if (!p_api_version || !p_enroll || !p_sign || !p_load_rk) {
		fprintf(stderr, "missing sk_api symbols in %s\n", argv[1]);
		return 2;
	}

	strcpy(tmpdir, "/tmp/aurora-sk-test-XXXXXX");
	if (!mkdtemp(tmpdir)) {
		perror("mkdtemp");
		return 2;
	}
	atexit(cleanup_tmpdir);
	snprintf(fake_dev_path, sizeof(fake_dev_path), "%s/sep-key", tmpdir);
	snprintf(fake_log_path, sizeof(fake_log_path), "%s/dev.log", tmpdir);
	snprintf(fake_fprint_log, sizeof(fake_fprint_log), "%s/fprint.log", tmpdir);
	snprintf(err_capture_path, sizeof(err_capture_path), "%s/stderr.log", tmpdir);
	setup_fake_fprintd();

	if (p_api_version() == SSH_SK_VERSION_MAJOR)
		ok("sk_api_version matches SSH_SK_VERSION_MAJOR");
	else
		bad("sk_api_version returned %u", p_api_version());

	/* --- 1. Unset policy selection --- */

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "4", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "4", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == 0 && resp != NULL && strcmp(out.devlog, "create flags=0x4\n") == 0)
		ok("unset policy on v4 offer=4 selects USER_PRESENCE (0x4)");
	else
		bad("unset policy on v4 offer=4 (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);
	free_enroll_resp(resp);

	/* Nothing stands in for presence. offer=0 is in section 4. */
	check_refused_without_create("unset policy on offer=1 (current-set only) refused",
				     "2", "1", NULL, SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("unset policy on offer=2 (any only) refused",
				     "2", "2", NULL, SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("unset policy on offer=3 (current-set and any) refused",
				     "2", "3", NULL, SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("empty policy on offer=3 refused",
				     "2", "3", "", SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("unset policy on offer=3, user-verification refused",
				     "2", "3", NULL, SSH_SK_USER_VERIFICATION_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("unset policy on offer=8 (passcode only) refused",
				     "4", "8", NULL, SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");
	check_refused_without_create("unset policy on offer=16 (unknown bit only) refused",
				     "4", "16", NULL, SSH_SK_USER_PRESENCE_REQD, "AURORA_SEP_SK_POLICY");

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "4", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "15", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == 0 && resp != NULL && strcmp(out.devlog, "create flags=0x4\n") == 0)
		ok("unset policy on v4 offer=15 selects USER_PRESENCE (0x4)");
	else
		bad("unset policy on v4 offer=15 (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);
	free_enroll_resp(resp);

	/* --- 2. Explicit policies when offered --- */

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
	setenv("AURORA_SEP_SK_POLICY", "current-set", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &k_v2_cs, &out);
	if (out.rc == 0 && k_v2_cs != NULL && strcmp(out.devlog, "create flags=0x1\n") == 0 &&
	    ci_contains(out.err, "unusable") && ci_contains(out.err, "backup"))
		ok("explicit current-set on offer=3 sends 0x1 and warns");
	else
		bad("explicit current-set (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "2", 1);
	setenv("AURORA_SEP_SK_POLICY", "any", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &k_v2_any, &out);
	if (out.rc == 0 && k_v2_any != NULL && strcmp(out.devlog, "create flags=0x2\n") == 0)
		ok("explicit any opt-in on offer=2 sends 0x2");
	else
		bad("explicit any opt-in (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "4", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "15", 1);
	setenv("AURORA_SEP_SK_POLICY", "presence", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &k_v4_up, &out);
	if (out.rc == 0 && k_v4_up != NULL && strcmp(out.devlog, "create flags=0x4\n") == 0)
		ok("explicit presence on offer=15 sends 0x4");
	else
		bad("explicit presence (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "4", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "15", 1);
	setenv("AURORA_SEP_SK_POLICY", "passcode", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == 0 && resp != NULL && strcmp(out.devlog, "create flags=0x8\n") == 0)
		ok("explicit passcode on offer=15 sends 0x8");
	else
		bad("explicit passcode (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);
	free_enroll_resp(resp);

	/* --- 3. Unknown policy string & unoffered policies refused --- */

	check_refused_without_create("unknown policy string on v2 offer=3 refused",
				     "2", "3", "bogus", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("current-set on offer=2 refused",
				     "2", "2", "current-set", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("any on offer=1 refused",
				     "2", "1", "any", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("presence on offer=3 refused",
				     "2", "3", "presence", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("passcode on offer=3 refused",
				     "2", "3", "passcode", SSH_SK_USER_PRESENCE_REQD, NULL);

	/* --- 4. Old v1 kernels (offered == 0) refused for presence/verification keys --- */

	check_refused_without_create("v1 (ver=1, offer=0) unset policy refused with explanation",
				     "1", "0", NULL, SSH_SK_USER_PRESENCE_REQD, "enclave");
	check_refused_without_create("v1 (ver=1, offer=0) user-verification refused",
				     "1", "0", NULL, SSH_SK_USER_VERIFICATION_REQD, "enclave");
	check_refused_without_create("v1 (ver=1, offer=0) explicit current-set refused",
				     "1", "0", "current-set", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("v1 (ver=1, offer=0) explicit any refused",
				     "1", "0", "any", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("v1 (ver=1, offer=0) explicit presence refused",
				     "1", "0", "presence", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("v1 (ver=1, offer=0) explicit passcode refused",
				     "1", "0", "passcode", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("v1 (ver=1, offer=0) unknown policy string refused",
				     "1", "0", "bogus", SSH_SK_USER_PRESENCE_REQD, NULL);
	check_refused_without_create("ver=2 offer=0 unset policy refused",
				     "2", "0", NULL, SSH_SK_USER_PRESENCE_REQD, "enclave");

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_INFO_ERRNO", "ENOTTY", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == SSH_SK_ERR_UNSUPPORTED && resp == NULL && out.devlog[0] == '\0' &&
	    ci_contains(out.err, "enclave"))
		ok("GET_INFO ENOTTY (legacy v1) refused with explanation");
	else {
		bad("GET_INFO ENOTTY (rc=%d resp=%p log='%s' err='%s')", out.rc, (void *)resp,
		    out.devlog, out.err);
		free_enroll_resp(resp);
	}

	/* --- 5. Device open errors preserve SSH_SK_ERR_DEVICE_NOT_FOUND --- */

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_OPEN_ERRNO", "ENOENT", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == SSH_SK_ERR_DEVICE_NOT_FOUND && resp == NULL &&
	    !ci_contains(out.err, "enclave"))
		ok("open ENOENT returns SSH_SK_ERR_DEVICE_NOT_FOUND (not v1 error)");
	else {
		bad("open ENOENT (rc=%d resp=%p err='%s')", out.rc, (void *)resp, out.err);
		free_enroll_resp(resp);
	}

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_OPEN_ERRNO", "EACCES", 1);
	call_enroll(SSH_SK_ECDSA, SSH_SK_USER_PRESENCE_REQD, &resp, &out);
	if (out.rc == SSH_SK_ERR_DEVICE_NOT_FOUND && resp == NULL &&
	    ci_contains(out.err, "no access") && !ci_contains(out.err, "enclave"))
		ok("open EACCES returns SSH_SK_ERR_DEVICE_NOT_FOUND with access hint");
	else {
		bad("open EACCES (rc=%d resp=%p err='%s')", out.rc, (void *)resp, out.err);
		free_enroll_resp(resp);
	}

	/* --- 6. no-touch-required works on v1 and v2 --- */

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "1", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "0", 1);
	call_enroll(SSH_SK_ECDSA, 0, &k_v1_ntr, &out);
	if (out.rc == 0 && k_v1_ntr != NULL && strcmp(out.devlog, "create flags=0x0\n") == 0)
		ok("no-touch-required on v1 (offer=0) enrolls with flags=0x0");
	else
		bad("no-touch-required on v1 (rc=%d log='%s' err='%s')", out.rc, out.devlog, out.err);

	if (k_v1_ntr) {
		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "1", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "0", 1);
		setenv("FAKE_FPRINTD_RC", "1", 1);
		call_sign(k_v1_ntr->key_handle, k_v1_ntr->key_handle_len, 0,
			  msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc == 0 && sresp != NULL && sresp->counter == 0 && sresp->flags == 0 &&
		    out.fprint[0] == '\0' &&
		    verify_sk_sig(k_v1_ntr->public_key, k_v1_ntr->public_key_len,
				  "ssh:", msg, sizeof(msg) - 1, sresp) &&
		    !verify_sk_sig(k_v1_ntr->public_key, k_v1_ntr->public_key_len,
				   "ssh:", tampered, sizeof(tampered) - 1, sresp))
			ok("v1 no-touch-required signs and verifies (counter=0, no fprintd)");
		else
			bad("v1 no-touch-required sign (rc=%d fprint='%s' err='%s')",
			    out.rc, out.fprint, out.err);
		free_sign_resp(sresp);
	}

	reset_env();
	setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
	setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
	call_enroll(SSH_SK_ECDSA, 0, &resp, &out);
	if (out.rc == 0 && resp != NULL && strcmp(out.devlog, "create flags=0x0\n") == 0)
		ok("no-touch-required on v2 (offer=3) enrolls with flags=0x0");
	else
		bad("no-touch-required on v2 (rc=%d log='%s')", out.rc, out.devlog);
	free_enroll_resp(resp);

	/* --- 7. Existing v1, v2, and v4 keys still sign --- */

	if (k_v1_ntr) {
		/* Existing v1 plain handle (hflags=0x00) with presence required -> host fprintd. */
		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
		setenv("FAKE_FPRINTD_RC", "0", 1);
		call_sign(k_v1_ntr->key_handle, k_v1_ntr->key_handle_len,
			  SSH_SK_USER_PRESENCE_REQD, msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc == 0 && sresp != NULL && sresp->counter == 0 &&
		    sresp->flags == SSH_SK_USER_PRESENCE_REQD &&
		    strcmp(out.devlog, "sign ver=1 hflags=0x00\n") == 0 &&
		    strcmp(out.fprint, "called\n") == 0 &&
		    verify_sk_sig(k_v1_ntr->public_key, k_v1_ntr->public_key_len,
				  "ssh:", msg, sizeof(msg) - 1, sresp))
			ok("existing v1 presence key still signs via host presence and verifies");
		else
			bad("existing v1 presence sign (rc=%d log='%s' fprint='%s' err='%s')",
			    out.rc, out.devlog, out.fprint, out.err);
		free_sign_resp(sresp);

		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
		setenv("FAKE_FPRINTD_RC", "1", 1);
		call_sign(k_v1_ntr->key_handle, k_v1_ntr->key_handle_len,
			  SSH_SK_USER_PRESENCE_REQD, msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc != 0 && sresp == NULL && out.devlog[0] == '\0' &&
		    strcmp(out.fprint, "called\n") == 0)
			ok("existing v1 presence key refused without SEP_KEY_SIGN when presence fails");
		else {
			bad("existing v1 presence refusal (rc=%d log='%s' fprint='%s')",
			    out.rc, out.devlog, out.fprint);
			free_sign_resp(sresp);
		}
	}

	if (k_v2_cs) {
		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
		setenv("FAKE_FPRINTD_RC", "1", 1);
		call_sign(k_v2_cs->key_handle, k_v2_cs->key_handle_len,
			  SSH_SK_USER_PRESENCE_REQD, msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc == 0 && sresp != NULL && sresp->counter == 0 &&
		    strcmp(out.devlog, "sign ver=1 hflags=0x01\n") == 0 &&
		    out.fprint[0] == '\0' &&
		    verify_sk_sig(k_v2_cs->public_key, k_v2_cs->public_key_len,
				  "ssh:", msg, sizeof(msg) - 1, sresp))
			ok("existing v2 current-set key signs in enclave (no fprintd) and verifies");
		else
			bad("existing v2 current-set sign (rc=%d log='%s' fprint='%s' err='%s')",
			    out.rc, out.devlog, out.fprint, out.err);
		free_sign_resp(sresp);
	}

	if (k_v2_any) {
		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "2", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "3", 1);
		setenv("FAKE_FPRINTD_RC", "1", 1);
		call_sign(k_v2_any->key_handle, k_v2_any->key_handle_len,
			  SSH_SK_USER_PRESENCE_REQD, msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc == 0 && sresp != NULL && sresp->counter == 0 &&
		    strcmp(out.devlog, "sign ver=1 hflags=0x03\n") == 0 &&
		    out.fprint[0] == '\0' &&
		    verify_sk_sig(k_v2_any->public_key, k_v2_any->public_key_len,
				  "ssh:", msg, sizeof(msg) - 1, sresp))
			ok("existing v2 any key signs in enclave (no fprintd) and verifies");
		else
			bad("existing v2 any sign (rc=%d log='%s' fprint='%s' err='%s')",
			    out.rc, out.devlog, out.fprint, out.err);
		free_sign_resp(sresp);
	}

	if (k_v4_up) {
		reset_env();
		setenv("AURORA_SEP_SK_FAKE_VERSION", "4", 1);
		setenv("AURORA_SEP_SK_FAKE_OFFER", "15", 1);
		setenv("FAKE_FPRINTD_RC", "1", 1);
		call_sign(k_v4_up->key_handle, k_v4_up->key_handle_len,
			  SSH_SK_USER_PRESENCE_REQD, msg, sizeof(msg) - 1, &sresp, &out);
		if (out.rc == 0 && sresp != NULL && sresp->counter == 0 &&
		    strcmp(out.devlog, "sign ver=2 hflags=0x04\n") == 0 &&
		    out.fprint[0] == '\0' &&
		    verify_sk_sig(k_v4_up->public_key, k_v4_up->public_key_len,
				  "ssh:", msg, sizeof(msg) - 1, sresp))
			ok("existing v4 user-presence key signs in enclave (no fprintd) and verifies");
		else
			bad("existing v4 user-presence sign (rc=%d log='%s' fprint='%s' err='%s')",
			    out.rc, out.devlog, out.fprint, out.err);
		free_sign_resp(sresp);
	}

	/* --- 8. Returned handle policy verification --- */
	{
		static const struct {
			const char *ver;
			const char *offer;
			const char *policy; /* NULL: -O no-touch-required */
			const char *ovr;
			int expect_ok;
		} hcases[] = {
			{ "2", "3", "current-set", "plain", 0 },
			{ "2", "3", "current-set", "any", 0 },
			{ "2", "3", "current-set", "user-bag", 0 },
			{ "2", "3", "current-set", "user-plain", 0 },
			{ "2", "3", "current-set", "bad-magic", 0 },
			{ "2", "3", "current-set", "truncated", 0 },
			{ "2", "3", "any", "plain", 0 },
			{ "2", "3", "any", "user-bag", 0 },
			{ "2", "3", "any", "user-plain", 0 },
			{ "2", "3", "any", "current-set", 0 },
			{ "4", "15", "presence", "plain", 0 },
			{ "4", "15", "presence", "current-set", 0 },
			{ "4", "15", "presence", "any", 0 },
			{ "4", "15", "presence", "user-plain", 0 },
			{ "2", "3", NULL, "current-set", 0 },
			{ "2", "3", NULL, "any", 0 },
			{ "2", "3", NULL, "user-bag", 0 },
			{ "2", "3", NULL, "user-plain", 0 },
			{ "2", "3", NULL, "plain", 1 },
			{ "2", "3", "any", "any", 1 },
			{ "2", "3", "current-set", "current-set", 1 },
			{ "4", "15", "passcode", "plain", 0 },
			{ "4", "15", "passcode", "any", 0 },
			{ "4", "15", "passcode", "user-plain", 0 },
		};
		size_t i;

		for (i = 0; i < sizeof(hcases) / sizeof(hcases[0]); i++) {
			const char *want = hcases[i].policy ? hcases[i].policy :
					   "no-touch-required";

			reset_env();
			setenv("AURORA_SEP_SK_FAKE_VERSION", hcases[i].ver, 1);
			setenv("AURORA_SEP_SK_FAKE_OFFER", hcases[i].offer, 1);
			if (hcases[i].policy)
				setenv("AURORA_SEP_SK_POLICY", hcases[i].policy, 1);
			setenv("AURORA_SEP_SK_FAKE_HANDLE_OVERRIDE", hcases[i].ovr, 1);
			call_enroll(SSH_SK_ECDSA,
				    hcases[i].policy ? SSH_SK_USER_PRESENCE_REQD : 0,
				    &resp, &out);
			if (hcases[i].expect_ok) {
				if (out.rc == 0 && resp != NULL)
					ok("matching handle (%s) accepted for policy=%s",
					   hcases[i].ovr, want);
				else
					bad("matching handle (%s) rejected for policy=%s (rc=%d err='%s')",
					    hcases[i].ovr, want, out.rc, out.err);
			} else {
				if (out.rc == SSH_SK_ERR_UNSUPPORTED && resp == NULL)
					ok("different handle (%s) refused for policy=%s (resp=NULL)",
					   hcases[i].ovr, want);
				else
					bad("different handle (%s) accepted for policy=%s (rc=%d resp=%p)",
					    hcases[i].ovr, want, out.rc, (void *)resp);
			}
			free_enroll_resp(resp);
		}
	}

	free_enroll_resp(k_v1_ntr);
	free_enroll_resp(k_v2_cs);
	free_enroll_resp(k_v2_any);
	free_enroll_resp(k_v4_up);
	dlclose(dl);

	printf("%d passed, %d failed\n", pass_cnt, fail_cnt);
	return fail_cnt == 0 ? 0 : 1;
}
