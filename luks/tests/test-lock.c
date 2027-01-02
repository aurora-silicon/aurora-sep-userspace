// SPDX-License-Identifier: MIT
/*
 * Unprivileged unit tests for fde-lock.c: default state directory resolution,
 * first-use directory creation, lock-order enforcement (-EDEADLK), reentrant
 * locking, bounded timeout (-ETIMEDOUT), SIGKILL recovery, and LUKS2 UUID
 * probing across path aliases, clones, and detached headers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <libcryptsetup.h>

#include "fde-lock.h"

static int fails;
#define CHECK(cond, what) do { \
	if (cond) printf("PASS %s\n", what); \
	else { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } \
} while (0)

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int child_try_flock(const char *path)
{
	pid_t pid = fork();
	int st = 0;

	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open(path, O_RDWR | O_CLOEXEC);
		int rc;

		if (fd < 0)
			_exit(2);
		rc = flock(fd, LOCK_EX | LOCK_NB);
		close(fd);
		_exit(rc == 0 ? 0 : 1);
	}
	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 3;
}

static int make_luks2_file(const char *path, const char *uuid, const char *detached_hdr)
{
	struct crypt_device *cd = NULL;
	struct crypt_params_luks2 params = {
		.pbkdf = &(struct crypt_pbkdf_type){
			.type = CRYPT_KDF_PBKDF2,
			.hash = "sha256",
			.iterations = 1000,
			.flags = CRYPT_PBKDF_NO_BENCHMARK,
		},
		.data_alignment = 0,
		.data_device = detached_hdr ? path : NULL,
	};
	int fd, r;

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	if (ftruncate(fd, 32 * 1024 * 1024) != 0) {
		close(fd);
		return -errno;
	}
	close(fd);
	if (detached_hdr) {
		fd = open(detached_hdr, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (fd < 0)
			return -errno;
		if (ftruncate(fd, 16 * 1024 * 1024) != 0) {
			close(fd);
			return -errno;
		}
		close(fd);
	}
	r = crypt_init(&cd, detached_hdr ? detached_hdr : path);
	if (r < 0)
		return r;
	r = crypt_format(cd, CRYPT_LUKS2, "aes", "xts-plain64", uuid, NULL, 32, &params);
	if (r == 0)
		r = crypt_keyslot_add_by_volume_key(cd, CRYPT_ANY_SLOT, NULL, 0, "testpass", 8);
	crypt_free(cd);
	return r < 0 ? r : 0;
}

static void rm_rf(const char *dir)
{
	char cmd[512];

	if (snprintf(cmd, sizeof(cmd), "rm -rf -- '%s'", dir) < (int)sizeof(cmd))
		(void)!system(cmd);
}

int main(void)
{
	const char *uuid_a = "aaaaaaaa-1111-4222-8333-444444444444";
	const char *uuid_a_upper = "AAAAAAAA-1111-4222-8333-444444444444";
	const char *uuid_b = "bbbbbbbb-1111-4222-8333-444444444444";
	char tmp[] = "/tmp/sep-lock-test-XXXXXX";
	char buf[4096], sdir[256], lbag[512], la[512], lb[512];
	struct stat st;
	struct fde_bag_lock b1 = { 0 }, b2 = { 0 };
	struct fde_vol_lock v1 = { .slot = -1 }, v2 = { .slot = -1 }, vb = { .slot = -1 };
	int r;

	if (!mkdtemp(tmp)) {
		perror("mkdtemp");
		return 1;
	}

	/* 1. Default state directory resolution (production build defaults). */
	unsetenv("AURORA_SEP_FDE_STATE_DIR");
	unsetenv("AURORA_SEP_FDE_LOCK_TIMEOUT_MS");
	CHECK(strcmp(fde_resolve_state_dir(buf, sizeof(buf)), FDE_STATE_DIR_DEFAULT) == 0,
	      "default state dir resolves to /var/lib/aurora-sep/fde-state");
	setenv("AURORA_SEP_FDE_STATE_DIR", "/custom/lock/dir", 1);
	CHECK(strcmp(fde_resolve_state_dir(buf, sizeof(buf)), "/custom/lock/dir") == 0,
	      "AURORA_SEP_FDE_STATE_DIR overrides default state dir");
	unsetenv("AURORA_SEP_FDE_STATE_DIR");

	/* 2. First use creates nested nonexistent state directory with mode 0700. */
	snprintf(sdir, sizeof(sdir), "%s/missing/nested/state", tmp);
	snprintf(lbag, sizeof(lbag), "%s/lock-bag-global", sdir);
	snprintf(la, sizeof(la), "%s/lock-%s", sdir, uuid_a);
	snprintf(lb, sizeof(lb), "%s/lock-%s", sdir, uuid_b);
	r = fde_bag_lock_acquire(sdir, &b1);
	CHECK(r == 0 && stat(sdir, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700,
	      "first use auto-creates nested state directory with mode 0700");
	CHECK(stat(lbag, &st) == 0 && (st.st_mode & 0777) == 0600,
	      "lock-bag-global created with mode 0600");

	/* 3. Reentrant bag lock keeps flock held until final release. */
	r = fde_bag_lock_acquire(sdir, &b2);
	CHECK(r == 0 && child_try_flock(lbag) == 1,
	      "reentrant bag lock succeeds and remains held");
	fde_bag_lock_release(&b2);
	CHECK(child_try_flock(lbag) == 1,
	      "bag lock stays held after inner reentrant release");
	fde_bag_lock_release(&b1);
	CHECK(child_try_flock(lbag) == 0,
	      "bag lock released after final release");

	/* 4. Reentrant volume lock + case-insensitive UUID normalization. */
	r = fde_vol_lock_acquire(sdir, uuid_a, &v1);
	CHECK(r == 0 && child_try_flock(la) == 1,
	      "volume lock acquired for UUID A");
	r = fde_vol_lock_acquire(sdir, uuid_a_upper, &v2);
	CHECK(r == 0 && child_try_flock(la) == 1,
	      "reentrant volume lock normalizes uppercase UUID to same lock");

	/* 5. Lock-order enforcement (-EDEADLK). */
	r = fde_bag_lock_acquire(sdir, &b1);
	CHECK(r == -EDEADLK,
	      "acquiring global bag lock while holding volume lock returns -EDEADLK");
	r = fde_vol_lock_acquire(sdir, uuid_b, &vb);
	CHECK(r == -EDEADLK,
	      "acquiring second volume lock without global bag lock returns -EDEADLK");
	fde_vol_lock_release(&v2);
	CHECK(child_try_flock(la) == 1,
	      "volume lock stays held after inner reentrant release");
	fde_vol_lock_release(&v1);
	CHECK(child_try_flock(la) == 0,
	      "volume lock released after final release");

	/* 6. Canonical order (global bag lock -> volume A -> volume B) succeeds. */
	r = fde_bag_lock_acquire(sdir, &b1);
	CHECK(r == 0, "canonical order: acquire global bag lock first");
	r = fde_vol_lock_acquire(sdir, uuid_a, &v1);
	CHECK(r == 0, "canonical order: acquire volume A under bag lock");
	r = fde_vol_lock_acquire(sdir, uuid_b, &vb);
	CHECK(r == 0 && child_try_flock(lb) == 1,
	      "canonical order: acquire volume B under bag lock");
	fde_vol_lock_release(&vb);
	fde_vol_lock_release(&v1);
	fde_bag_lock_release(&b1);

	/* 7. Bounded timeout + SIGKILL crash recovery (stale lock files do not block). */
	{
		int pfd[2];
		pid_t pid;
		char ready = 0;

		if (pipe(pfd) == 0) {
			pid = fork();
			if (pid == 0) {
				struct fde_bag_lock cb = { 0 };
				struct fde_vol_lock cv = { .slot = -1 };

				close(pfd[0]);
				if (fde_bag_lock_acquire(sdir, &cb) == 0 &&
				    fde_vol_lock_acquire(sdir, uuid_a, &cv) == 0) {
					(void)!write(pfd[1], "R", 1);
					for (;;)
						pause();
				}
				_exit(1);
			}
			close(pfd[1]);
			(void)!read(pfd[0], &ready, 1);
			close(pfd[0]);
			CHECK(ready == 'R', "child holder acquired bag and volume locks");

			fde_set_lock_timeout_ms(200);
			uint64_t t0 = now_ms();
			r = fde_bag_lock_acquire(sdir, &b1);
			uint64_t dt = now_ms() - t0;
			CHECK(r == -ETIMEDOUT && dt >= 150 && dt < 2000,
			      "bag lock times out within bounded window while child holds lock");

			t0 = now_ms();
			r = fde_vol_lock_acquire(sdir, uuid_a, &v1);
			dt = now_ms() - t0;
			CHECK(r == -ETIMEDOUT && dt >= 150 && dt < 2000,
			      "volume lock times out within bounded window while child holds lock");

			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);

			/* Lock files remain on disk after SIGKILL; next acquire must succeed immediately. */
			CHECK(access(lbag, F_OK) == 0 && access(la, F_OK) == 0,
			      "stale lock files remain on disk after SIGKILL");
			t0 = now_ms();
			r = fde_bag_lock_acquire(sdir, &b1);
			int r2 = fde_vol_lock_acquire(sdir, uuid_a, &v1);
			dt = now_ms() - t0;
			CHECK(r == 0 && r2 == 0 && dt < 500,
			      "SIGKILLed holder's stale lock files do not block immediate acquisition");
			fde_vol_lock_release(&v1);
			fde_bag_lock_release(&b1);
		} else {
			CHECK(0, "pipe");
		}
	}

	/* 8. LUKS2 UUID probing across path aliases, clones, and detached headers. */
	{
		char img[4096], sym[4096], hlink[4096], rel[4096], clone[4096];
		char data[4096], dhdr[4096], dsym[4096];
		char u1[37], u2[37], u3[37], u4[37], u5[37], u6[37], u7[37];
		char cwd[4096];

		snprintf(img, sizeof(img), "%s/vol.img", tmp);
		snprintf(sym, sizeof(sym), "%s/by-uuid-link", tmp);
		snprintf(hlink, sizeof(hlink), "%s/vol-hardlink.img", tmp);
		snprintf(clone, sizeof(clone), "%s/vol-clone.img", tmp);
		snprintf(data, sizeof(data), "%s/detached-data.img", tmp);
		snprintf(dhdr, sizeof(dhdr), "%s/detached-hdr.img", tmp);
		snprintf(dsym, sizeof(dsym), "%s/detached-hdr.link", tmp);

		CHECK(make_luks2_file(img, uuid_a, NULL) == 0, "create LUKS2 file image");
		CHECK(symlink(img, sym) == 0 && link(img, hlink) == 0, "create symlink and hardlink");
		CHECK(make_luks2_file(clone, uuid_a, NULL) == 0, "create clone image with identical LUKS UUID");
		CHECK(make_luks2_file(data, uuid_b, dhdr) == 0 && symlink(dhdr, dsym) == 0,
		      "create detached LUKS2 header + data image");

		r = fde_probe_luks_uuid(img, u1);
		CHECK(r == 0 && strcmp(u1, uuid_a) == 0, "probe direct image path yields normalized LUKS UUID");
		CHECK(fde_probe_luks_uuid(sym, u2) == 0 && strcmp(u2, u1) == 0,
		      "symlink alias probes to identical LUKS UUID");
		CHECK(fde_probe_luks_uuid(hlink, u3) == 0 && strcmp(u3, u1) == 0,
		      "hardlink alias probes to identical LUKS UUID");
		if (getcwd(cwd, sizeof(cwd)) && chdir(tmp) == 0) {
			snprintf(rel, sizeof(rel), "./vol.img");
			CHECK(fde_probe_luks_uuid(rel, u4) == 0 && strcmp(u4, u1) == 0,
			      "relative path probes to identical LUKS UUID");
			(void)!chdir(cwd);
		}
		CHECK(fde_probe_luks_uuid(clone, u5) == 0 && strcmp(u5, u1) == 0,
		      "clone with identical LUKS UUID maps conservatively to same lock UUID");
		CHECK(fde_probe_luks_uuid(dhdr, u6) == 0 && strcmp(u6, uuid_b) == 0 &&
		      fde_probe_luks_uuid(dsym, u7) == 0 && strcmp(u7, u6) == 0,
		      "detached LUKS2 header and symlink probe to detached header UUID");
		CHECK(fde_probe_luks_uuid(data, u7) < 0,
		      "raw data image without inline LUKS2 header is refused");
	}

	/* 9. Shared single deadline across multiple lock acquisitions. */
	{
		int pfd[2];

		if (pipe(pfd) == 0) {
			pid_t pid = fork();

			if (pid == 0) {
				int f1, f2;

				close(pfd[0]);
				f1 = open(la, O_RDWR | O_CREAT, 0600);
				f2 = open(lb, O_RDWR | O_CREAT, 0600);
				if (f1 >= 0 && f2 >= 0 &&
				    flock(f1, LOCK_EX) == 0 && flock(f2, LOCK_EX) == 0) {
					(void)!write(pfd[1], "R", 1);
					usleep(180000);
					close(f1);
					pause();
				}
				_exit(1);
			}
			close(pfd[1]);
			char c = 0;
			ssize_t n = read(pfd[0], &c, 1);
			close(pfd[0]);
			CHECK(n == 1 && c == 'R', "child acquired both volume locks for deadline test");

			uint64_t t0 = fde_monotonic_ms();
			uint64_t deadline = t0 + 300;
			int r1 = fde_bag_lock_acquire_until(sdir, deadline, &b1);
			int r2 = r1 == 0 ? fde_vol_lock_acquire_until(sdir, uuid_a, deadline, &v1) : -1;
			int r3 = r2 == 0 ? fde_vol_lock_acquire_until(sdir, uuid_b, deadline, &v2) : -1;
			uint64_t dt = fde_monotonic_ms() - t0;
			CHECK(r1 == 0 && r2 == 0 && r3 == -ETIMEDOUT && dt >= 260 && dt < 520,
			      "shared deadline bounds total wait across bag + multiple volume locks");
			fde_vol_lock_release(&v2);
			fde_vol_lock_release(&v1);
			fde_bag_lock_release(&b1);

			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
		} else {
			CHECK(0, "pipe");
		}
	}

	/* 10. FDE_HELD_LOCKS_MAX capacity limit and clean release. */
	{
		struct fde_vol_lock vls[FDE_HELD_LOCKS_MAX + 1];
		char ubuf[37];
		int all_ok = 1;

		for (int i = 0; i <= FDE_HELD_LOCKS_MAX; i++)
			vls[i].slot = -1;
		CHECK(fde_bag_lock_acquire(sdir, &b1) == 0, "acquire bag lock before capacity test");
		for (int i = 0; i < FDE_HELD_LOCKS_MAX; i++) {
			snprintf(ubuf, sizeof(ubuf), "10000000-0000-4000-8000-%012d", i + 1);
			if (fde_vol_lock_acquire(sdir, ubuf, &vls[i]) != 0)
				all_ok = 0;
		}
		CHECK(all_ok, "acquire FDE_HELD_LOCKS_MAX distinct volume locks under bag lock");
		snprintf(ubuf, sizeof(ubuf), "10000000-0000-4000-8000-%012d", FDE_HELD_LOCKS_MAX + 1);
		CHECK(fde_vol_lock_acquire(sdir, ubuf, &vls[FDE_HELD_LOCKS_MAX]) == -EMFILE,
		      "exceeding FDE_HELD_LOCKS_MAX returns -EMFILE");
		for (int i = FDE_HELD_LOCKS_MAX - 1; i >= 0; i--)
			fde_vol_lock_release(&vls[i]);
		fde_bag_lock_release(&b1);
	}

	rm_rf(tmp);
	printf("test-lock: %d failure(s)\n", fails);
	return fails ? 1 : 0;
}
