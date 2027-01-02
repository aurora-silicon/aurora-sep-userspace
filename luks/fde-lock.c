// SPDX-License-Identifier: MIT
/*
 * Shared durable-directory and bounded transaction locking for aurora-sep
 * LUKS2 tools. See fde-lock.h.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <libcryptsetup.h>

#include "fde-lock.h"

int fde_fsync_dir(const char *dir)
{
	int dfd, r = 0;

	if (!dir || !*dir)
		return -EINVAL;
	dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		return -errno;
	if (fsync(dfd) != 0)
		r = -errno;
	if (close(dfd) != 0 && !r)
		r = -errno;
	return r;
}

static int mkdir_durable_0700(const char *path)
{
	struct stat st;
	char parent[4096];
	const char *slash;
	int r;

	if (mkdir(path, 0700) == 0) {
		slash = strrchr(path, '/');
		if (!slash) {
			snprintf(parent, sizeof(parent), ".");
		} else if (slash == path) {
			snprintf(parent, sizeof(parent), "/");
		} else {
			size_t plen = (size_t)(slash - path);

			if (plen >= sizeof(parent))
				return -ENAMETOOLONG;
			memcpy(parent, path, plen);
			parent[plen] = '\0';
		}
		r = fde_fsync_dir(parent);
		if (r) {
			rmdir(path);
			return r;
		}
		r = fde_fsync_dir(path);
		if (r) {
			rmdir(path);
			return r;
		}
		return 0;
	}
	if (errno != EEXIST)
		return -errno;
	if (stat(path, &st) != 0)
		return -errno;
	return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
}

int fde_ensure_dir_0700(const char *dir)
{
	char tmp[4096];
	struct stat st;
	size_t len;
	int r;

	if (!dir || !*dir)
		return -EINVAL;
	if (stat(dir, &st) == 0)
		return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
	len = strlen(dir);
	while (len > 1 && dir[len - 1] == '/')
		len--;
	if (len >= sizeof(tmp))
		return -ENAMETOOLONG;
	memcpy(tmp, dir, len);
	tmp[len] = '\0';
	for (char *p = tmp + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		r = mkdir_durable_0700(tmp);
		if (r)
			return r;
		*p = '/';
	}
	return mkdir_durable_0700(tmp);
}

static uint32_t g_lock_timeout_ms = FDE_LOCK_TIMEOUT_DEFAULT_MS;

const char *fde_resolve_state_dir(char *buf, size_t size)
{
	const char *e;

	if ((e = secure_getenv("AURORA_SEP_FDE_STATE_DIR")) && *e)
		return e;
#if defined(SEP_FDE_MOCK) || defined(SEP_SEAL_TEST_USER_KEYS)
	if ((e = getenv("AURORA_SEP_FDE_MOCK")) && *e && buf && size > 0) {
		if (snprintf(buf, size, "%s/fde-state", e) < (int)size)
			return buf;
	}
#else
	(void)buf;
	(void)size;
#endif
	return FDE_STATE_DIR_DEFAULT;
}

void fde_set_lock_timeout_ms(uint32_t ms)
{
	if (ms < FDE_LOCK_TIMEOUT_MIN_MS)
		ms = FDE_LOCK_TIMEOUT_MIN_MS;
	else if (ms > FDE_LOCK_TIMEOUT_MAX_MS)
		ms = FDE_LOCK_TIMEOUT_MAX_MS;
	g_lock_timeout_ms = ms;
}

uint32_t fde_get_lock_timeout_ms(void)
{
	const char *e = secure_getenv("AURORA_SEP_FDE_LOCK_TIMEOUT_MS");

	if (e && *e) {
		char *end = NULL;
		unsigned long v;

		errno = 0;
		v = strtoul(e, &end, 10);
		if (errno == 0 && end && *end == '\0' && v > 0) {
			if (v < FDE_LOCK_TIMEOUT_MIN_MS)
				return FDE_LOCK_TIMEOUT_MIN_MS;
			if (v > FDE_LOCK_TIMEOUT_MAX_MS)
				return FDE_LOCK_TIMEOUT_MAX_MS;
			return (uint32_t)v;
		}
	}
	return g_lock_timeout_ms;
}

static int normalize_uuid_str(const char *s, char out[37])
{
	int nonzero = 0;

	if (!s || strlen(s) != 36)
		return 0;
	for (size_t i = 0; i < 36; i++) {
		char c = s[i];

		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (c != '-')
				return 0;
			out[i] = '-';
		} else if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
			   (c >= 'A' && c <= 'F')) {
			if (c != '0')
				nonzero = 1;
			out[i] = (char)tolower((unsigned char)c);
		} else {
			return 0;
		}
	}
	out[36] = '\0';
	return nonzero;
}

int fde_probe_luks_uuid(const char *device, char out_uuid[37])
{
	const char *dir = secure_getenv("AURORA_SEP_TOKEN_DIR");
	struct crypt_device *cd = NULL;
	const char *u;
	int r;

	if (!device || !out_uuid)
		return -EINVAL;
	if (dir && *dir)
		crypt_token_set_external_path(dir);
	r = crypt_init(&cd, device);
	if (r < 0)
		return r;
	r = crypt_load(cd, CRYPT_LUKS2, NULL);
	if (r < 0) {
		crypt_free(cd);
		return r;
	}
	u = crypt_get_uuid(cd);
	if (!u || !normalize_uuid_str(u, out_uuid)) {
		crypt_free(cd);
		return -EINVAL;
	}
	crypt_free(cd);
	return 0;
}

uint64_t fde_monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

int fde_flock_wait_until(int fd, uint64_t deadline_ms)
{
	uint32_t sleep_ms = 10;

	for (;;) {
		uint64_t now, rem;
		struct timespec req;

		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return 0;
		if (errno == EINTR)
			continue;
		if (errno != EWOULDBLOCK && errno != EAGAIN)
			return -errno;
		now = fde_monotonic_ms();
		if (now >= deadline_ms)
			return -ETIMEDOUT;
		rem = deadline_ms - now;
		if (rem < sleep_ms)
			sleep_ms = (uint32_t)rem;
		if (sleep_ms == 0)
			sleep_ms = 1;
		req.tv_sec = (time_t)(sleep_ms / 1000u);
		req.tv_nsec = (long)((sleep_ms % 1000u) * 1000000u);
		nanosleep(&req, NULL);
		if (sleep_ms < 50)
			sleep_ms = sleep_ms * 2 > 50 ? 50 : sleep_ms * 2;
	}
}

int fde_flock_wait(int fd, uint32_t timeout_ms)
{
	return fde_flock_wait_until(fd, fde_monotonic_ms() + (uint64_t)timeout_ms);
}

/*
 * Open (creating it if needed) the lock file name in state_dir. Any failure is
 * reported here with its real cause and returned as -ENOLCK, so a caller can't
 * mistake the file system's -EACCES for the Secure Enclave refusing a password.
 */
static int open_lock_file(const char *state_dir, const char *name)
{
	char path[4096];
	int fd, r;

	r = fde_ensure_dir_0700(state_dir);
	if (r == 0 && snprintf(path, sizeof(path), "%s/%s", state_dir, name) >= (int)sizeof(path))
		r = -ENAMETOOLONG;
	if (r == 0) {
		fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
		if (fd >= 0)
			return fd;
		r = -errno;
	}
	fprintf(stderr, "aurora-sep: cannot open the lock file %s/%s (%s)\n", state_dir, name,
		strerror(-r));
	return -ENOLCK;
}

static struct {
	char uuid[37];
	int fd;
	int refs;
} g_vol_locks[FDE_HELD_LOCKS_MAX];

static int g_bag_lock_fd = -1;
static int g_bag_lock_refs = 0;

int fde_bag_lock_acquire_until(const char *state_dir, uint64_t deadline_ms,
			       struct fde_bag_lock *lk)
{
	int fd, r;

	if (!state_dir || !*state_dir || !lk)
		return -EINVAL;
	lk->held = 0;
	if (g_bag_lock_refs > 0) {
		g_bag_lock_refs++;
		lk->held = 1;
		return 0;
	}
	/* Enforce canonical order: never acquire global bag lock while holding any volume lock. */
	for (int i = 0; i < FDE_HELD_LOCKS_MAX; i++) {
		if (g_vol_locks[i].refs > 0)
			return -EDEADLK;
	}
	fd = open_lock_file(state_dir, "lock-bag-global");
	if (fd < 0)
		return fd;
	r = fde_flock_wait_until(fd, deadline_ms);
	if (r < 0) {
		close(fd);
		return r;
	}
	g_bag_lock_fd = fd;
	g_bag_lock_refs = 1;
	lk->held = 1;
	return 0;
}

int fde_bag_lock_acquire(const char *state_dir, struct fde_bag_lock *lk)
{
	return fde_bag_lock_acquire_until(state_dir,
					  fde_monotonic_ms() + (uint64_t)fde_get_lock_timeout_ms(),
					  lk);
}

void fde_bag_lock_release(struct fde_bag_lock *lk)
{
	if (!lk || !lk->held)
		return;
	lk->held = 0;
	if (g_bag_lock_refs <= 0)
		return;
	g_bag_lock_refs--;
	if (g_bag_lock_refs == 0 && g_bag_lock_fd >= 0) {
		close(g_bag_lock_fd);
		g_bag_lock_fd = -1;
	}
}

int fde_vol_lock_acquire_until(const char *state_dir, const char *uuid_str,
			       uint64_t deadline_ms, struct fde_vol_lock *lk)
{
	char norm[37], name[48];
	int slot = -1, other_held = 0, fd, r;

	if (!state_dir || !*state_dir || !uuid_str || !lk || !normalize_uuid_str(uuid_str, norm))
		return -EINVAL;
	lk->slot = -1;
	for (int i = 0; i < FDE_HELD_LOCKS_MAX; i++) {
		if (g_vol_locks[i].refs > 0) {
			if (strcmp(g_vol_locks[i].uuid, norm) == 0) {
				g_vol_locks[i].refs++;
				lk->slot = i;
				return 0;
			}
			other_held = 1;
		} else if (slot < 0) {
			slot = i;
		}
	}
	/* Multi-volume locking must always happen under the outermost global bag lock. */
	if (other_held && g_bag_lock_refs == 0)
		return -EDEADLK;
	if (slot < 0)
		return -EMFILE;
	snprintf(name, sizeof(name), "lock-%s", norm);
	fd = open_lock_file(state_dir, name);
	if (fd < 0)
		return fd;
	r = fde_flock_wait_until(fd, deadline_ms);
	if (r < 0) {
		close(fd);
		return r;
	}
	memcpy(g_vol_locks[slot].uuid, norm, 37);
	g_vol_locks[slot].fd = fd;
	g_vol_locks[slot].refs = 1;
	lk->slot = slot;
	return 0;
}

int fde_vol_lock_acquire(const char *state_dir, const char *uuid_str, struct fde_vol_lock *lk)
{
	return fde_vol_lock_acquire_until(state_dir, uuid_str,
					  fde_monotonic_ms() + (uint64_t)fde_get_lock_timeout_ms(),
					  lk);
}

void fde_vol_lock_release(struct fde_vol_lock *lk)
{
	int s;

	if (!lk || lk->slot < 0 || lk->slot >= FDE_HELD_LOCKS_MAX)
		return;
	s = lk->slot;
	lk->slot = -1;
	if (g_vol_locks[s].refs <= 0)
		return;
	g_vol_locks[s].refs--;
	if (g_vol_locks[s].refs == 0) {
		close(g_vol_locks[s].fd);
		g_vol_locks[s].fd = -1;
		g_vol_locks[s].uuid[0] = '\0';
	}
}
