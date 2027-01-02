/* SPDX-License-Identifier: MIT */
/*
 * Shared durable-directory and transaction lock protocol for aurora-sep LUKS2
 * tools (aurora-sep-fde, PAM passwd-hook, and aurora-sep-cryptenroll).
 *
 * Canonical lock order (deadlock-free across all processes):
 *   1. Global bag-propagation lock (<state-dir>/lock-bag-global), taken ONLY
 *      by commands that create, update, or propagate a user's key bag across
 *      volumes (enroll, add-user, change-password, reset-password,
 *      passwd-hook, sync). Single-volume commands (remove-user, set-owner,
 *      recovery, remove-passphrase, aurora-sep-cryptenroll) do NOT take this
 *      lock so operations on different volumes stay parallel.
 *   2. Per-volume exclusive lock (<state-dir>/lock-<luks-uuid>), keyed by the
 *      LUKS2 volume UUID so every path/symlink/dm/loop alias reaches the same
 *      lock. Taking a second distinct volume lock without holding the global
 *      bag lock, or taking the global bag lock while holding any volume lock,
 *      is rejected with -EDEADLK.
 *   3. Leaf registry lock (<volumes-file>.lock), held briefly only while
 *      rewriting the registered volumes list; never acquires any other lock.
 *
 * Both tools resolve the same default state directory
 * (/var/lib/aurora-sep/fde-state, overridable via AURORA_SEP_FDE_STATE_DIR
 * for non-setuid callers; all concurrent tools on the same host must share
 * the same state directory to exclude each other).
 *
 * Locks are reentrant within one process and use bounded flock() waits so
 * callers (including PAM passwd-hook) never hang indefinitely behind a holder
 * stalled at a password prompt. Lock files are never unlinked, so a lock file
 * left behind by a killed process does not block subsequent callers.
 */
#ifndef AURORA_SEP_FDE_LOCK_H
#define AURORA_SEP_FDE_LOCK_H

#include <stddef.h>
#include <stdint.h>

#define FDE_STATE_DIR_DEFAULT		"/var/lib/aurora-sep/fde-state"
#define FDE_LOCK_TIMEOUT_DEFAULT_MS	30000u
#define FDE_LOCK_TIMEOUT_PASSWD_HOOK_MS	10000u
#define FDE_LOCK_TIMEOUT_MIN_MS		50u
#define FDE_LOCK_TIMEOUT_MAX_MS		600000u
#define FDE_HELD_LOCKS_MAX		16

/* Exit codes shared between aurora-sep-fde and pam_aurora_sep_fde. */
#define FDE_EXIT_OK			0
#define FDE_EXIT_ERROR			1
#define FDE_EXIT_USAGE			2
#define FDE_EXIT_TIMEOUT		3	/* lock timed out; no state changed */
#define FDE_EXIT_PARTIAL		4	/* partial update; run sync */

struct fde_vol_lock {
	int slot;
};

struct fde_bag_lock {
	int held;
};

int fde_fsync_dir(const char *dir);
int fde_ensure_dir_0700(const char *dir);

const char *fde_resolve_state_dir(char *buf, size_t size);

void fde_set_lock_timeout_ms(uint32_t ms);
uint32_t fde_get_lock_timeout_ms(void);
uint64_t fde_monotonic_ms(void);

int fde_flock_wait_until(int fd, uint64_t deadline_ms);
int fde_flock_wait(int fd, uint32_t timeout_ms);
int fde_probe_luks_uuid(const char *device, char out_uuid[37]);

int fde_bag_lock_acquire_until(const char *state_dir, uint64_t deadline_ms,
			       struct fde_bag_lock *lk);
int fde_bag_lock_acquire(const char *state_dir, struct fde_bag_lock *lk);
void fde_bag_lock_release(struct fde_bag_lock *lk);

int fde_vol_lock_acquire_until(const char *state_dir, const char *uuid_str,
			       uint64_t deadline_ms, struct fde_vol_lock *lk);
int fde_vol_lock_acquire(const char *state_dir, const char *uuid_str, struct fde_vol_lock *lk);
void fde_vol_lock_release(struct fde_vol_lock *lk);

#endif
