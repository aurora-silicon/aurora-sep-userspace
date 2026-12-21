#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end check of pam_aurora_touchid and aurora-touchid-rearm without a
Mac: real libpam stacks, stand-in modules for pam_unix and pam_fprintd, a
fake lockout device and a socket server that starts the helper per
connection as systemd's Accept=yes does. Run from the Makefile's check."""
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent
MODULE = TOP / 'pam_aurora_touchid.so'
HELPER = TOP / 'aurora-touchid-rearm-test'
FAKE = HERE / 'pam_fake.so'
DRIVER = HERE / 'pam-stack-check'
MAGIC = b'AURORA-REARM-1\n'
PAM_SUCCESS, PAM_AUTH_ERR = 0, 7
USER = pwd.getpwuid(os.getuid()).pw_name


def system_module(name):
    for d in (os.environ.get('AURORA_TEST_PAM_DIR', '/nonexistent'), '/usr/lib64/security', '/usr/lib/security',
              '/usr/lib/x86_64-linux-gnu/security', '/usr/lib/aarch64-linux-gnu/security'):
        if (Path(d) / name).exists():
            return f'{d}/{name}'
    raise unittest.SkipTest(f'{name} not found')


class Rig:
    def __init__(self, tmp):
        self.tmp = Path(tmp)
        self.device = self.tmp / 'device'
        self.fprint = self.tmp / 'fprint'
        self.conf = self.tmp / 'pam.d'
        self.sock = str(self.tmp / 'rearm.sock')
        self.conf.mkdir()
        (self.fprint / USER / 'apple-sep').mkdir(parents=True)
        (self.conf / 'aurora-touchid-rearm').write_text(
            f'auth required {FAKE} password\naccount required {FAKE}\n')
        self.connections = 0
        self.replies = []
        self.stopping = False
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.sock)
        self.server.listen(4)
        self.env = dict(os.environ,
                        AURORA_REARM_TEST_DEVICE=str(self.device),
                        AURORA_REARM_TEST_FPRINT_DIR=str(self.fprint),
                        AURORA_REARM_TEST_CONFDIR=str(self.conf))
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            if self.stopping:
                conn.close()
                return
            self.connections += 1
            subprocess.run([HELPER], stdin=conn.fileno(), stdout=conn.fileno(),
                           env=self.env, check=False, timeout=20)
            conn.close()

    def stop(self):
        # Close the listening socket only once serve() has returned. Closed
        # under a thread about to enter accept(), its descriptor number goes
        # to the next test's socket, and this rig's thread then answers that
        # test with this rig's (deleted) device: "ok not-locked".
        self.stopping = True
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wake:
            wake.connect(self.sock)
        self.thread.join(timeout=30)
        if self.thread.is_alive():
            raise RuntimeError('the rig\'s server thread did not stop')
        self.server.close()

    def lock(self, state):
        self.device.write_text(state + '\n')

    def state(self):
        return self.device.read_text().strip()

    def stack(self, name, module_line):
        # Authselect's system-auth after authselect-vendor-local: fingerprint,
        # then pam_unix with the re-arm module behind it.
        permit, deny = system_module('pam_permit.so'), system_module('pam_deny.so')
        (self.conf / name).write_text(
            f'auth sufficient {FAKE} finger\n'
            f'auth [success=ok new_authtok_reqd=ok default=2] {FAKE} password\n'
            f'{module_line}\n'
            f'auth sufficient {permit}\n'
            f'auth required {deny}\n')

    def authenticate(self, name, password, finger='nomatch', rhost=None, right='right'):
        env = dict(os.environ, AURORA_TEST_PASSWORD=right, AURORA_TEST_FINGER=finger)
        out = subprocess.run([DRIVER, str(self.conf), name, USER, password] + ([rhost] if rhost else []), env=env,
                             capture_output=True, text=True, check=True, timeout=30)
        return int(out.stdout)

    def direct(self, user, password, raw=None, fields=('service=gdm-password', 'host=local')):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(self.sock)
        tail = b''.join(f.encode() + b'\0' for f in fields)
        c.sendall(raw if raw is not None else MAGIC + user.encode() + b'\0' + password.encode() + b'\0' + tail)
        c.shutdown(socket.SHUT_WR)
        reply = c.recv(256).decode()
        c.close()
        return reply.strip()


class RearmTest(unittest.TestCase):
    def setUp(self):
        os.environ['AURORA_TEST_PASSWORD'] = 'right'
        self.tmpdir = tempfile.TemporaryDirectory()
        self.rig = Rig(self.tmpdir.name)
        self.module = f'-auth optional {MODULE} socket={self.rig.sock}'
        self.rig.stack('client', self.module)
        for name in ('gdm-password', 'login', 'su', 'sudo', 'polkit-1', 'sshd'):
            self.rig.stack(name, self.module)

    def tearDown(self):
        self.rig.stop()
        self.tmpdir.cleanup()

    def test_password_rearms_a_lockout(self):
        self.rig.lock('locked')
        self.assertEqual(self.rig.authenticate('client', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_wrong_password_never_reaches_the_service(self):
        self.rig.lock('locked')
        self.assertEqual(self.rig.authenticate('client', 'wrong'), PAM_AUTH_ERR)
        self.assertEqual(self.rig.connections, 0)
        self.assertEqual(self.rig.state(), 'locked')

    def test_fingerprint_success_does_not_rearm(self):
        self.rig.lock('locked')
        self.assertEqual(self.rig.authenticate('client', 'right', finger='match'), PAM_SUCCESS)
        self.assertEqual(self.rig.connections, 0)
        self.assertEqual(self.rig.state(), 'locked')

    def test_not_locked_checks_nothing(self):
        self.rig.lock('unlocked')
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'ok not-locked')
        self.assertEqual(self.rig.authenticate('client', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'unlocked')

    def test_password_clears_pending_failures(self):
        self.rig.lock('unlocked 2 1')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok cleared')
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_pending_failures_need_the_right_password(self):
        self.rig.lock('unlocked 2 1')
        self.assertNotEqual(self.rig.direct(USER, 'wrong'), 'ok cleared')
        self.assertEqual(self.rig.state(), 'unlocked 2 1')

    def test_older_driver_is_called_only_for_a_lockout(self):
        # Its re-arm waits for a running capture: never call it otherwise.
        self.rig.lock('unlocked 2')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok not-locked')
        self.assertEqual(self.rig.state(), 'unlocked 2')

    def test_root_password_restarts_the_password_clock(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('unlocked 0 1')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok noted')
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_root_password_is_still_checked(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('unlocked 0 1')
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused password')
        self.assertEqual(self.rig.state(), 'unlocked 0 1')

    def test_user_lock_screen_is_no_password_oracle(self):
        # Nothing pending, a user's own caller: no password check at all.
        self.rig.env['AURORA_REARM_TEST_PEER'] = str(os.getuid() or 1000)
        self.rig.lock('unlocked 0 1')
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'ok not-locked')
        self.assertEqual(self.rig.state(), 'unlocked 0 1')

    def test_first_password_after_boot_arms_touch_id(self):
        self.rig.lock('required')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok armed')
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_after_boot_wait_needs_the_right_password(self):
        self.rig.lock('required')
        self.assertEqual(self.rig.authenticate('client', 'wrong'), PAM_AUTH_ERR)
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused password')
        self.assertEqual(self.rig.state(), 'required')

    def test_after_boot_wait_ends_through_the_stack(self):
        self.rig.lock('required')
        self.assertEqual(self.rig.authenticate('client', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'rearmed')

    def drop_prints(self):
        (self.rig.fprint / USER / 'apple-sep').rmdir()

    def test_login_before_the_first_enrolment_arms_touch_id(self):
        # The login screen's password, before the account has a finger:
        # the boot's wait is the machine's, so it arms (sep-userspace#47).
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        for service in ('gdm-password', 'login'):
            self.rig.lock('required')
            self.assertEqual(self.rig.authenticate(service, 'right'), PAM_SUCCESS)
            self.assertEqual(self.rig.state(), 'boot-wait-ended', service)

    def test_other_services_without_prints_keep_the_wait(self):
        # su, sudo and polkit can be started from an ssh shell; sshd and a
        # named remote host are remote. None arms for an account without prints.
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        self.rig.lock('required')
        for service in ('su', 'sudo', 'polkit-1', 'sshd', 'client'):
            self.assertEqual(self.rig.authenticate(service, 'right'), PAM_SUCCESS)
            self.assertEqual(self.rig.state(), 'required', service)
        self.assertEqual(self.rig.authenticate('gdm-password', 'right', rhost='192.0.2.7'), PAM_SUCCESS)
        self.assertEqual(self.rig.authenticate('login', 'right', rhost='192.0.2.7'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'required')

    def test_fields_need_service_and_host(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        self.rig.lock('required')
        for fields in ((), ('service=gdm-password',), ('host=local',),
                       ('service=gdm-password', 'host=remote'),
                       ('service=gdm-password', 'host=local', 'host=remote'),
                       ('service=gdm-passwordX', 'host=local')):
            self.assertEqual(self.rig.direct(USER, 'right', fields=fields),
                             'refused no enrolled fingerprints', fields)
        self.assertEqual(self.rig.state(), 'required')

    def test_prints_arm_from_any_service(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        for service in ('su', 'sudo', 'polkit-1', 'sshd'):
            self.rig.lock('required')
            self.assertEqual(self.rig.authenticate(service, 'right'), PAM_SUCCESS)
            self.assertEqual(self.rig.state(), 'rearmed', service)

    def test_long_password_still_rearms_without_fields(self):
        # A password too long for the fields: the request goes without them,
        # as from an older module.
        long = 'p' * (1024 - len(MAGIC) - len(USER) - 2 - 5)
        self.rig.env['AURORA_TEST_PASSWORD'] = long
        self.rig.lock('locked')
        self.assertEqual(self.rig.authenticate('gdm-password', long, right=long), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_first_password_without_prints_answers_armed(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required')
        self.drop_prints()
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok armed')
        self.assertEqual(self.rig.state(), 'boot-wait-ended')

    def test_first_password_without_prints_is_still_checked(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required')
        self.drop_prints()
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused password')
        self.assertEqual(self.rig.state(), 'required')

    def test_users_own_caller_without_prints_is_no_password_oracle(self):
        # A user's own lock screen (Plasma) for an account with no finger:
        # refused before any password check, as before.
        if os.getuid() == 0:
            self.skipTest('needs a non-root caller')
        self.rig.env['AURORA_REARM_TEST_PEER'] = str(os.getuid())
        self.rig.lock('required')
        self.drop_prints()
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'required')

    def test_lockout_still_needs_an_enrolled_account(self):
        # Only the boot's wait is the machine's; a lockout after failed
        # matches still needs the password of an account with prints.
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        self.rig.lock('locked')
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'locked')
        # Behind the wait: the driver ends the wait alone, the lockout stays.
        self.rig.lock('required-failed')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok boot-wait-ended')
        self.assertEqual(self.rig.state(), 'locked')
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'locked')

    def test_kernel_without_the_boot_wait_flag_keeps_the_wait(self):
        # An older kernel refuses SEP_BIO_REARM_FLAG_BOOT_WAIT_ONLY: the
        # password arms nothing for an account without prints, as before.
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        self.rig.lock('required-old')
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'required-old')
        self.assertEqual(self.rig.authenticate('gdm-password', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'required-old')

    def test_lockout_and_boot_wait_rearm_with_prints(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required-failed')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok rearmed')
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_root_password_without_prints_checks_nothing_when_armed(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.drop_prints()
        for state in ('unlocked 0 1', 'unlocked 2 1'):
            self.rig.lock(state)
            self.assertEqual(self.rig.direct(USER, 'wrong'), 'ok no-prints')
            self.assertEqual(self.rig.state(), state)

    def test_older_module_without_fields_keeps_the_wait(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required')
        self.drop_prints()
        self.assertEqual(self.rig.direct(USER, 'right', fields=()), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'required')

    def test_recorded_lockout_behind_the_wait_needs_an_enrolled_account(self):
        # After a restart the driver reports the wait over a lockout restored
        # from its record (a lapsed credential: no failed matches). The
        # driver ends the wait alone; the lockout stays.
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required')
        self.drop_prints()
        self.rig.env['AURORA_REARM_TEST_LOCKOUT'] = '1'
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok boot-wait-ended')
        self.assertEqual(self.rig.state(), 'locked')

    def test_recorded_lockout_behind_the_wait_rearms_with_prints(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = '0'
        self.rig.lock('required')
        self.rig.env['AURORA_REARM_TEST_LOCKOUT'] = '1'
        self.assertTrue(self.rig.direct(USER, 'right').startswith('ok '))
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_users_own_caller_with_prints_still_arms_after_boot(self):
        if os.getuid() == 0:
            self.skipTest('needs a non-root caller')
        self.rig.env['AURORA_REARM_TEST_PEER'] = str(os.getuid())
        self.rig.lock('required')
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused password')
        self.assertEqual(self.rig.direct(USER, 'right', fields=('service=sshd', 'host=remote')), 'ok armed')
        self.assertEqual(self.rig.state(), 'rearmed')

    def test_service_rechecks_the_password(self):
        self.rig.lock('locked')
        self.assertEqual(self.rig.direct(USER, 'wrong'), 'refused password')
        self.assertEqual(self.rig.state(), 'locked')

    def test_service_refuses_another_users_account(self):
        if os.getuid() == 0:
            self.skipTest('needs a non-root caller')
        self.rig.lock('locked')
        self.assertEqual(self.rig.direct('root', 'right'), 'refused not the caller\'s account')
        self.assertEqual(self.rig.state(), 'locked')

    def test_service_refuses_a_user_without_prints(self):
        self.rig.lock('locked')
        (self.rig.fprint / USER / 'apple-sep').rmdir()
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused no enrolled fingerprints')
        self.assertEqual(self.rig.state(), 'locked')

    def test_service_refuses_malformed_requests(self):
        self.rig.lock('locked')
        for raw in (b'', b'HELLO', MAGIC + USER.encode(), MAGIC + b'x' * 2000):
            self.assertTrue(self.rig.direct(USER, '', raw=raw).startswith('refused'), raw[:20])
        self.assertEqual(self.rig.state(), 'locked')

    def test_missing_module_keeps_the_stack(self):
        self.rig.stack('nomodule', '-auth optional /nonexistent/pam_aurora_touchid.so')
        self.assertEqual(self.rig.authenticate('nomodule', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.authenticate('nomodule', 'wrong'), PAM_AUTH_ERR)

    def test_a_stopped_rig_answers_no_later_connection(self):
        # The next test's socket may reuse this one's descriptor number, so
        # this rig's thread must be gone before its socket closes.
        self.rig.lock('required')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok armed')
        thread = self.rig.thread
        self.rig.stop()
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.rig.server.fileno(), -1)
        # The wake-up connection is not served.
        self.assertEqual(self.rig.connections, 1)
        self.rig = Rig(tempfile.mkdtemp(dir=self.tmpdir.name))

    def test_service_down_keeps_the_stack(self):
        self.rig.stack('down', f'-auth optional {MODULE} socket={self.rig.tmp}/absent.sock')
        self.rig.lock('locked')
        self.assertEqual(self.rig.authenticate('down', 'right'), PAM_SUCCESS)
        self.assertEqual(self.rig.state(), 'locked')


class BootTest(unittest.TestCase):
    """aurora-touchid-rearm --boot and --status against the fake device."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.device = self.tmp / 'device'
        self.conf = self.tmp / 'touchid.conf'
        self.device.write_text('unlocked 0 1\n')
        # A Mac whose kernel enabled its Secure Enclave has a *.sep device.
        self.platform = self.tmp / 'platform'
        (self.platform / '2c3800000.sep').mkdir(parents=True)
        self.env = dict(os.environ, AURORA_REARM_TEST_DEVICE=str(self.device),
                        AURORA_REARM_TEST_CONF=str(self.conf),
                        AURORA_REARM_TEST_PLATFORM=str(self.platform))

    def tearDown(self):
        self.tmpdir.cleanup()

    def run_helper(self, arg):
        return subprocess.run([HELPER, arg], env=self.env, capture_output=True, text=True,
                              check=False, timeout=60)

    def state(self):
        return self.device.read_text().strip()

    def test_default_waits_for_the_password_as_macos(self):
        # No file, as macOS after a restart.
        out = self.run_helper('--boot')
        self.assertEqual(out.returncode, 0)
        self.assertEqual(self.state(), 'required')
        self.assertIn('password after boot: yes', self.run_helper('--status').stdout)

    def test_shipped_file_keeps_the_default(self):
        self.conf.write_text((Path(__file__).resolve().parent.parent / 'touchid.conf').read_text())
        self.assertEqual(self.run_helper('--boot').returncode, 0)
        self.assertEqual(self.state(), 'required')

    def test_missing_key_keeps_the_default(self):
        self.conf.write_text('# nothing set\n')
        self.assertEqual(self.run_helper('--boot').returncode, 0)
        self.assertEqual(self.state(), 'required')

    def test_no_keeps_touch_id_from_the_first_login(self):
        self.conf.write_text('require_password_after_boot = no\n')
        self.assertEqual(self.run_helper('--boot').returncode, 0)
        self.assertEqual(self.state(), 'unlocked 0 1')
        self.assertIn('password after boot: no', self.run_helper('--status').stdout)

    def test_yes_waits_for_the_password(self):
        self.conf.write_text('# macOS-like\nrequire_password_after_boot=yes  # comment\n')
        out = self.run_helper('--boot')
        self.assertEqual(out.returncode, 0)
        self.assertEqual(self.state(), 'required')
        st = self.run_helper('--status').stdout
        self.assertIn('locked: waits for the first password since boot', st)
        self.assertIn('password after boot: yes', st)

    def test_a_typo_counts_as_yes(self):
        self.conf.write_text('require_password_after_boot = yse\n')
        self.assertEqual(self.run_helper('--boot').returncode, 0)
        self.assertEqual(self.state(), 'required')

    def test_older_kernel_keeps_touch_id_working(self):
        self.conf.write_text('require_password_after_boot = yes\n')
        self.device.write_text('old-driver\n')
        out = self.run_helper('--boot')
        self.assertEqual(out.returncode, 0)
        self.assertIn('cannot', out.stdout)
        self.assertEqual(self.state(), 'old-driver')

    def test_no_touch_id_is_not_an_error(self):
        self.conf.write_text('require_password_after_boot = yes\n')
        self.device.unlink()
        out = self.run_helper('--status')
        self.assertEqual(out.returncode, 0)
        self.assertIn('no Touch ID', out.stdout)

    def test_boot_does_not_wait_without_a_secure_enclave(self):
        # No SEP profile for this SoC: no *.sep device, so the re-arm node
        # can never appear. --boot must not hold the boot for its 30 s wait.
        self.conf.write_text('require_password_after_boot = yes\n')
        (self.platform / '2c3800000.sep').rmdir()
        self.device.unlink()
        start = time.monotonic()
        out = self.run_helper('--boot')
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(out.returncode, 0)
        self.assertIn('no Touch ID', out.stdout)

    def test_unknown_argument(self):
        self.assertEqual(self.run_helper('--frobnicate').returncode, 2)


class FaillockPolicyTest(unittest.TestCase):
    """Shipped PAM stack and socket unit enforce pam_faillock and per-source concurrency limits."""

    def setUp(self):
        os.environ['AURORA_TEST_PASSWORD'] = 'right'
        self.tmpdir = tempfile.TemporaryDirectory()
        self.rig = Rig(self.tmpdir.name)
        self.faillock_dir = Path(self.tmpdir.name) / 'faillock'
        self.faillock_dir.mkdir()
        faillock = system_module('pam_faillock.so')
        shipped = (TOP / 'aurora-touchid-rearm.pam').read_text()
        lines = []
        for line in shipped.splitlines():
            s = line.strip()
            if not s or s.startswith('#'):
                continue
            line = line.replace('pam_faillock.so', f'{faillock} dir={self.faillock_dir} deny=3 unlock_time=600')
            if 'auth' in line.split()[:1] and 'pam_unix.so' in line:
                line = line.replace('pam_unix.so', f'{FAKE} password')
            elif 'account' in line.split()[:1] and 'pam_unix.so' in line:
                line = line.replace('pam_unix.so', f'{FAKE}')
            lines.append(line)
        (self.rig.conf / 'aurora-touchid-rearm').write_text('\n'.join(lines) + '\n')

    def tearDown(self):
        self.rig.stop()
        self.tmpdir.cleanup()

    def test_shipped_pam_config_includes_faillock(self):
        text = (TOP / 'aurora-touchid-rearm.pam').read_text()
        self.assertRegex(text, r'(?m)^auth\s+\S+\s+pam_faillock\.so\s+preauth\b')
        self.assertRegex(text, r'(?m)^auth\s+\S+\s+pam_faillock\.so\s+authfail\b')
        self.assertRegex(text, r'(?m)^auth\s+\S+\s+pam_faillock\.so\s+authsucc\b')
        self.assertRegex(text, r'(?m)^account\s+required\s+pam_faillock\.so\b')

    def test_socket_unit_limits_connections_per_source(self):
        text = (TOP / 'aurora-touchid-rearm.socket').read_text()
        self.assertRegex(text, r'(?m)^MaxConnectionsPerSource=[12]$')

    def test_repeated_failures_lock_out_non_root_rearm(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = str(os.getuid() or 1000)
        self.rig.lock('locked')
        for attempt in ('bad1', 'bad2', 'bad3'):
            self.assertEqual(self.rig.direct(USER, attempt), 'refused password')
            self.assertEqual(self.rig.state(), 'locked')
        # After hitting deny=3, even the right password is refused until unlock_time or reset.
        self.assertEqual(self.rig.direct(USER, 'right'), 'refused password')
        self.assertEqual(self.rig.state(), 'locked')

    def test_valid_password_within_limit_rearms_and_clears_failures(self):
        self.rig.env['AURORA_REARM_TEST_PEER'] = str(os.getuid() or 1000)
        self.rig.lock('locked')
        self.assertEqual(self.rig.direct(USER, 'bad1'), 'refused password')
        self.assertEqual(self.rig.direct(USER, 'right'), 'ok rearmed')
        self.assertEqual(self.rig.state(), 'rearmed')


if __name__ == '__main__':
    for f in (MODULE, HELPER, FAKE, DRIVER):
        if not f.exists():
            sys.exit(f'{f} is not built; run make check')
    unittest.main(verbosity=2)
