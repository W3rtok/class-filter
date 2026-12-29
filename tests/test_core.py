# -*- coding: utf-8 -*-
"""Минимальные регрессионные тесты ядра class_filter (без GUI и сети)."""
import base64
import os
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# На Windows/не-Linux модули отсутствуют — подставляем минимальные заглушки
if os.name != "posix":
    if not hasattr(os, "geteuid"):
        os.geteuid = lambda: 1000
    for _name in ("fcntl", "termios", "pty", "pwd"):
        if _name not in sys.modules:
            _m = types.ModuleType(_name)
            if _name == "fcntl":
                _m.ioctl = lambda *a: 0
            if _name == "termios":
                _m.TIOCSCTTY = 0
                _m.TCSAFLUSH = 0
            if _name == "pwd":
                _m.getpwnam = lambda u: types.SimpleNamespace(pw_dir=os.path.expanduser("~"))
                _m.getpwuid = lambda u: types.SimpleNamespace(pw_name="user", pw_dir=os.path.expanduser("~"))
            sys.modules[_name] = _m

import class_filter as cf  # noqa: E402

BASH = None
for _cand in ("/bin/bash", r"C:\Program Files\Git\bin\bash.exe"):
    if os.path.isfile(_cand):
        BASH = _cand
        break


class UrlValidationTests(unittest.TestCase):
    def test_blocks_local_and_spoofed_urls(self):
        for bad in (
            "http://localhost/secret",
            "http://127.0.0.1:8080/admin",
            "http://[::1]/",
            "http://user:pass@school.ru/",
            "http://school.ru:99999/",
            "javascript:alert(1)",
            "ftp://school.ru/file",
            "https://school.ru/with space",
            "https://",
        ):
            self.assertIsNone(cf.validate_agent_url(bad), bad)

    def test_allows_normal_urls(self):
        for good in (
            "https://school.ru/",
            "http://www.school.ru:8080/lesson?x=1",
            "https://生理.example.org/path",
        ):
            self.assertEqual(cf.validate_agent_url(good), good)


class SshErrorTests(unittest.TestCase):
    def test_command_error_vs_transport(self):
        kind, msg = cf._classify_ssh_error("permission denied", rc=1)
        self.assertEqual(kind, "cmd_error")
        self.assertIn("кодом 1", msg)

        kind, _ = cf._classify_ssh_error("Connection refused", rc=255)
        self.assertEqual(kind, "offline")

        kind, _ = cf._classify_ssh_error("REMOTE HOST IDENTIFICATION HAS CHANGED!", rc=255)
        self.assertEqual(kind, "host_key_changed")

        kind, _ = cf._classify_ssh_error("Permission denied (publickey).", rc=255)
        self.assertEqual(kind, "auth_error")


class AgentCliTests(unittest.TestCase):
    def test_rejects_unknown_and_mixed_flags(self):
        for args in (
            ["--agent"],
            ["--agent", "--status", "--apply"],
            ["--agent", "--apply", "--extra"],
            ["--status"],
            [],
        ):
            self.assertEqual(cf.run_agent_cli(args), 2, args)


class KeyGenerationTests(unittest.TestCase):
    def test_regeneration_keeps_old_key_on_failure(self):
        keygen = cf.shutil.which("ssh-keygen")
        if not keygen:
            self.skipTest("ssh-keygen не найден")
        with tempfile.TemporaryDirectory() as td:
            orig_dir, orig_priv, orig_pub = cf.TEACHER_KEY_DIR, cf.TEACHER_KEY_FILE, cf.TEACHER_PUB_FILE
            cf.TEACHER_KEY_DIR = td
            cf.TEACHER_KEY_FILE = os.path.join(td, "id_ed25519")
            cf.TEACHER_PUB_FILE = cf.TEACHER_KEY_FILE + ".pub"
            try:
                cf.ensure_teacher_ssh_key(overwrite=False)
                with open(cf.TEACHER_PUB_FILE, encoding="utf-8") as f:
                    old_pub = f.read()
                orig_run = cf.subprocess.run
                cf.subprocess.run = lambda *a, **kw: types.SimpleNamespace(
                    returncode=1, stdout="", stderr="simulated failure"
                )
                try:
                    with self.assertRaises(RuntimeError):
                        cf.ensure_teacher_ssh_key(overwrite=True)
                finally:
                    cf.subprocess.run = orig_run
                with open(cf.TEACHER_PUB_FILE, encoding="utf-8") as f:
                    self.assertEqual(f.read(), old_pub)
                self.assertEqual(len(os.listdir(td)), 2, "временные файлы не должны остаться")
            finally:
                cf.TEACHER_KEY_DIR, cf.TEACHER_KEY_FILE, cf.TEACHER_PUB_FILE = orig_dir, orig_priv, orig_pub


class AuthCancelTests(unittest.TestCase):
    def test_cancel_prevents_privilege_assignment(self):
        priv = cf.PrivilegeManager()
        ok, _ = priv.verify_password("any-password", is_cancelled=lambda: True)
        self.assertFalse(ok)
        self.assertIsNone(priv.method)
        self.assertEqual(priv._password, "")


class GeneratedScriptsTests(unittest.TestCase):
    def test_bash_syntax_and_wrapper_whitelist(self):
        if not BASH:
            self.skipTest("bash не найден")
        scripts = (
            cf.build_ssh_wrapper_script(),
            cf.build_local_student_setup_script(["ssh-ed25519 AAAA test"]),
            cf.build_local_teacher_mode_script(),
        )
        for script in scripts:
            p = subprocess.run([BASH, "-n"], input=script.encode("utf-8"), capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))

        with tempfile.TemporaryDirectory() as td:
            wrap = os.path.join(td, "wrap.sh")
            with open(wrap, "w", encoding="utf-8") as f:
                f.write(cf.build_ssh_wrapper_script())
            os.chmod(wrap, 0o700)
            allowed = cf.SSH_DEPLOY_KEY_CMD + base64.b64encode(b"ssh-ed25519 AAAA test").decode()
            for cmd in ("id", "bash -i", "sudo -i", "echo pwned"):
                p = subprocess.run(
                    [BASH, wrap],
                    env=dict(os.environ, SSH_ORIGINAL_COMMAND=cmd),
                    capture_output=True,
                )
                self.assertNotEqual(p.returncode, 0, cmd)
            p = subprocess.run(
                [BASH, wrap],
                env=dict(os.environ, SSH_ORIGINAL_COMMAND=allowed),
                capture_output=True,
            )
            # В тесте нет настоящего ключа/authorized_keys — главное, что команда не «Отклонено»
            self.assertNotIn("Отклонено".encode("utf-8"), p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
