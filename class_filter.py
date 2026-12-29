#!/usr/bin/env python3
"""Контроль интернета в классе v2.0.4 (единое приложение: Учитель + Ученик).

Архитектура v2.0.4:
  - 100% нативный OpenSSH (/usr/bin/ssh) — ноль зависимостей от paramiko / pynacl / pip.
  - Автоматическое отключение UseDNS и GSSAPI на ПК учеников (подключение за < 0.5 сек).
  - Умная работа с динамическими IP (DHCP): автоподхват <hostname>.local при смене IP.
  - Прозрачная диагностика: отображение реальных причин ошибок и отпечатков SSH-ключей.
  - Потокобезопасный GUI на queue.Queue + автоподгон размеров всех окон под DPI/шрифты.

Режимы запуска:
  class-filter                  Обычный запуск GUI (пароль суперпользователя -> выбор роли ПК)
  class-filter --agent --status CLI-режим агента (вызывается по SSH через /usr/sbin/class-filter-apply)
  class-filter --agent --apply  CLI-режим агента (применение политик и открытие URL из stdin JSON)
"""
from __future__ import annotations

import base64
import errno
import fcntl
import getpass
import hashlib
import importlib
import ipaddress
import json
import logging
import os
import pty
import pwd
import queue
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from class_filter_core import (
    AGENT_BINARY,
    AGENT_HOME,
    AGENT_SUDOERS,
    AGENT_USER,
    APP_VERSION,
    BROWSER_CANDIDATES,
    CHROMIUM_POLICY_DIRS,
    CONFIG_FILE,
    DEFAULT_BUNDLED_KEY,
    DEFAULT_CONFIG,
    DEFAULT_PROFILE,
    DEFAULT_PROFILE_NAME,
    DOMAIN_RE,
    HOST_NAME_RE,
    KNOWN_HOSTS_FILE,
    LOG_DIR,
    LOG_FILE,
    RESTRICTED_KEY_OPTS,
    ROLE_FILE,
    SAFE_PATH_EXPORT,
    SESSION_PROCS,
    SSH_DEPLOY_KEY_CMD,
    SSH_PUBKEY_RE,
    SSH_USER_RE,
    SSH_WRAPPER_BINARY,
    TEACHER_KEY_DIR,
    TEACHER_KEY_FILE,
    TEACHER_PUB_FILE,
    TIMER_MODE_LOCK_THEN_OPEN,
    TIMER_MODE_OPEN_THEN_LOCK,
    UPDATE_CHECK_URL,
    USER_HOME,
    XML_ALLOWED_ATTRS,
    XML_ALLOWED_TAGS,
    _agent_atomic_write_if_changed,
    _base_ssh_args,
    _classify_ssh_error,
    _clean_ssh_env,
    _ensure_known_hosts_file,
    _normalize_profile,
    _parse_agent_json,
    _resolve_user_home,
    _run_capture,
    _ssh_exec_key,
    _ssh_exec_password,
    _verified_mdns_hostname,
    agent_write_browser_policies,
    build_agent_payload,
    build_deps_install_script,
    build_local_student_setup_script,
    build_local_teacher_mode_script,
    build_local_unlock_browsers_script,
    build_remote_script,
    build_ssh_wrapper_script,
    check_host_connection,
    check_latest_version,
    deploy_key_to_host,
    detect_local_subnets,
    discover_hosts_in_network,
    ensure_teacher_ssh_key,
    export_whitelist_file,
    extract_domain,
    extract_valid_ssh_keys,
    forget_known_host,
    get_active_profile,
    get_local_ipv4_addresses,
    get_teacher_key_files,
    is_ip_address,
    is_valid_domain,
    known_host_fingerprint,
    list_known_hosts,
    load_config,
    normalize_url,
    parse_ips,
    parse_version,
    parse_whitelist_file,
    probe_ssh_host,
    push_to_host,
    read_bundled_public_keys,
    read_local_role,
    read_teacher_public_key,
    run_ssh_smart,
    save_config,
    setup_logger,
    short_fingerprint,
    ssh_key_fingerprint,
    to_punycode,
    validate_agent_url,
    validated_ssh_target,
    validated_ssh_user,
    verify_mdns_alias,
)  # noqa: F401

# Точная команда развёртывания ключа: используется и клиентом, и белым списком в обёртке


# =============================================================================
# Встроенный CLI-агент для ПК ученика (--agent --status / --agent --apply)
# Не требует tkinter и каких-либо сторонних модулей Python!
# =============================================================================


def _agent_find_active_session() -> Tuple[str, Optional[int], str, str]:
    if shutil.which("loginctl"):
        out = _run_capture(["loginctl", "list-sessions", "--no-legend"])
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            sid = parts[0]
            props_out = _run_capture(
                [
                    "loginctl",
                    "show-session",
                    sid,
                    "-p",
                    "State",
                    "-p",
                    "Type",
                    "-p",
                    "Name",
                    "-p",
                    "User",
                    "-p",
                    "Display",
                ]
            )
            props: Dict[str, str] = {}
            for pl in props_out.splitlines():
                if "=" in pl:
                    k, v = pl.split("=", 1)
                    props[k.strip()] = v.strip()
            if props.get("State") == "active" and props.get("Type") in ("x11", "wayland"):
                uname = props.get("Name", "")
                uid_str = props.get("User", "")
                if uname and uid_str.isdigit():
                    return uname, int(uid_str), props.get("Display", ""), props.get("Type", "")

    for proc in ("plasmashell", "kwin_x11", "kwin_wayland", "gnome-shell", "xfce4-session", "mate-session", "lxqt-session"):
        pid_out = _run_capture(["pgrep", "-n", proc]).strip()
        if pid_out.isdigit():
            try:
                uid = os.stat(f"/proc/{pid_out}").st_uid
                uname = pwd.getpwuid(uid).pw_name
                return uname, uid, "", ""
            except Exception:
                pass

    who_out = _run_capture(["who"])
    for line in who_out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and (parts[1].startswith(":") or "(:" in line):
            try:
                pw = pwd.getpwnam(parts[0])
                return pw.pw_name, pw.pw_uid, "", ""
            except KeyError:
                pass

    return "", None, "", ""


def _agent_collect_session_env(uid: int, user: str, home: str, init_disp: str, init_stype: str) -> Dict[str, str]:
    xdg_rt = f"/run/user/{uid}"
    env_disp = init_disp
    env_xauth = ""
    env_wayland = ""
    env_dbus = ""
    env_stype = init_stype
    env_desktop = ""

    candidate_pids: List[str] = []
    for proc in SESSION_PROCS:
        for tok in _run_capture(["pgrep", "-u", str(uid), "-x", proc]).split():
            if tok.isdigit() and tok not in candidate_pids:
                candidate_pids.append(tok)
    for tok in _run_capture(["pgrep", "-u", str(uid)]).split():
        if tok.isdigit() and tok not in candidate_pids:
            candidate_pids.append(tok)

    for pid in candidate_pids:
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                raw = f.read()
        except OSError:
            continue
        parsed: Dict[str, str] = {}
        for entry in raw.split(b"\x00"):
            if b"=" in entry:
                k, v = entry.split(b"=", 1)
                parsed[k.decode("utf-8", "ignore")] = v.decode("utf-8", "ignore")
        if not env_disp and parsed.get("DISPLAY"):
            env_disp = parsed["DISPLAY"]
        if not env_wayland and parsed.get("WAYLAND_DISPLAY"):
            env_wayland = parsed["WAYLAND_DISPLAY"]
        xa = parsed.get("XAUTHORITY", "")
        if not env_xauth and xa and os.path.isfile(xa):
            env_xauth = xa
        if not env_dbus and parsed.get("DBUS_SESSION_BUS_ADDRESS"):
            env_dbus = parsed["DBUS_SESSION_BUS_ADDRESS"]
        if not env_stype and parsed.get("XDG_SESSION_TYPE"):
            env_stype = parsed["XDG_SESSION_TYPE"]
        if not env_desktop and parsed.get("XDG_CURRENT_DESKTOP"):
            env_desktop = parsed["XDG_CURRENT_DESKTOP"]
        if ((env_disp and env_xauth) or env_wayland) and env_dbus:
            break

    if not env_wayland and os.path.isdir(xdg_rt):
        try:
            for name in sorted(os.listdir(xdg_rt)):
                if name.startswith("wayland-") and not name.endswith(".lock"):
                    full = os.path.join(xdg_rt, name)
                    try:
                        if os.stat(full).st_uid == uid:
                            env_wayland = name
                            if not env_stype:
                                env_stype = "wayland"
                            break
                    except OSError:
                        pass
        except OSError:
            pass

    if not env_xauth:
        xauth_candidates: List[str] = []
        for base in (xdg_rt, "/tmp"):
            if os.path.isdir(base):
                try:
                    for name in sorted(os.listdir(base)):
                        if name.startswith("xauth_"):
                            xauth_candidates.append(os.path.join(base, name))
                except OSError:
                    pass
        xauth_candidates.append(os.path.join(home, ".Xauthority"))
        for xf in xauth_candidates:
            try:
                if os.stat(xf).st_uid == uid and os.path.isfile(xf):
                    env_xauth = xf
                    break
            except OSError:
                pass

    if not env_disp and not env_wayland:
        env_disp = ":0"
    if not env_dbus and os.path.exists(os.path.join(xdg_rt, "bus")):
        env_dbus = f"unix:path={xdg_rt}/bus"

    res: Dict[str, str] = {
        "HOME": home,
        "USER": user,
        "LOGNAME": user,
        "XDG_RUNTIME_DIR": xdg_rt,
    }
    if env_disp:
        res["DISPLAY"] = env_disp
    if env_xauth:
        res["XAUTHORITY"] = env_xauth
    if env_wayland:
        res["WAYLAND_DISPLAY"] = env_wayland
        res["MOZ_ENABLE_WAYLAND"] = "1"
        res["OZONE_PLATFORM_HINT"] = "auto"
    if env_stype:
        res["XDG_SESSION_TYPE"] = env_stype
    if env_desktop:
        res["XDG_CURRENT_DESKTOP"] = env_desktop
    if env_dbus:
        res["DBUS_SESSION_BUS_ADDRESS"] = env_dbus
    return res


def _agent_launch_urls(urls: List[str], enabled: bool) -> Tuple[bool, str]:
    candidates = list(BROWSER_CANDIDATES)
    if not enabled:
        candidates.append("xdg-open")

    browser = ""
    for b in candidates:
        found = shutil.which(b)
        if found:
            browser = found
            break
    if not browser:
        return False, "Поддерживаемый браузер не найден"

    launch_urls = [urls[0]] if os.path.basename(browser) == "xdg-open" else urls

    user, uid, disp, stype = _agent_find_active_session()
    if not user or uid is None:
        return False, "Нет активной графической сессии (никто не вошёл в систему)"

    try:
        home = pwd.getpwuid(uid).pw_dir
    except KeyError:
        return False, f"Не найден профиль пользователя UID {uid}"

    sess_env = _agent_collect_session_env(uid, user, home, disp, stype)
    runuser_bin = shutil.which("runuser") or ("/sbin/runuser" if os.path.exists("/sbin/runuser") else "")
    systemd_run = shutil.which("systemd-run")
    xdg_rt = sess_env["XDG_RUNTIME_DIR"]
    dbus_addr = sess_env.get("DBUS_SESSION_BUS_ADDRESS", "")

    if systemd_run and os.path.exists(os.path.join(xdg_rt, "bus")):
        sr_cmd = [systemd_run, "--user", "--no-block"]
        for k in (
            "HOME",
            "XDG_RUNTIME_DIR",
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "MOZ_ENABLE_WAYLAND",
            "OZONE_PLATFORM_HINT",
            "XDG_SESSION_TYPE",
            "XDG_CURRENT_DESKTOP",
            "DBUS_SESSION_BUS_ADDRESS",
        ):
            if k in sess_env:
                sr_cmd.append(f"--setenv={k}={sess_env[k]}")
        sr_cmd.append(browser)
        sr_cmd.extend(launch_urls)

        prefix = [runuser_bin, "-u", user, "--"] if runuser_bin else ["sudo", "-u", user]
        full_cmd = prefix + [
            "env",
            f"XDG_RUNTIME_DIR={xdg_rt}",
            f"DBUS_SESSION_BUS_ADDRESS={dbus_addr}",
        ] + sr_cmd
        try:
            r = subprocess.run(
                full_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            if r.returncode == 0:
                return True, "OK"
        except Exception:
            pass

    env_args = ["env"] + [f"{k}={v}" for k, v in sess_env.items()]
    prefix = [runuser_bin, "-u", user, "--"] if runuser_bin else ["sudo", "-u", user]
    full_cmd = prefix + env_args + [browser] + launch_urls
    try:
        subprocess.Popen(
            full_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        time.sleep(0.3)
        return True, "OK"
    except Exception as e:
        return False, f"Не удалось запустить браузер: {e}"


def run_agent_cli(args: List[str]) -> int:
    if args == ["--agent", "--status"]:
        active_user, _, _, _ = _agent_find_active_session()
        info = {
            "agent": "class-filter-student",
            "version": APP_VERSION,
            "hostname": socket.gethostname(),
            "active_user": active_user,
        }
        print(json.dumps(info, ensure_ascii=False))
        return 0

    if args != ["--agent", "--apply"]:
        print(
            "Использование: class_filter.py --agent --status | --agent --apply",
            file=sys.stderr,
        )
        return 2

    if os.geteuid() != 0:
        print(
            f"Требуются права root (запускайте через sudo -n {AGENT_BINARY} --apply)",
            file=sys.stderr,
        )
        return 1

    raw = sys.stdin.read(512 * 1024)
    if not raw.strip():
        print("Пустые входные данные JSON", file=sys.stderr)
        return 1

    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("Корневой элемент должен быть JSON-объектом")
    except Exception as e:
        print(f"Некорректный JSON: {e}", file=sys.stderr)
        return 1

    enabled = bool(payload.get("enabled", True))
    raw_domains = payload.get("domains", [])
    if not isinstance(raw_domains, list) or len(raw_domains) > 5000:
        print("Некорректный список доменов", file=sys.stderr)
        return 1

    raw_urls = payload.get("open_urls", []) or []
    if not isinstance(raw_urls, list) or len(raw_urls) > 25:
        print("Некорректный список URL для открытия", file=sys.stderr)
        return 1

    valid_urls: List[str] = []
    for u in raw_urls:
        checked = validate_agent_url(u)
        if checked and checked not in valid_urls:
            valid_urls.append(checked)

    changed = agent_write_browser_policies(raw_domains, enabled)

    if valid_urls:
        if changed:
            time.sleep(6)
        ok, msg = _agent_launch_urls(valid_urls, enabled)
        if not ok:
            print(msg, file=sys.stderr)
            return 1

    print("OK")
    return 0


# Быстрый выход в CLI-режим агента и генератор обёртки SSH до импорта tkinter
if __name__ == "__main__" and "--agent" in sys.argv[1:]:
    sys.exit(run_agent_cli(sys.argv[1:]))
if __name__ == "__main__" and "--print-ssh-wrapper" in sys.argv[1:]:
    sys.stdout.write(build_ssh_wrapper_script())
    sys.exit(0)


# =============================================================================
# Автоустановка системных зависимостей (только tkinter / openssh-clients / openssh-server)
# =============================================================================


def _notify_bootstrap_error(message: str) -> None:
    print(message, file=sys.stderr)
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    if shutil.which("kdialog"):
        subprocess.run(["kdialog", "--title", "Контроль интернета", "--error", message], check=False)
    elif shutil.which("zenity"):
        subprocess.run(["zenity", "--error", "--title=Контроль интернета", f"--text={message}"], check=False)


def _ensure_tkinter_before_gui() -> None:
    try:
        import tkinter  # noqa: F401
        return
    except ImportError:
        pass

    script = build_deps_install_script(need_tkinter=True, need_ssh_client=not shutil.which("ssh"))
    script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    runner_args = ["bash", "-c", 'echo "$1" | base64 -d | bash', "_", script_b64]

    has_gui = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    installed_ok = False
    err_details = ""

    if os.geteuid() == 0:
        res = subprocess.run(runner_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        installed_ok = res.returncode == 0
        err_details = (res.stderr or res.stdout or "").strip()
    elif has_gui and shutil.which("pkexec"):
        res = subprocess.run(
            [shutil.which("pkexec")] + runner_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        installed_ok = res.returncode == 0
        err_details = (res.stderr or res.stdout or "").strip()
    elif sys.stdin.isatty():
        print("Отсутствует модуль tkinter — выполняю автоматическую установку...")
        sudo_bin = shutil.which("sudo")
        su_bin = shutil.which("su")
        if sudo_bin:
            installed_ok = subprocess.run([sudo_bin] + runner_args, check=False).returncode == 0
        if not installed_ok and su_bin:
            cmd_str = f"bash -c 'echo \"$1\" | base64 -d | bash' _ {shlex.quote(script_b64)}"
            installed_ok = subprocess.run([su_bin, "-c", cmd_str, "root"], check=False).returncode == 0

    if installed_ok:
        importlib.invalidate_caches()
        try:
            import tkinter  # noqa: F401
            return
        except ImportError:
            if os.environ.get("CLASS_FILTER_BOOTSTRAPPED") != "1":
                os.environ["CLASS_FILTER_BOOTSTRAPPED"] = "1"
                os.execv(sys.executable, [sys.executable] + sys.argv)

    _notify_bootstrap_error(
        "Не удалось автоматически установить tkinter.\n"
        "Выполните в Консоли: sudo dnf install -y tkinter3 openssh-clients\n"
        + (f"\nПодробности: {err_details}" if err_details else "")
    )
    sys.exit(1)


_ensure_tkinter_before_gui()

import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk


# =============================================================================
# Пути конфигурации, логирование и работа с профилями
# =============================================================================


LOG = setup_logger()


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Завершает всю группу процессов (su/sudo + дочерний root bash), а не только прямой ребёнок."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, AttributeError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _run_subprocess_group(
    args: List[str],
    *,
    input_data: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 45.0,
) -> Tuple[int, str, str]:
    """Запускает команду в новой сессии и при таймауте убивает всю её группу."""
    proc = subprocess.Popen(
        args,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(input=input_data, timeout=timeout)
        return proc.returncode, out or "", err or ""
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        return 124, "", "Превышено время ожидания"


def _ctty_launcher(args: List[str]) -> List[str]:
    """Запускает команду с выделением controlling terminal без preexec_fn в потоках."""
    code = (
        "import os,fcntl,termios,sys;"
        "os.setsid();"
        "fcntl.ioctl(0, termios.TIOCSCTTY, 0);"
        "os.execvp(sys.argv[1], sys.argv[1:])"
    )
    return [sys.executable, "-c", code] + args


# =============================================================================
# Менеджер прав суперпользователя (sudo / su через PTY)
# Пароль хранится только в RAM и никогда не записывается на диск.
# =============================================================================


class PrivilegeManager:
    def __init__(self) -> None:
        self.method: Optional[str] = "root" if os.geteuid() == 0 else None
        self._password: str = ""

    @property
    def is_authenticated(self) -> bool:
        return self.method is not None

    @staticmethod
    def _run_via_pty(cmd: List[str], password: str, timeout: float = 12.0) -> Tuple[int, str]:
        master_fd, slave_fd = pty.openpty()
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        env.pop("LANGUAGE", None)
        env.pop("SUDO_ASKPASS", None)

        proc = None
        chunks: List[bytes] = []
        sent_pw = False
        try:
            # preexec_fn небезопасен при вызове из фонового потока — выделяем ctty
            # через короткий Python-запускатель, который вызывает os.execvp.
            proc = subprocess.Popen(
                _ctty_launcher(cmd),
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1

            deadline = time.monotonic() + timeout
            buf = b""
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    _kill_process_tree(proc)
                    return 124, "Превышено время ожидания ответа su"
                rlist, _, _ = select.select([master_fd], [], [], min(0.15, rem))
                if rlist:
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError as e:
                        if e.errno == errno.EIO:
                            break
                        raise
                    if not data:
                        break
                    chunks.append(data)
                    buf += data
                    decoded_low = buf.decode("utf-8", errors="ignore").lower()
                    if not sent_pw and ("password:" in decoded_low or "пароль:" in decoded_low):
                        os.write(master_fd, (password + "\n").encode("utf-8"))
                        sent_pw = True
                elif proc.poll() is not None:
                    while True:
                        r2, _, _ = select.select([master_fd], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            d = os.read(master_fd, 4096)
                            if not d:
                                break
                            chunks.append(d)
                        except OSError:
                            break
                    break
            try:
                rc = proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                rc = proc.wait(timeout=2)
            raw_out = b"".join(chunks).decode("utf-8", errors="ignore")
            clean_lines = [
                ln.rstrip("\r")
                for ln in raw_out.splitlines()
                if not re.match(r"^\s*(password|пароль)\s*:\s*$", ln.strip(), re.IGNORECASE)
            ]
            return rc, "\n".join(clean_lines).strip()
        except Exception as e:
            return 1, str(e)
        finally:
            if slave_fd != -1:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc is not None and proc.poll() is None:
                _kill_process_tree(proc)

    def verify_password(
        self, password: str, is_cancelled: Optional[Callable[[], bool]] = None
    ) -> Tuple[bool, str]:
        cancelled = is_cancelled or (lambda: False)

        def commit(method: str, label: str) -> Tuple[bool, str]:
            # Пользователь мог закрыть диалог, пока проверка шла в фоне
            if cancelled():
                return False, "Проверка отменена"
            self.method = method
            self._password = "" if method == "root" else password
            LOG.info("Авторизация суперпользователя подтверждена (%s)", label)
            return True, f"Права суперпользователя подтверждены ({label})"

        if os.geteuid() == 0:
            return commit("root", "root")

        if not password:
            return False, "Введите пароль суперпользователя."

        sudo_not_allowed = False
        sudo_nopasswd = False
        sudo_bin = shutil.which("sudo")
        if sudo_bin:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            env["LANG"] = "C"
            env.pop("LANGUAGE", None)
            env.pop("SUDO_ASKPASS", None)
            try:
                res = _run_subprocess_group(
                    [sudo_bin, "-S", "-k", "-p", "__SUDO_PROMPT__:", "id", "-u"],
                    input_data=password + "\n",
                    env=env,
                    timeout=8,
                )
                res_code, out_s, err_s = res
                out_s = out_s.strip()
                err_s = err_s.strip()
                if res_code == 0 and out_s == "0":
                    if "__SUDO_PROMPT__:" in err_s:
                        return commit("sudo", "sudo")
                    sudo_nopasswd = True
                if "not in the sudoers" in err_s.lower():
                    sudo_not_allowed = True
            except Exception as e:
                LOG.warning("Проверка sudo завершилась исключением: %s", e)

        if cancelled():
            return False, "Проверка отменена"

        su_bin = shutil.which("su")
        if su_bin:
            rc, out = self._run_via_pty(
                [su_bin, "-c", "echo __ROOT_OK__", "root"], password, timeout=8.0
            )
            if rc == 0 and "__ROOT_OK__" in out:
                return commit("su", "su root")

        if cancelled():
            return False, "Проверка отменена"

        if sudo_nopasswd and su_bin:
            cur_u = getpass.getuser()
            rc_u, out_u = self._run_via_pty(
                [su_bin, "-c", "echo __USR_OK__", cur_u], password, timeout=8.0
            )
            if rc_u == 0 and "__USR_OK__" in out_u:
                return commit("sudo", "sudo NOPASSWD")

        if cancelled():
            return False, "Проверка отменена"
        if sudo_not_allowed:
            return False, "Неверный пароль root (текущий пользователь не входит в sudoers)."
        return False, "Неверный пароль суперпользователя (sudo / root)."

    def run_root_script(self, script: str, timeout: float = 45.0) -> Tuple[bool, str]:
        if not self.method:
            return False, "Нет авторизации суперпользователя"

        full_script = SAFE_PATH_EXPORT + "\n" + script
        script_b64 = base64.b64encode(full_script.encode("utf-8")).decode("ascii")
        runner_args = ["bash", "-c", 'echo "$1" | base64 -d | bash', "_", script_b64]

        if self.method == "root":
            try:
                rc, out, err = _run_subprocess_group(runner_args, timeout=timeout)
                text_out = ((out or "") + "\n" + (err or "")).strip()
                return rc == 0, text_out or ("OK" if rc == 0 else f"Код {rc}")
            except Exception as e:
                return False, str(e)

        if self.method == "sudo":
            sudo_bin = shutil.which("sudo") or "/usr/bin/sudo"
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            env["LANG"] = "C"
            env.pop("LANGUAGE", None)
            env.pop("SUDO_ASKPASS", None)
            try:
                rc, out, err = _run_subprocess_group(
                    [sudo_bin, "-S", "-p", ""] + runner_args,
                    input_data=self._password + "\n",
                    env=env,
                    timeout=timeout,
                )
                text_out = ((out or "") + "\n" + (err or "")).strip()
                return rc == 0, text_out or ("OK" if rc == 0 else f"Код {rc}")
            except Exception as e:
                return False, str(e)

        if self.method == "su":
            su_bin = shutil.which("su") or "/bin/su"
            cmd_str = f"bash -c 'echo \"$1\" | base64 -d | bash' _ {shlex.quote(script_b64)}"
            rc, out = self._run_via_pty([su_bin, "-c", cmd_str, "root"], self._password, timeout=timeout)
            return rc == 0, out or ("OK" if rc == 0 else f"Код {rc}")

        return False, "Неизвестный метод повышения прав"


# =============================================================================
# Управление локальным ПК (роль, диагностика, настройка OpenSSH с UseDNS no)
# =============================================================================


def collect_local_student_status(priv: PrivilegeManager) -> Dict[str, Any]:
    status: Dict[str, Any] = {
        "role": read_local_role() or "unconfigured",
        "hostname": socket.gethostname(),
        "ips": get_local_ipv4_addresses(),
        "sshd_active": False,
        "sshd_unit": "",
        "fast_ssh": False,
        "user_exists": False,
        "sudoers_ok": False,
        "agent_bin_ok": os.path.isfile(AGENT_BINARY),
        "keys_count": 0,
        "key_fps": [],
        "password_auth": False,
        "filter_enabled": False,
        "filter_domains": 0,
    }

    for d in ("/etc/opt/yandex/browser/policies/managed", "/etc/chromium/policies/managed"):
        p = os.path.join(d, "class_whitelist.json")
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    pol = json.load(f)
                blk = pol.get("URLBlocklist", [])
                alw = pol.get("URLAllowlist", [])
                status["filter_enabled"] = bool(blk)
                status["filter_domains"] = len(
                    [x for x in alw if x not in ("localhost", "127.0.0.1")]
                )
                break
            except Exception:
                pass

    probe_lines = [
        "set +e",
        'SSHD_UNIT=""',
        'SSHD_ACT="0"',
        "if command -v systemctl >/dev/null 2>&1; then",
        "  for u in sshd.service ssh.service; do",
        '    if systemctl is-active --quiet "$u" 2>/dev/null; then',
        '      SSHD_UNIT="$u"',
        '      SSHD_ACT="1"',
        "      break",
        "    fi",
        "  done",
        "fi",
        "FAST_SSH=0",
        "if command -v sshd >/dev/null 2>&1; then",
        "  USEDNS_VAL=$(sshd -T 2>/dev/null | awk '$1==\"usedns\"{print $2; exit}')",
        "  GSS_VAL=$(sshd -T 2>/dev/null | awk '$1==\"gssapiauthentication\"{print $2; exit}')",
        '  if [ "$USEDNS_VAL" = "no" ] && { [ "$GSS_VAL" = "no" ] || [ -z "$GSS_VAL" ]; }; then',
        "    FAST_SSH=1",
        "  fi",
        "fi",
        "USER_OK=0",
        "id classfilter >/dev/null 2>&1 && USER_OK=1",
        "SUD_OK=0",
        "[ -f /etc/sudoers.d/class-filter-student ] && SUD_OK=1",
        "BIN_OK=0",
        "[ -x /usr/sbin/class-filter-apply ] && BIN_OK=1",
        "PW_AUTH=0",
        "if command -v sshd >/dev/null 2>&1; then",
        "  PA_VAL=$(sshd -T -C user=classfilter,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1==\"passwordauthentication\"{print $2; exit}')",
        '  [ "$PA_VAL" = "yes" ] && PW_AUTH=1',
        "fi",
        'printf "__ST__:%s|%s|%s|%s|%s|%s|%s\\n" "$SSHD_ACT" "$SSHD_UNIT" "$FAST_SSH" "$USER_OK" "$SUD_OK" "$BIN_OK" "$PW_AUTH"',
        "if [ -f /var/lib/class-filter-student/.ssh/authorized_keys ]; then",
        "  grep -E '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-)' /var/lib/class-filter-student/.ssh/authorized_keys 2>/dev/null | while IFS= read -r k; do",
        '    printf "__KEY__:%s\\n" "$k"',
        "  done",
        "fi",
    ]
    ok, out = priv.run_root_script("\n".join(probe_lines), timeout=15.0)
    if ok:
        fps: List[str] = []
        keys_cnt = 0
        for line in out.splitlines():
            if "__ST__:" in line:
                parts = line.split("__ST__:", 1)[1].strip().split("|")
                if len(parts) == 7:
                    status["sshd_active"] = parts[0] == "1"
                    status["sshd_unit"] = parts[1]
                    status["fast_ssh"] = parts[2] == "1"
                    status["user_exists"] = parts[3] == "1"
                    status["sudoers_ok"] = parts[4] == "1"
                    status["agent_bin_ok"] = parts[5] == "1"
                    status["password_auth"] = parts[6] == "1"
            elif "__KEY__:" in line:
                kline = line.split("__KEY__:", 1)[1].strip()
                if kline:
                    keys_cnt += 1
                    fp = short_fingerprint(ssh_key_fingerprint(kline))
                    if fp:
                        fps.append(fp)
        status["keys_count"] = keys_cnt
        status["key_fps"] = fps
    return status


# =============================================================================
# Ключи учителя, сеть, конфиг, списки сайтов
# =============================================================================


# =============================================================================
# Нативный OpenSSH-транспорт (0% paramiko, 0% pynacl, 100% надёжность)
# =============================================================================


# =============================================================================
# Вспомогательные функции UI: авторазмер окон и потокобезопасные фоновые задачи
# =============================================================================


def fit_and_center_window(
    win: tk.Misc,
    min_w: int = 360,
    min_h: int = 160,
    resizable: Tuple[bool, bool] = (True, True),
    pad_w: int = 24,
    pad_h: int = 20,
) -> None:
    win.update_idletasks()
    sw = max(640, win.winfo_screenwidth())
    sh = max(480, win.winfo_screenheight())
    req_w = win.winfo_reqwidth() + pad_w
    req_h = win.winfo_reqheight() + pad_h
    w = min(max(min_w, req_w), sw - 60)
    h = min(max(min_h, req_h), sh - 80)
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 2)
    win.minsize(min(min_w, w), min(min_h, h))
    win.geometry(f"{w}x{h}+{x}+{y}")
    win.resizable(resizable[0], resizable[1])


def run_in_background(
    widget: tk.Misc,
    worker_fn: Callable[[Callable[..., None]], object],
    on_done: Callable[[object], None],
    on_error: Optional[Callable[[Exception], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    poll_ms: int = 50,
) -> None:
    ev_q: "queue.Queue[Tuple[str, object]]" = queue.Queue()

    def emit_progress(*args: object) -> None:
        ev_q.put(("progress", args))

    def worker() -> None:
        try:
            res = worker_fn(emit_progress)
            ev_q.put(("done", res))
        except Exception as exc:
            ev_q.put(("error", exc))

    def poll() -> None:
        try:
            if not widget.winfo_exists():
                return
        except tk.TclError:
            return

        finished = False
        while True:
            try:
                kind, payload = ev_q.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                if on_progress is not None:
                    on_progress(*payload)  # type: ignore[misc]
            elif kind == "done":
                finished = True
                on_done(payload)
                break
            elif kind == "error":
                finished = True
                if on_error is not None:
                    on_error(payload)  # type: ignore[arg-type]
                else:
                    LOG.error("Ошибка в фоновой задаче: %s", payload)
                break

        if not finished:
            try:
                if widget.winfo_exists():
                    widget.after(poll_ms, poll)
            except tk.TclError:
                pass

    threading.Thread(target=worker, daemon=True).start()
    widget.after(poll_ms, poll)


# =============================================================================
# Стартовые диалоги: вход суперпользователя и выбор роли ПК
# =============================================================================


class SuperuserAuthDialog(tk.Toplevel):
    def __init__(self, parent: tk.Tk, priv: PrivilegeManager):
        super().__init__(parent)
        self.priv = priv
        self.authenticated = False
        self._closed = False
        self._verify_seq = 0

        self.title(f"Контроль интернета (v{APP_VERSION}) — Вход администратора")
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        frame = ttk.Frame(self, padding=16)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text="Требуется пароль суперпользователя",
            font=("Sans", 11, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            frame,
            text=(
                "Введите пароль администратора (sudo) или пароль root.\n"
                "Это защищает программу от запуска учениками и позволяет "
                "настраивать службу OpenSSH и режим работы этого ПК."
            ),
            foreground="#444444",
            wraplength=430,
            font=("Sans", 9),
        ).pack(anchor="w", pady=(6, 10))

        self.pw_var = tk.StringVar()
        self.pw_entry = ttk.Entry(frame, textvariable=self.pw_var, show="*", font=("Sans", 10))
        self.pw_entry.pack(fill="x", pady=(0, 6))
        self.pw_entry.bind("<Return>", lambda _: self._on_submit())

        self.msg_label = ttk.Label(
            frame, text=" ", foreground="#c0392b", wraplength=430, font=("Sans", 9)
        )
        self.msg_label.pack(anchor="w", pady=(0, 10))

        btns = ttk.Frame(frame)
        btns.pack(fill="x", side="bottom")

        self.btn_cancel = ttk.Button(btns, text="Выход", command=self._on_cancel)
        self.btn_cancel.pack(side="left")

        self.btn_ok = ttk.Button(btns, text="Продолжить", command=self._on_submit)
        self.btn_ok.pack(side="right")

        fit_and_center_window(self, min_w=470, min_h=220, resizable=(False, False))
        self.after(50, self.pw_entry.focus_force)

    def _on_cancel(self):
        self._closed = True
        self._verify_seq += 1
        self.authenticated = False
        self.destroy()

    def _on_submit(self):
        if self._closed or self.btn_ok.instate(["disabled"]):
            return
        pw = self.pw_var.get()
        if not pw:
            self.msg_label.config(text="Введите пароль.", foreground="#c0392b")
            return

        seq = self._verify_seq
        # Флаги проверяются из фонового потока — без вызовов Tk из потока
        is_cancelled = lambda: self._closed or self._verify_seq != seq

        self.btn_ok.config(state="disabled")
        self.pw_entry.config(state="disabled")
        self.msg_label.config(text="Проверка пароля...", foreground="#444444")

        def on_done(result: object) -> None:
            ok, msg = result  # type: ignore[misc]
            if is_cancelled() or not self.winfo_exists():
                return
            if ok:
                self.authenticated = True
                self._closed = True
                self.destroy()
            else:
                self.btn_ok.config(state="normal")
                self.pw_entry.config(state="normal")
                self.pw_var.set("")
                self.msg_label.config(text=msg, foreground="#c0392b")
                self.pw_entry.focus_set()

        run_in_background(
            self,
            lambda _prog: self.priv.verify_password(pw, is_cancelled=is_cancelled),
            on_done=on_done,
            on_error=lambda e: on_done((False, f"Ошибка проверки пароля: {e}")),
        )


class RoleSelectDialog(tk.Toplevel):
    def __init__(self, parent: tk.Tk, current_role: str):
        super().__init__(parent)
        self.selected_role: Optional[str] = None

        self.title(f"Контроль интернета (v{APP_VERSION}) — Выбор роли ПК")
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        style = ttk.Style(self)
        style.configure("RoleChoice.TButton", font=("Sans", 10, "bold"), padding=(14, 10))

        frame = ttk.Frame(self, padding=16)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text="Выберите режим работы этого компьютера",
            font=("Sans", 11, "bold"),
        ).pack(anchor="w")

        host = socket.gethostname()
        ips = ", ".join(get_local_ipv4_addresses()) or "IP не определён"
        role_map = {"teacher": "Учитель", "student": "Ученик"}
        cur_txt = role_map.get(current_role, "не настроена")
        ttk.Label(
            frame,
            text=f"ПК: {host} ({ips})  •  Текущая роль: {cur_txt}",
            foreground="#555555",
            wraplength=500,
            font=("Sans", 9),
        ).pack(anchor="w", pady=(4, 12))

        t_title = (
            "Компьютер учителя (текущая роль)" if current_role == "teacher" else "Компьютер учителя"
        )
        t_box = ttk.LabelFrame(frame, text=t_title, padding=12)
        t_box.pack(fill="x", pady=(0, 10))
        ttk.Label(
            t_box,
            text="Управление классом: белый список сайтов, автопоиск ПК учеников, таймер урока и открытие ссылок.",
            wraplength=480,
            font=("Sans", 9),
        ).pack(anchor="w", pady=(0, 8))
        ttk.Button(
            t_box,
            text="Выбрать: Компьютер учителя",
            style="RoleChoice.TButton",
            command=lambda: self._pick("teacher"),
        ).pack(fill="x")

        s_title = (
            "Компьютер ученика (текущая роль)" if current_role == "student" else "Компьютер ученика"
        )
        s_box = ttk.LabelFrame(frame, text=s_title, padding=12)
        s_box.pack(fill="x", pady=(0, 12))
        ttk.Label(
            s_box,
            text="Автонастройка быстрого OpenSSH (UseDNS no), скрытой учётки «classfilter», прав sudo и ключа учителя.",
            wraplength=480,
            font=("Sans", 9),
        ).pack(anchor="w", pady=(0, 8))
        ttk.Button(
            s_box,
            text="Выбрать: Компьютер ученика",
            style="RoleChoice.TButton",
            command=lambda: self._pick("student"),
        ).pack(fill="x")

        ttk.Button(frame, text="Выход", command=self._on_cancel).pack(anchor="e")

        fit_and_center_window(self, min_w=540, min_h=350, resizable=(True, True))

    def _pick(self, role: str):
        self.selected_role = role
        self.destroy()

    def _on_cancel(self):
        self.selected_role = None
        self.destroy()


# =============================================================================
# Главное окно приложения (Учитель <-> Ученик)
# =============================================================================


class ClassFilterApp(tk.Tk):
    def __init__(self, priv: PrivilegeManager):
        super().__init__()
        self.priv = priv
        self.current_role: str = ""

        self.title(f"Контроль интернета в классе (v{APP_VERSION})")
        self.withdraw()

        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        self.cfg, self.config_load_error = load_config()
        self.is_busy = False
        self.last_failed: List[str] = []

        self.timer_deadline: Optional[float] = None
        self.timer_target_enabled: Optional[bool] = None
        self.timer_after_id: Optional[str] = None

        self.root_container = ttk.Frame(self)
        self.root_container.pack(fill="both", expand=True)

    def start_with_role(self, initial_role: str) -> None:
        LOG.info(
            "Запуск программы v%s (роль: %s, права: %s, транспорт: native-openssh)",
            APP_VERSION,
            initial_role,
            self.priv.method,
        )
        self._enter_role(initial_role, initial_startup=True)
        fit_and_center_window(self, min_w=710, min_h=650, resizable=(True, True))
        self.deiconify()
        self.lift()
        self.after(200, self._show_startup_warnings)
        if UPDATE_CHECK_URL:
            self.after(1500, self._start_update_check)

    def _show_startup_warnings(self):
        if self.config_load_error and self.current_role == "teacher":
            messagebox.showwarning(
                "Ошибка чтения конфигурации",
                f"Не удалось прочитать файл настроек:\n{CONFIG_FILE}\n\n"
                f"Причина: {self.config_load_error}\n\n"
                "Загружены настройки по умолчанию.",
                parent=self,
            )

    def _start_update_check(self):
        if not bool(self.cfg.get("check_updates", True)):
            return

        def on_done(res: object) -> None:
            if res and self.winfo_exists():
                new_ver, url = res  # type: ignore[misc]
                LOG.info("Доступна новая версия: %s (%s)", new_ver, url)
                messagebox.showinfo(
                    "Доступно обновление",
                    f"Доступна новая версия программы: v{new_ver} (текущая: v{APP_VERSION}).\n\n{url}",
                    parent=self,
                )

        run_in_background(
            self,
            lambda _p: check_latest_version(UPDATE_CHECK_URL),
            on_done=on_done,
            on_error=lambda e: LOG.info("Проверка обновлений не выполнена: %s", e),
            poll_ms=200,
        )

    def _clear_root_container(self):
        for child in self.root_container.winfo_children():
            child.destroy()

    def _ensure_teacher_key_silently(self):
        if not read_teacher_public_key():
            try:
                ensure_teacher_ssh_key(overwrite=False)
            except Exception as e:
                LOG.warning("Автосоздание SSH-ключа учителя не удалось: %s", e)

    def _enter_role(
        self,
        role: str,
        initial_startup: bool = False,
        auto_setup_student: bool = False,
    ):
        if self.timer_deadline is not None:
            self._cancel_timer(silent=True)

        self.is_busy = False
        self.current_role = role
        self._clear_root_container()

        if role == "teacher":
            self.title(f"Контроль интернета — Учитель (v{APP_VERSION})")
            self._ensure_teacher_key_silently()
            self._build_teacher_ui(self.root_container)
            self._refresh_ui_state()
            if initial_startup:
                prev_role = read_local_role()
                if prev_role == "student":
                    self.after(100, self._offer_disable_student_on_teacher)
                elif prev_role != "teacher":
                    run_in_background(
                        self,
                        lambda _p: self.priv.run_root_script(
                            build_local_teacher_mode_script(
                                disable_student_agent=False, unlock_browsers=False
                            ),
                            timeout=15.0,
                        ),
                        on_done=lambda _r: None,
                    )
        else:
            self.title(f"Контроль интернета — Ученик (v{APP_VERSION})")
            self._build_student_ui(self.root_container)
            need_setup = auto_setup_student or (
                initial_startup and read_local_role() != "student"
            )
            if need_setup:
                self.after(100, lambda: self._student_apply_setup(auto_initial=True))
            else:
                self.after(80, self._student_refresh_status)

    def _offer_disable_student_on_teacher(self):
        if self.current_role != "teacher" or self.is_busy:
            return
        ans = messagebox.askyesno(
            "Обнаружен режим ученика",
            "Ранее этот компьютер был настроен в режиме «Ученик».\n\n"
            "Отключить агент удалённого управления «classfilter» и снять ограничения браузера на этом ПК?",
            parent=self,
        )
        if not ans:
            return
        self._set_controls_state(False)
        self.status_label.config(text="Отключение режима ученика...", foreground="#444444")

        def on_done(res: object) -> None:
            ok, out = res  # type: ignore[misc]
            if self.current_role != "teacher":
                self.is_busy = False
                return
            self._set_controls_state(True)
            if ok:
                LOG.info("Агент ученика отключён при переходе в режим учителя")
                self.status_label.config(
                    text="Режим учителя активирован (агент ученика отключён)",
                    foreground="#27ae60",
                )
            else:
                self.status_label.config(text="Ошибка отключения режима ученика", foreground="#c0392b")
                messagebox.showwarning(
                    "Предупреждение",
                    f"Не удалось полностью отключить режим ученика:\n{out}",
                    parent=self,
                )

        run_in_background(
            self,
            lambda _p: self.priv.run_root_script(
                build_local_teacher_mode_script(disable_student_agent=True, unlock_browsers=True),
                timeout=30.0,
            ),
            on_done=on_done,
            on_error=lambda e: on_done((False, str(e))),
        )

    def switch_role_interactive(self):
        if self.is_busy:
            messagebox.showinfo("Подождите", "Дождитесь завершения текущей операции.", parent=self)
            return

        if self.current_role == "teacher":
            if not messagebox.askyesno(
                "Смена роли на «Ученик»",
                "Переключить этот компьютер из режима «Учитель» в режим «Ученик»?\n\n"
                "Будет настроен быстрый OpenSSH (UseDNS no), скрытая учётка «classfilter» "
                "и права агента для удалённого управления.",
                parent=self,
            ):
                return
            LOG.info("Смена роли: teacher -> student")
            self._enter_role("student", initial_startup=False, auto_setup_student=True)
        else:
            ans = messagebox.askyesnocancel(
                "Смена роли на «Учитель»",
                "Переключить этот компьютер из режима «Ученик» в режим «Учитель»?\n\n"
                "Да — переключить и отключить агент ученика на этом ПК (рекомендуется)\n"
                "Нет — переключить, оставив агент ученика включённым\n"
                "Отмена — остаться в режиме «Ученик»",
                parent=self,
            )
            if ans is None:
                return
            LOG.info("Смена роли: student -> teacher (disable_agent=%s)", ans)
            self._student_set_busy(True, "Переключение в режим «Учитель»...")

            def on_done(res: object) -> None:
                ok, out = res  # type: ignore[misc]
                if not ok:
                    self._student_set_busy(False, "Ошибка переключения роли")
                    messagebox.showerror(
                        "Ошибка", f"Не удалось обновить системные настройки:\n{out}", parent=self
                    )
                    return
                self._enter_role("teacher", initial_startup=False)
                self.status_label.config(
                    text="Роль изменена: Компьютер учителя", foreground="#27ae60"
                )

            run_in_background(
                self,
                lambda _p: self.priv.run_root_script(
                    build_local_teacher_mode_script(
                        disable_student_agent=bool(ans), unlock_browsers=bool(ans)
                    ),
                    timeout=30.0,
                ),
                on_done=on_done,
                on_error=lambda e: on_done((False, str(e))),
            )

    # =========================================================================
    # РЕЖИМ «УЧЕНИК» (UI и действия)
    # =========================================================================

    def _build_student_ui(self, parent: ttk.Frame):
        banner = tk.Label(
            parent,
            text=f"РЕЖИМ: КОМПЬЮТЕР УЧЕНИКА (агент SSH v{APP_VERSION})",
            font=("Sans", 11, "bold"),
            fg="white",
            bg="#2980b9",
            pady=9,
        )
        banner.pack(fill="x")

        main = ttk.Frame(parent, padding=14)
        main.pack(fill="both", expand=True)

        host = socket.gethostname()
        ips = ", ".join(get_local_ipv4_addresses()) or "IP не определён"

        top_bar = ttk.Frame(main)
        top_bar.pack(fill="x", pady=(0, 10))

        ttk.Label(
            top_bar,
            text=f"Этот ПК: {host} ({host}.local)  •  IP: {ips}",
            font=("Sans", 10, "bold"),
        ).pack(side="left")

        self.st_btn_switch = ttk.Button(
            top_bar,
            text="Сменить роль (→ Учитель)",
            command=self.switch_role_interactive,
        )
        self.st_btn_switch.pack(side="right")

        info_box = ttk.LabelFrame(main, text="Состояние клиента ученика на этом ПК", padding=10)
        info_box.pack(fill="x", pady=(0, 12))
        info_box.columnconfigure(1, weight=1)

        self.st_vars: Dict[str, tk.StringVar] = {}
        self.st_lbls: Dict[str, ttk.Label] = {}
        rows = [
            ("sshd", "Служба OpenSSH (sshd):"),
            ("fast_ssh", "Быстрый SSH (UseDNS no):"),
            ("user", "Скрытая учётка (classfilter):"),
            ("sudoers", "Права sudo агента:"),
            ("keys", "Ключи учителя (отпечаток):"),
            ("pw_auth", "Вход по паролю привязки:"),
            ("filter", "Текущий фильтр браузеров:"),
        ]
        for r_idx, (key, title) in enumerate(rows):
            ttk.Label(info_box, text=title, font=("Sans", 9, "bold")).grid(
                row=r_idx, column=0, sticky="w", padx=(0, 12), pady=3
            )
            var = tk.StringVar(value="Проверка...")
            lbl = ttk.Label(info_box, textvariable=var, font=("Sans", 9))
            lbl.grid(row=r_idx, column=1, sticky="w", pady=3)
            self.st_vars[key] = var
            self.st_lbls[key] = lbl

        act_box = ttk.LabelFrame(main, text="Настройка подключения учителя", padding=10)
        act_box.pack(fill="x", pady=(0, 12))

        self.st_btn_apply = ttk.Button(
            act_box,
            text="Настроить / починить OpenSSH (UseDNS no) и агент ученика",
            command=lambda: self._student_apply_setup(auto_initial=False),
        )
        self.st_btn_apply.pack(fill="x", pady=(0, 6))

        key_row = ttk.Frame(act_box)
        key_row.pack(fill="x", pady=(0, 6))

        self.st_btn_import_key = ttk.Button(
            key_row,
            text="Загрузить ключ учителя (.pub)...",
            command=self._student_import_key_file,
        )
        self.st_btn_import_key.pack(side="left", expand=True, fill="x", padx=(0, 5))

        self.st_btn_paste_key = ttk.Button(
            key_row,
            text="Вставить ключ вручную...",
            command=self._student_paste_key_dialog,
        )
        self.st_btn_paste_key.pack(side="left", expand=True, fill="x", padx=(5, 0))

        extra_row = ttk.Frame(act_box)
        extra_row.pack(fill="x")

        self.st_btn_pair_pw = ttk.Button(
            extra_row,
            text="Пароль привязки SSH...",
            command=self._student_pairing_password_dialog,
        )
        self.st_btn_pair_pw.pack(side="left", expand=True, fill="x", padx=(0, 5))

        self.st_btn_unlock_br = ttk.Button(
            extra_row,
            text="Сбросить фильтр браузера на этом ПК",
            command=self._student_unlock_browsers,
        )
        self.st_btn_unlock_br.pack(side="left", expand=True, fill="x", padx=(5, 0))

        hint_box = ttk.LabelFrame(main, text="Как подключить этот компьютер", padding=10)
        hint_box.pack(fill="both", expand=True, pady=(0, 10))
        ttk.Label(
            hint_box,
            text=(
                "1. Убедитесь, что OpenSSH активен, UseDNS отключён и отпечаток ключа учителя\n"
                "   совпадает с отпечатком в окне «Ключ SSH...» на компьютере учителя.\n"
                "2. После настройки просто закройте окно — агент работает в фоне через OpenSSH.\n"
                "3. На ПК учителя откройте «Настройки ПК и SSH» → «Найти ПК в классе...» — этот ПК\n"
                "   найдётся автоматически (или добавьте адрес «" + host + ".local»)."
            ),
            justify="left",
            wraplength=630,
            font=("Sans", 9),
            foreground="#333333",
        ).pack(anchor="w")

        bottom = ttk.Frame(main)
        bottom.pack(fill="x")

        self.st_btn_refresh = ttk.Button(
            bottom, text="Обновить статус", command=self._student_refresh_status
        )
        self.st_btn_refresh.pack(side="left")

        self.st_btn_log = ttk.Button(bottom, text="Журнал", command=self.open_log_viewer)
        self.st_btn_log.pack(side="left", padx=(6, 0))

        self.st_status_label = ttk.Label(
            bottom, text="Готово", foreground="#444444", font=("Sans", 9)
        )
        self.st_status_label.pack(side="right")

    def _student_set_busy(self, busy: bool, text: str = ""):
        self.is_busy = busy
        state = "disabled" if busy else "normal"
        for attr in (
            "st_btn_switch",
            "st_btn_apply",
            "st_btn_import_key",
            "st_btn_paste_key",
            "st_btn_pair_pw",
            "st_btn_unlock_br",
            "st_btn_refresh",
        ):
            btn = getattr(self, attr, None)
            if btn is not None and btn.winfo_exists():
                btn.config(state=state)
        if text and hasattr(self, "st_status_label") and self.st_status_label.winfo_exists():
            self.st_status_label.config(text=text, foreground="#444444")

    def _student_refresh_status(self):
        if self.is_busy:
            return
        self._student_set_busy(True, "Обновление статуса...")

        def on_done(st_obj: object) -> None:
            st = st_obj  # type: ignore[assignment]
            if self.current_role != "student" or not self.winfo_exists():
                self.is_busy = False
                return
            self._student_set_busy(False, "Статус обновлён")

            if st["sshd_active"]:
                self.st_vars["sshd"].set(f"Активна ({st['sshd_unit'] or 'sshd'})")
                self.st_lbls["sshd"].config(foreground="#1e8449")
            else:
                self.st_vars["sshd"].set("Не запущена — нажмите «Настроить / починить OpenSSH»")
                self.st_lbls["sshd"].config(foreground="#c0392b")

            if st["fast_ssh"]:
                self.st_vars["fast_ssh"].set("Включён (UseDNS no, GSSAPI no — мгновенный вход)")
                self.st_lbls["fast_ssh"].config(foreground="#1e8449")
            else:
                self.st_vars["fast_ssh"].set("Не оптимизирован — нажмите «Настроить / починить OpenSSH»")
                self.st_lbls["fast_ssh"].config(foreground="#b9770e")

            if st["user_exists"]:
                self.st_vars["user"].set("Создана (скрыта на экране входа)")
                self.st_lbls["user"].config(foreground="#1e8449")
            else:
                self.st_vars["user"].set("Не создана")
                self.st_lbls["user"].config(foreground="#c0392b")

            if st["sudoers_ok"] and st["agent_bin_ok"]:
                self.st_vars["sudoers"].set("Настроены (только /usr/sbin/class-filter-apply)")
                self.st_lbls["sudoers"].config(foreground="#1e8449")
            else:
                self.st_vars["sudoers"].set("Не настроены")
                self.st_lbls["sudoers"].config(foreground="#c0392b")

            kcnt = int(st["keys_count"])
            fps = st.get("key_fps", [])
            if kcnt > 0:
                fp_str = f"  [{', '.join('...' + x for x in fps[:3])}]" if fps else ""
                self.st_vars["keys"].set(f"Установлено ключей: {kcnt}{fp_str}")
                self.st_lbls["keys"].config(foreground="#1e8449")
            else:
                self.st_vars["keys"].set("Нет ключей — загрузите teacher_key.pub с ПК учителя")
                self.st_lbls["keys"].config(foreground="#b9770e")

            if st["password_auth"]:
                self.st_vars["pw_auth"].set("Разрешён (режим первичной привязки)")
                self.st_lbls["pw_auth"].config(foreground="#b9770e")
            else:
                self.st_vars["pw_auth"].set("Отключён (вход строго по SSH-ключу)")
                self.st_lbls["pw_auth"].config(foreground="#1e8449")

            if st["filter_enabled"]:
                self.st_vars["filter"].set(
                    f"ОГРАНИЧЕН (белый список: {st['filter_domains']} доменов)"
                )
                self.st_lbls["filter"].config(foreground="#c0392b")
            else:
                self.st_vars["filter"].set("Свободный интернет")
                self.st_lbls["filter"].config(foreground="#1e8449")

            ready = bool(
                st["sshd_active"]
                and st["fast_ssh"]
                and st["user_exists"]
                and st["sudoers_ok"]
                and st["agent_bin_ok"]
            )
            if ready and (kcnt > 0 or st["password_auth"]):
                self.st_status_label.config(
                    text="ПК готов к управлению с компьютера учителя", foreground="#27ae60"
                )
            else:
                self.st_status_label.config(
                    text="Нажмите «Настроить / починить OpenSSH» или загрузите ключ",
                    foreground="#b9770e",
                )

        run_in_background(
            self,
            lambda _p: collect_local_student_status(self.priv),
            on_done=on_done,
            on_error=lambda e: self._student_set_busy(False, f"Ошибка обновления: {e}"),
        )

    def _student_apply_setup(
        self,
        auto_initial: bool = False,
        extra_keys: Optional[List[str]] = None,
        replace_keys: bool = False,
        pairing_password: Optional[str] = None,
        disable_password_auth: bool = False,
    ):
        if self.is_busy:
            return
        keys: List[str] = list(extra_keys) if extra_keys else []
        if not keys and not replace_keys:
            keys = read_bundled_public_keys()
            if not keys:
                local_pub = read_teacher_public_key()
                if local_pub:
                    keys = extract_valid_ssh_keys(local_pub)

        self._student_set_busy(True, "Настройка OpenSSH (UseDNS no) и агента ученика...")

        def worker(_prog):
            script = build_local_student_setup_script(
                pub_keys=keys,
                replace_keys=replace_keys,
                pairing_password=pairing_password,
                disable_password_auth=disable_password_auth,
            )
            return self.priv.run_root_script(script, timeout=180.0)

        def on_done(res: object) -> None:
            ok, out = res  # type: ignore[misc]
            if self.current_role != "student" or not self.winfo_exists():
                self.is_busy = False
                return
            self._student_set_busy(False)
            if ok:
                LOG.info("Настройка режима ученика выполнена успешно")
                if not auto_initial:
                    messagebox.showinfo(
                        "Готово",
                        "Режим «Компьютер ученика» настроен.\n"
                        "OpenSSH перезапущен с UseDNS no, учётка и права агента готовы.",
                        parent=self,
                    )
                self._student_refresh_status()
            else:
                LOG.error("Ошибка настройки режима ученика: %s", out)
                self.st_status_label.config(text="Ошибка настройки", foreground="#c0392b")
                messagebox.showerror(
                    "Ошибка настройки ученика",
                    f"Не удалось настроить режим ученика:\n\n{out}",
                    parent=self,
                )

        run_in_background(self, worker, on_done=on_done, on_error=lambda e: on_done((False, str(e))))

    def _student_import_key_file(self):
        if self.is_busy:
            return
        path = filedialog.askopenfilename(
            parent=self,
            title="Выберите публичный ключ учителя (teacher_key.pub)",
            filetypes=[("Публичные ключи SSH", "*.pub"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                keys = extract_valid_ssh_keys(f.read())
        except OSError as e:
            messagebox.showerror("Ошибка чтения", f"Не удалось прочитать файл:\n{e}", parent=self)
            return
        if not keys:
            messagebox.showwarning(
                "Неверный файл",
                "В файле не найдено корректного публичного ключа SSH (ssh-ed25519 / ssh-rsa).",
                parent=self,
            )
            return

        fps = ", ".join("..." + short_fingerprint(ssh_key_fingerprint(k)) for k in keys[:3])
        replace = messagebox.askyesnocancel(
            "Установка ключа учителя",
            f"Найдено ключей: {len(keys)} ({fps}).\n\n"
            "Да — заменить существующие ключи на этот\n"
            "Нет — добавить к существующим ключам",
            parent=self,
        )
        if replace is None:
            return
        self._student_apply_setup(
            auto_initial=False,
            extra_keys=keys,
            replace_keys=bool(replace),
            disable_password_auth=True,
        )

    def _student_paste_key_dialog(self):
        if self.is_busy:
            return
        dlg = tk.Toplevel(self)
        dlg.title("Вставить публичный ключ учителя")
        dlg.transient(self)
        dlg.grab_set()

        frame = ttk.Frame(dlg, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text="Вставьте строку публичного ключа учителя (начинается с ssh-ed25519 или ssh-rsa):",
            font=("Sans", 9, "bold"),
            wraplength=500,
        ).pack(anchor="w", pady=(0, 6))

        txt = tk.Text(frame, height=5, wrap="word", font=("Monospace", 9))
        txt.pack(fill="both", expand=True, pady=(0, 8))

        replace_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            frame, text="Заменить ранее добавленные ключи", variable=replace_var
        ).pack(anchor="w", pady=(0, 8))

        def apply_key():
            keys = extract_valid_ssh_keys(txt.get("1.0", tk.END))
            if not keys:
                messagebox.showwarning(
                    "Неверный ключ",
                    "Вставьте корректную строку публичного ключа SSH.",
                    parent=dlg,
                )
                return
            dlg.destroy()
            self._student_apply_setup(
                auto_initial=False,
                extra_keys=keys,
                replace_keys=replace_var.get(),
                disable_password_auth=True,
            )

        btns = ttk.Frame(frame)
        btns.pack(fill="x")
        ttk.Button(btns, text="Отмена", command=dlg.destroy).pack(side="left")
        ttk.Button(btns, text="Установить ключ", command=apply_key).pack(side="right")
        fit_and_center_window(dlg, min_w=540, min_h=240, resizable=(True, True))

    def _student_pairing_password_dialog(self):
        if self.is_busy:
            return
        dlg = tk.Toplevel(self)
        dlg.title("Пароль первичной привязки SSH (classfilter)")
        dlg.transient(self)
        dlg.grab_set()

        frame = ttk.Frame(dlg, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text=(
                "Если под рукой нет флешки с teacher_key.pub, задайте временный пароль "
                "для учётки «classfilter». Затем на ПК учителя в «Ключ SSH...» нажмите "
                "«Развернуть ключ на ПК этого кабинета» — после этого пароль можно отключить."
            ),
            font=("Sans", 9),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        ttk.Label(frame, text="Временный пароль привязки:").pack(anchor="w")
        pw_var = tk.StringVar()
        ttk.Entry(frame, textvariable=pw_var, show="*").pack(fill="x", pady=(3, 12))

        def set_pw():
            pw = pw_var.get().strip()
            if len(pw) < 4:
                messagebox.showwarning(
                    "Слишком короткий", "Задайте пароль длиной не менее 4 символов.", parent=dlg
                )
                return
            dlg.destroy()
            self._student_apply_setup(auto_initial=False, pairing_password=pw)

        def lock_pw():
            dlg.destroy()
            self._student_apply_setup(auto_initial=False, disable_password_auth=True)

        ttk.Button(frame, text="Включить вход по паролю привязки", command=set_pw).pack(
            fill="x", pady=(0, 6)
        )
        ttk.Button(
            frame,
            text="Отключить вход по паролю (оставить только SSH-ключи)",
            command=lock_pw,
        ).pack(fill="x", pady=(0, 10))
        ttk.Button(frame, text="Закрыть", command=dlg.destroy).pack(anchor="e")
        fit_and_center_window(dlg, min_w=500, min_h=250, resizable=(True, False))

    def _student_unlock_browsers(self):
        if self.is_busy:
            return
        self._student_set_busy(True, "Сброс фильтра браузера...")

        def on_done(res: object) -> None:
            ok, out = res  # type: ignore[misc]
            if self.current_role != "student" or not self.winfo_exists():
                self.is_busy = False
                return
            self._student_set_busy(False)
            if ok:
                LOG.info("Фильтр браузеров сброшен локально")
                self._student_refresh_status()
            else:
                messagebox.showerror("Ошибка", f"Не удалось сбросить фильтр:\n{out}", parent=self)

        run_in_background(
            self,
            lambda _p: self.priv.run_root_script(build_local_unlock_browsers_script(), timeout=20.0),
            on_done=on_done,
            on_error=lambda e: on_done((False, str(e))),
        )

    # =========================================================================
    # РЕЖИМ «УЧИТЕЛЬ» (UI и действия)
    # =========================================================================

    def _build_teacher_ui(self, parent: ttk.Frame):
        self.mode_banner = tk.Label(
            parent, text="", font=("Sans", 11, "bold"), fg="white", pady=9
        )
        self.mode_banner.pack(fill="x")

        main = ttk.Frame(parent, padding=14)
        main.pack(fill="both", expand=True)

        prof_bar = ttk.Frame(main)
        prof_bar.pack(fill="x", pady=(0, 10))

        ttk.Label(prof_bar, text="Кабинет:", font=("Sans", 9, "bold")).pack(
            side="left", padx=(0, 6)
        )
        self.profile_var = tk.StringVar()
        self.profile_combo = ttk.Combobox(
            prof_bar, textvariable=self.profile_var, state="readonly", width=20
        )
        self.profile_combo.pack(side="left", padx=(0, 8))
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_changed)

        self.profile_count_label = ttk.Label(
            prof_bar, text="", foreground="#555555", font=("Sans", 9)
        )
        self.profile_count_label.pack(side="left")

        self.btn_switch_role = ttk.Button(
            prof_bar, text="Сменить роль (→ Ученик)", command=self.switch_role_interactive
        )
        self.btn_switch_role.pack(side="right")

        self.btn_check = ttk.Button(
            prof_bar, text="Проверить связь", command=self.check_connections
        )
        self.btn_check.pack(side="right", padx=(0, 6))

        ttk.Separator(main, orient="horizontal").pack(fill="x", pady=(0, 10))

        ttk.Label(
            main,
            text="Вставьте полную ссылку (например, https://resh.edu.ru/subject/1/):",
            font=("Sans", 9, "bold"),
        ).pack(anchor="w")

        self.url_entry = ttk.Entry(main, font=("Sans", 10))
        self.url_entry.pack(fill="x", pady=(5, 6))
        self.url_entry.bind("<Return>", lambda _: self.add_and_apply())

        url_btns = ttk.Frame(main)
        url_btns.pack(fill="x", pady=(0, 10))

        self.btn_add = ttk.Button(
            url_btns, text="Добавить в белый список", command=self.add_and_apply
        )
        self.btn_add.pack(side="left", expand=True, fill="x", padx=(0, 6))

        self.btn_open_all = ttk.Button(
            url_btns, text="Открыть сайт на всех ПК", command=self.open_site_on_all
        )
        self.btn_open_all.pack(side="left", expand=True, fill="x", padx=(6, 0))

        ttk.Label(
            main,
            text="Белый список (разрешённые сайты — Shift / Ctrl для выбора нескольких):",
            font=("Sans", 9, "bold"),
        ).pack(anchor="w")

        list_frame = ttk.Frame(main)
        list_frame.pack(fill="both", expand=True, pady=(5, 8))
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)

        self.listbox = tk.Listbox(
            list_frame, font=("Sans", 10), selectmode="extended", activestyle="none"
        )
        self.listbox.grid(row=0, column=0, sticky="nsew")
        self.listbox.bind("<Delete>", lambda _: self.remove_and_apply())
        self.listbox.bind("<KP_Delete>", lambda _: self.remove_and_apply())

        v_scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll = ttk.Scrollbar(list_frame, orient="horizontal", command=self.listbox.xview)
        h_scroll.grid(row=1, column=0, sticky="ew")
        self.listbox.config(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        list_btns = ttk.Frame(main)
        list_btns.pack(fill="x", pady=(0, 10))

        self.btn_del = ttk.Button(
            list_btns, text="Удалить выбранные", command=self.remove_and_apply
        )
        self.btn_del.pack(side="left")
        self.btn_del_all = ttk.Button(
            list_btns, text="Удалить все", command=self.clear_all_whitelist
        )
        self.btn_del_all.pack(side="left", padx=(6, 0))
        self.btn_export = ttk.Button(
            list_btns, text="Экспорт (TXT)", command=self.export_whitelist
        )
        self.btn_export.pack(side="right")
        self.btn_import = ttk.Button(
            list_btns, text="Импорт (TXT / XML)", command=self.import_whitelist
        )
        self.btn_import.pack(side="right", padx=(0, 6))

        ttk.Separator(main, orient="horizontal").pack(fill="x", pady=6)

        mode_btns = ttk.Frame(main)
        mode_btns.pack(fill="x", pady=(4, 8))

        self.btn_lock = ttk.Button(
            mode_btns, text="Включить белый список", command=lambda: self.set_mode(True)
        )
        self.btn_lock.pack(side="left", expand=True, fill="x", padx=(0, 6))
        self.btn_unlock = ttk.Button(
            mode_btns, text="Открыть весь интернет", command=lambda: self.set_mode(False)
        )
        self.btn_unlock.pack(side="left", expand=True, fill="x", padx=(6, 0))

        timer_frame = ttk.Frame(main)
        timer_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(timer_frame, text="Таймер (мин):").pack(side="left", padx=(0, 4))
        self.timer_min_var = tk.StringVar(value="45")
        self.timer_spin = ttk.Spinbox(
            timer_frame, from_=1, to=240, width=4, textvariable=self.timer_min_var
        )
        self.timer_spin.pack(side="left", padx=(0, 8))

        self.timer_mode_var = tk.StringVar(value=TIMER_MODE_LOCK_THEN_OPEN)
        self.timer_mode_combo = ttk.Combobox(
            timer_frame,
            textvariable=self.timer_mode_var,
            values=[TIMER_MODE_LOCK_THEN_OPEN, TIMER_MODE_OPEN_THEN_LOCK],
            state="readonly",
            width=28,
        )
        self.timer_mode_combo.pack(side="left", padx=(0, 8), fill="x", expand=True)

        self.btn_timer = ttk.Button(
            timer_frame, text="Запустить таймер", command=self.toggle_timer
        )
        self.btn_timer.pack(side="right")

        self.progress_bar = ttk.Progressbar(main, mode="determinate", maximum=100, value=0)
        self.progress_bar.pack(fill="x", pady=(0, 6))

        bottom = ttk.Frame(main)
        bottom.pack(fill="x", pady=(2, 0))

        self.btn_settings = ttk.Button(
            bottom, text="Настройки ПК и SSH", command=self.open_settings
        )
        self.btn_settings.pack(side="left")

        self.btn_log = ttk.Button(bottom, text="Журнал", command=self.open_log_viewer)
        self.btn_log.pack(side="left", padx=(6, 0))

        self.btn_known_hosts = ttk.Button(
            bottom, text="Ключи ПК", command=self._open_known_hosts_dialog
        )
        self.btn_known_hosts.pack(side="left", padx=(6, 0))

        self.status_label = ttk.Label(
            bottom,
            text="Готово к работе",
            foreground="#444444",
            font=("Sans", 9),
            cursor="hand2",
        )
        self.status_label.pack(side="right")
        self.status_label.bind("<Button-1>", lambda _: self.show_last_errors())

    def _update_mode_banner(self):
        if self.current_role != "teacher" or not hasattr(self, "mode_banner") or not self.mode_banner.winfo_exists():
            return
        timer_suffix = ""
        if self.timer_deadline is not None:
            rem = max(0, int(self.timer_deadline - time.monotonic()))
            mins, secs = divmod(rem, 60)
            hrs, mins = divmod(mins, 60)
            timer_suffix = f"  •  Таймер: {hrs}:{mins:02d}:{secs:02d}" if hrs else f"  •  Таймер: {mins:02d}:{secs:02d}"

        if self.cfg["enabled"]:
            self.mode_banner.config(
                text=f"УЧИТЕЛЬ • РЕЖИМ: ОГРАНИЧЕН (только белый список){timer_suffix}",
                bg="#c0392b",
            )
        else:
            self.mode_banner.config(
                text=f"УЧИТЕЛЬ • РЕЖИМ: СВОБОДНЫЙ (весь интернет){timer_suffix}",
                bg="#27ae60",
            )

    def _refresh_ui_state(self):
        if self.current_role != "teacher":
            return
        active_name, prof = get_active_profile(self.cfg)
        self.profile_combo["values"] = list(self.cfg["profiles"].keys())
        self.profile_var.set(active_name)
        comp_count = len([c for c in prof.get("computers", []) if str(c.get("ip", "")).strip()])
        pub = read_teacher_public_key()
        fp_tag = f" • ключ ...{short_fingerprint(ssh_key_fingerprint(pub))}" if pub else ""
        self.profile_count_label.config(text=f"({comp_count} ПК{fp_tag})")

        self.listbox.delete(0, tk.END)
        for site in self.cfg["whitelist"]:
            self.listbox.insert(tk.END, site)

        self._update_mode_banner()

    def _on_profile_changed(self, _event=None):
        if self.is_busy:
            return
        selected = self.profile_var.get().strip()
        if selected in self.cfg["profiles"] and selected != self.cfg.get("active_profile"):
            self.cfg["active_profile"] = selected
            save_config(self.cfg)
            LOG.info("Переключён профиль кабинета: %s", selected)
            self._refresh_ui_state()
            self.status_label.config(text=f"Выбран профиль: {selected}", foreground="#444444")

    def _set_controls_state(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        for btn in (
            self.btn_add,
            self.btn_open_all,
            self.btn_del,
            self.btn_del_all,
            self.btn_import,
            self.btn_export,
            self.btn_lock,
            self.btn_unlock,
            self.btn_settings,
            self.btn_check,
            self.btn_timer,
            self.btn_switch_role,
        ):
            if btn.winfo_exists():
                btn.config(state=state)
        if self.profile_combo.winfo_exists():
            self.profile_combo.config(state="readonly" if enabled else "disabled")
        if self.timer_deadline is None:
            if self.timer_spin.winfo_exists():
                self.timer_spin.config(state="normal" if enabled else "disabled")
            if self.timer_mode_combo.winfo_exists():
                self.timer_mode_combo.config(state="readonly" if enabled else "disabled")
        self.is_busy = not enabled

    def _cancel_timer(self, silent: bool = False):
        was_active = self.timer_deadline is not None
        if self.timer_after_id is not None:
            try:
                self.after_cancel(self.timer_after_id)
            except Exception:
                pass
            self.timer_after_id = None
        self.timer_deadline = None
        self.timer_target_enabled = None
        if self.current_role == "teacher" and hasattr(self, "btn_timer") and self.btn_timer.winfo_exists():
            self.btn_timer.config(text="Запустить таймер")
            if not self.is_busy:
                self.timer_spin.config(state="normal")
                self.timer_mode_combo.config(state="readonly")
            self._update_mode_banner()
        if was_active and not silent:
            LOG.info("Таймер урока отменён вручную")

    def toggle_timer(self):
        if self.is_busy:
            return
        if self.timer_deadline is not None:
            self._cancel_timer()
            self.status_label.config(text="Таймер отменён", foreground="#444444")
            return
        try:
            minutes = int(self.timer_min_var.get().strip())
            if not (1 <= minutes <= 240):
                raise ValueError
        except ValueError:
            messagebox.showwarning(
                "Неверное время", "Укажите длительность таймера от 1 до 240 минут.", parent=self
            )
            return

        mode_str = self.timer_mode_var.get()
        start_enabled = mode_str == TIMER_MODE_LOCK_THEN_OPEN
        self.timer_deadline = time.monotonic() + minutes * 60
        self.timer_target_enabled = not start_enabled
        self.btn_timer.config(text="Отменить таймер")
        self.timer_spin.config(state="disabled")
        self.timer_mode_combo.config(state="disabled")

        LOG.info("Запущен таймер на %d мин (%s)", minutes, mode_str)
        self.cfg["enabled"] = start_enabled
        save_config(self.cfg)
        self._refresh_ui_state()
        self.apply_to_class()
        self._timer_tick()

    def _timer_tick(self):
        if self.timer_deadline is None or self.current_role != "teacher":
            return
        if self.timer_deadline - time.monotonic() <= 0:
            if self.is_busy:
                self.timer_after_id = self.after(1000, self._timer_tick)
                return
            target = bool(self.timer_target_enabled)
            self._cancel_timer(silent=True)
            LOG.info("Таймер завершён — переключение режима (enabled=%s)", target)
            self.cfg["enabled"] = target
            save_config(self.cfg)
            self._refresh_ui_state()
            self.apply_to_class()
            return
        self._update_mode_banner()
        self.timer_after_id = self.after(1000, self._timer_tick)

    def add_and_apply(self):
        if self.is_busy:
            return
        full_url = normalize_url(self.url_entry.get())
        if not is_valid_domain(extract_domain(full_url)):
            messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.", parent=self)
            return
        if full_url not in self.cfg["whitelist"]:
            self.cfg["whitelist"].append(full_url)
        self.cfg["enabled"] = True
        save_config(self.cfg)
        LOG.info("Добавлен сайт в белый список: %s", full_url)
        self.url_entry.delete(0, tk.END)
        self._refresh_ui_state()
        self.apply_to_class()

    def open_site_on_all(self):
        if self.is_busy:
            return
        urls: List[str] = []
        raw = self.url_entry.get().strip()
        if raw:
            full_url = normalize_url(raw)
            if not is_valid_domain(extract_domain(full_url)):
                messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.", parent=self)
                return
            urls.append(full_url)
        else:
            for idx in self.listbox.curselection():
                u = normalize_url(self.listbox.get(idx))
                if is_valid_domain(extract_domain(u)) and u not in urls:
                    urls.append(u)

        if not urls:
            messagebox.showwarning(
                "Нет ссылки",
                "Вставьте ссылку в поле выше или выберите сайты в белом списке.",
                parent=self,
            )
            return

        changed = False
        if self.cfg["enabled"]:
            for u in urls:
                if u not in self.cfg["whitelist"]:
                    self.cfg["whitelist"].append(u)
                    changed = True
        if changed:
            save_config(self.cfg)
            self._refresh_ui_state()
        if raw:
            self.url_entry.delete(0, tk.END)
        LOG.info("Открытие ссылок на всех ПК: %s", ", ".join(urls))
        self.apply_to_class(open_urls=urls)

    def remove_and_apply(self):
        if self.is_busy:
            return
        sel = self.listbox.curselection()
        if not sel:
            return
        to_remove = {self.listbox.get(idx) for idx in sel}
        self.cfg["whitelist"] = [x for x in self.cfg["whitelist"] if x not in to_remove]
        save_config(self.cfg)
        LOG.info("Удалены сайты из белого списка (%d шт.)", len(to_remove))
        self._refresh_ui_state()
        self.apply_to_class()

    def clear_all_whitelist(self):
        if self.is_busy or not self.cfg["whitelist"]:
            return
        if not messagebox.askyesno(
            "Удалить все сайты",
            f"Удалить все сайты ({len(self.cfg['whitelist'])}) из белого списка?",
            parent=self,
        ):
            return
        count = len(self.cfg["whitelist"])
        self.cfg["whitelist"] = []
        save_config(self.cfg)
        LOG.info("Очищен весь белый список (%d сайтов)", count)
        self._refresh_ui_state()
        self.apply_to_class()

    def import_whitelist(self):
        if self.is_busy:
            return
        path = filedialog.askopenfilename(
            parent=self,
            title="Импорт белого списка",
            filetypes=[("TXT и XML файлы", "*.txt *.xml"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            items = parse_whitelist_file(path)
        except Exception as e:
            messagebox.showerror("Ошибка чтения", f"Не удалось прочитать файл:\n{e}", parent=self)
            return
        if not items:
            messagebox.showwarning("Пустой файл", "Подходящие ссылки не найдены.", parent=self)
            return
        if self.cfg["whitelist"]:
            ans = messagebox.askyesnocancel(
                "Импорт списка",
                f"Найдено ссылок: {len(items)}.\n\nДа — заменить текущий список\nНет — добавить к текущему",
                parent=self,
            )
            if ans is None:
                return
            if ans:
                self.cfg["whitelist"] = items
            else:
                for url in items:
                    if url not in self.cfg["whitelist"]:
                        self.cfg["whitelist"].append(url)
        else:
            self.cfg["whitelist"] = items
        self.cfg["enabled"] = True
        save_config(self.cfg)
        self._refresh_ui_state()
        self.apply_to_class()

    def export_whitelist(self):
        if self.is_busy:
            return
        if not self.cfg["whitelist"]:
            messagebox.showinfo("Пустой список", "Белый список пуст.", parent=self)
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Экспорт белого списка",
            defaultextension=".txt",
            initialfile="whitelist.txt",
            filetypes=[("Текстовый файл", "*.txt"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            export_whitelist_file(path, self.cfg["whitelist"])
            self.status_label.config(
                text=f"Экспортировано ссылок: {len(self.cfg['whitelist'])}", foreground="#27ae60"
            )
        except Exception as e:
            messagebox.showerror("Ошибка записи", f"Не удалось сохранить файл:\n{e}", parent=self)

    def set_mode(self, restrict: bool):
        if self.is_busy:
            return
        if self.timer_deadline is not None:
            self._cancel_timer()
        self.cfg["enabled"] = restrict
        save_config(self.cfg)
        LOG.info("Переключение режима (enabled=%s)", restrict)
        self._refresh_ui_state()
        self.apply_to_class()

    def show_last_errors(self):
        if not self.last_failed:
            return
        details = "\n".join(self.last_failed[:20])
        if len(self.last_failed) > 20:
            details += f"\n... и ещё {len(self.last_failed) - 20} (см. Журнал)"
        messagebox.showinfo("Ошибки на компьютерах", details, parent=self)

    def _update_progress(self, done: int, total: int, label_prefix: str):
        if self.current_role != "teacher" or not self.progress_bar.winfo_exists():
            return
        self.progress_bar["maximum"] = max(1, total)
        self.progress_bar["value"] = done
        self.status_label.config(text=f"{label_prefix}: {done} / {total}...", foreground="#444444")

    def check_connections(self):
        if self.is_busy:
            return
        prof_name, prof = get_active_profile(self.cfg)
        all_computers = prof.get("computers", [])
        indexed_computers = [
            (orig_idx, comp)
            for orig_idx, comp in enumerate(all_computers)
            if str(comp.get("ip", "")).strip()
        ]
        computers = [comp for _, comp in indexed_computers]
        if not computers:
            messagebox.showwarning(
                "Нет компьютеров",
                "Список компьютеров пуст. Откройте «Настройки ПК и SSH» и нажмите «Найти ПК в классе...».",
                parent=self,
            )
            return

        self._set_controls_state(False)
        self._update_progress(0, len(computers), "Проверка связи")
        LOG.info("Проверка связи: профиль '%s' (%d ПК)", prof_name, len(computers))

        user = prof["ssh_user"]
        password = prof["ssh_password"]
        port = int(prof["ssh_port"])
        workers = max(1, min(10, len(computers)))

        def worker(emit_progress):
            results: List[Tuple[int, str, str, str, int, str, str, bool]] = []
            done = 0
            with ThreadPoolExecutor(max_workers=workers) as pool:
                fut_map = {
                    pool.submit(check_host_connection, comp, user, password, port): orig_idx
                    for orig_idx, comp in indexed_computers
                }
                for fut in as_completed(fut_map):
                    idx = fut_map[fut]
                    label, status, details, ms, hname, fp, mdns_ok = fut.result()
                    results.append((idx, label, status, details, ms, hname, fp, mdns_ok))
                    done += 1
                    emit_progress(done, len(computers))
            results.sort(key=lambda x: x[0])
            return results

        def on_err(exc: Exception) -> None:
            LOG.error("Ошибка проверки связи: %s", exc)
            self._set_controls_state(True)
            messagebox.showerror("Ошибка", f"Ошибка проверки связи:\n{exc}", parent=self)

        run_in_background(
            self,
            worker,
            on_done=lambda res: self._on_check_done(prof_name, res),  # type: ignore[arg-type]
            on_error=on_err,
            on_progress=lambda d, t: self._update_progress(d, t, "Проверка связи"),
        )

    def _on_check_done(
        self,
        prof_name: str,
        results: List[Tuple[int, str, str, str, int, str, str, bool]],
    ):
        if self.current_role != "teacher":
            self.is_busy = False
            return
        self._set_controls_state(True)

        # Сохраняем только проверенные hostname (их .local совпадает с доверенным ключом ПК)
        prof = self.cfg["profiles"].get(prof_name)
        if prof:
            comps = prof.get("computers", [])
            updated = False
            for idx, _, status, _, _, hname, fp, mdns_ok in results:
                if status == "online" and idx < len(comps):
                    if fp and comps[idx].get("host_key_fp") != fp:
                        comps[idx]["host_key_fp"] = fp
                        updated = True
                    wanted = hname if mdns_ok else ""
                    if comps[idx].get("hostname") != wanted:
                        comps[idx]["hostname"] = wanted
                        updated = True
            if updated:
                save_config(self.cfg)

        total = len(results)
        online = sum(1 for r in results if r[2] == "online")
        auth_err = sum(1 for r in results if r[2] in ("auth_error", "ssh_error"))
        offline = total - online - auth_err

        self.progress_bar["value"] = total
        color = "#27ae60" if online == total else "#c0392b"
        self.status_label.config(
            text=f"Связь ({prof_name}): онлайн {online} из {total}", foreground=color
        )
        LOG.info("Проверка связи '%s': онлайн=%d, ошибки SSH=%d, офлайн=%d", prof_name, online, auth_err, offline)
        for _, label, status, details, ms, _, _ in results:
            if status != "online":
                LOG.warning("Связь [%s] %s: %s (%d мс)", status, label, details, ms)

        win = tk.Toplevel(self)
        win.title(f"Проверка связи — {prof_name}")
        win.transient(self)
        win.geometry("680x420")
        win.minsize(560, 320)

        frame = ttk.Frame(win, padding=12)
        frame.pack(fill="both", expand=True)

        summary = f"Всего ПК: {total}   |   Онлайн: {online}   |   Ошибки SSH: {auth_err}   |   Офлайн: {offline}"
        ttk.Label(frame, text=summary, font=("Sans", 9, "bold")).pack(anchor="w", pady=(0, 8))

        tbl_frame = ttk.Frame(frame)
        tbl_frame.pack(fill="both", expand=True)

        cols = ("host", "status", "ms", "details")
        tree = ttk.Treeview(tbl_frame, columns=cols, show="headings")
        tree.heading("host", text="Компьютер")
        tree.heading("status", text="Статус")
        tree.heading("ms", text="Время")
        tree.heading("details", text="Подробности")

        tree.column("host", width=185, anchor="w")
        tree.column("status", width=105, anchor="center")
        tree.column("ms", width=70, anchor="center")
        tree.column("details", width=290, anchor="w")

        tree.tag_configure("online", foreground="#1e8449")
        tree.tag_configure("auth_error", foreground="#b9770e")
        tree.tag_configure("cmd_error", foreground="#b9770e")
        tree.tag_configure("ssh_error", foreground="#b9770e")
        tree.tag_configure("host_key_changed", foreground="#8e44ad")
        tree.tag_configure("offline", foreground="#c0392b")

        status_titles = {
            "online": "ОНЛАЙН",
            "auth_error": "ОШИБКА КЛЮЧА",
            "cmd_error": "ОШИБКА КОМАНДЫ",
            "ssh_error": "ОШИБКА SSH",
            "host_key_changed": "КЛЮЧ ПК ИЗМЕНИЛСЯ",
            "offline": "ОФЛАЙН",
        }
        for _, label, status, details, ms, _, _ in results:
            tree.insert(
                "",
                tk.END,
                values=(label, status_titles.get(status, status), f"{ms} мс", details),
                tags=(status,),
            )

        tree.pack(side="left", fill="both", expand=True)
        sc = ttk.Scrollbar(tbl_frame, orient="vertical", command=tree.yview)
        sc.pack(side="right", fill="y")
        tree.config(yscrollcommand=sc.set)

        ttk.Button(frame, text="Закрыть", command=win.destroy).pack(anchor="e", pady=(8, 0))

    def apply_to_class(self, open_urls: Optional[List[str]] = None):
        prof_name, prof = get_active_profile(self.cfg)
        computers = [c for c in prof.get("computers", []) if str(c.get("ip", "")).strip()]
        if not computers:
            messagebox.showwarning(
                "Нет компьютеров",
                "Список компьютеров пуст. Откройте «Настройки ПК и SSH» и нажмите «Найти ПК в классе...».",
                parent=self,
            )
            return

        self._set_controls_state(False)
        self.last_failed = []
        label_prefix = (
            ("Открываем сайт" if len(open_urls) == 1 else f"Открываем сайты ({len(open_urls)})")
            if open_urls
            else "Применяем политики"
        )
        self._update_progress(0, len(computers), label_prefix)

        user = prof["ssh_user"]
        password = prof["ssh_password"]
        port = int(prof["ssh_port"])
        LOG.info(
            "Старт '%s' (профиль: %s, логин: %s, ПК: %d, enabled=%s, whitelist=%d)",
            label_prefix,
            prof_name,
            user,
            len(computers),
            self.cfg["enabled"],
            len(self.cfg["whitelist"]),
        )

        agent_payload = build_agent_payload(
            self.cfg["whitelist"], self.cfg["enabled"], open_urls=open_urls
        )
        legacy_script = (
            ""
            if user == AGENT_USER
            else build_remote_script(self.cfg["whitelist"], self.cfg["enabled"], open_urls=open_urls)
        )
        workers = max(1, min(10, len(computers)))

        def worker(emit_progress):
            ok_count = 0
            done = 0
            failed: List[str] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(
                        push_to_host, comp, user, password, port, legacy_script, agent_payload
                    )
                    for comp in computers
                ]
                for fut in as_completed(futures):
                    label, ok, msg = fut.result()
                    done += 1
                    if ok:
                        ok_count += 1
                    else:
                        failed.append(f"{label}: {msg}")
                    emit_progress(done, len(computers))
            return ok_count, failed

        def on_err(exc: Exception) -> None:
            LOG.error("Ошибка выполнения '%s': %s", label_prefix, exc)
            self._set_controls_state(True)
            messagebox.showerror("Ошибка", f"Ошибка выполнения:\n{exc}", parent=self)

        run_in_background(
            self,
            worker,
            on_done=lambda res: self._on_apply_done(
                prof_name, res[0], len(computers), res[1], bool(open_urls)  # type: ignore[index]
            ),
            on_error=on_err,
            on_progress=lambda d, t: self._update_progress(d, t, label_prefix),
        )

    def _on_apply_done(
        self, prof_name: str, ok_count: int, total: int, failed: List[str], was_open: bool
    ):
        if self.current_role != "teacher":
            self.is_busy = False
            return
        self._set_controls_state(True)
        self.last_failed = failed
        self.progress_bar["value"] = total
        prefix = "Открыто на ПК" if was_open else "Обновлено ПК"
        if failed:
            self.status_label.config(
                text=f"{prefix}: {ok_count} из {total} (ошибки — нажмите)", foreground="#c0392b"
            )
            LOG.warning("Завершено [%s] %s: %d из %d. Ошибок: %d", prof_name, prefix, ok_count, total, len(failed))
            for err_line in failed:
                LOG.error("  %s", err_line)
        else:
            self.status_label.config(text=f"{prefix}: {ok_count} из {total}", foreground="#27ae60")
            LOG.info("Завершено [%s] %s: %d из %d (без ошибок)", prof_name, prefix, ok_count, total)

        if ok_count == 0 and failed:
            messagebox.showerror(
                "Ошибка выполнения",
                "Ни один компьютер не выполнил команду.\nПримеры ошибок:\n" + "\n".join(failed[:6]),
                parent=self,
            )

    def _open_known_hosts_dialog(self):
        win = tk.Toplevel(self)
        win.title("Доверенные ключи ПК (защита от подмены)")
        win.transient(self)
        win.grab_set()

        frame = ttk.Frame(win, padding=12)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text=(
                "При первом подключении отпечаток ключа ПК сохраняется в\n"
                f"{KNOWN_HOSTS_FILE}\n"
                "Если ключ уже доверенного ПК изменится, подключение будет отклонено.\n"
                "Сбрасывайте доверие только после проверки, что ПК переустановлен или это другой ПК."
            ),
            justify="left",
            foreground="#444444",
        ).pack(anchor="w", pady=(0, 8))

        tbl_frame = ttk.Frame(frame)
        tbl_frame.pack(fill="both", expand=True)

        cols = ("host", "fingerprint")
        tree = ttk.Treeview(tbl_frame, columns=cols, show="headings")
        tree.heading("host", text="ПК / адрес")
        tree.heading("fingerprint", text="Отпечаток ключа (SHA256)")
        tree.column("host", width=200, anchor="w")
        tree.column("fingerprint", width=360, anchor="w")
        tree.pack(side="left", fill="both", expand=True)
        sc = ttk.Scrollbar(tbl_frame, orient="vertical", command=tree.yview)
        sc.pack(side="right", fill="y")
        tree.config(yscrollcommand=sc.set)

        def refresh():
            for iid in tree.get_children():
                tree.delete(iid)
            for host, fps in list_known_hosts().items():
                tree.insert("", tk.END, values=(host, ", ".join(fps)))

        def forget_selected():
            sel = tree.selection()
            if not sel:
                return
            host = str(tree.item(sel[0], "values")[0])
            if not messagebox.askyesno(
                "Сбросить доверие", f"Забыть ключ для «{host}»?\n\n"
                "При следующем подключении новый ключ будет принят заново.",
                parent=win,
            ):
                return
            forget_known_host(host)
            refresh()
            self.status_label.config(text=f"Ключ ПК забыт: {host}", foreground="#b9770e")

        def forget_all():
            if not list_known_hosts():
                return
            if not messagebox.askyesno(
                "Сбросить все ключи",
                "Забыть все доверенные ключи ПК?\n\n"
                "После этого при первом подключении к каждому ПК ключ будет принят заново.",
                parent=win,
            ):
                return
            forget_known_host("*")
            refresh()
            self.status_label.config(text="Все доверенные ключи ПК сброшены", foreground="#b9770e")

        btns = ttk.Frame(frame)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Забыть выбранный", command=forget_selected).pack(side="left")
        ttk.Button(btns, text="Забыть все", command=forget_all).pack(side="left", padx=(6, 0))
        ttk.Button(btns, text="Закрыть", command=win.destroy).pack(side="right")

        refresh()
        fit_and_center_window(win, min_w=590, min_h=330)

    def open_log_viewer(self):
        win = tk.Toplevel(self)
        win.title("Журнал действий")
        win.transient(self)
        win.geometry("740x460")
        win.minsize(560, 340)

        frame = ttk.Frame(win, padding=12)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text=f"Файл журнала: {LOG_FILE}", foreground="#555555").pack(
            anchor="w", pady=(0, 6)
        )

        txt_frame = ttk.Frame(frame)
        txt_frame.pack(fill="both", expand=True)

        text_widget = tk.Text(txt_frame, wrap="none", font=("Monospace", 9))
        text_widget.pack(side="left", fill="both", expand=True)

        def on_log_key(event):
            ctrl = bool(event.state & 0x4)
            ks = event.keysym.lower()
            if ks in ("up", "down", "left", "right", "prior", "next", "home", "end"):
                return None
            if ctrl and ks in ("c", "a", "cyrillic_es", "cyrillic_ef", "insert"):
                return None
            return "break"

        text_widget.bind("<Key>", on_log_key)
        text_widget.bind("<<Paste>>", lambda _: "break")
        text_widget.bind("<<Cut>>", lambda _: "break")
        text_widget.bind("<Button-2>", lambda _: "break")

        v_sc = ttk.Scrollbar(txt_frame, orient="vertical", command=text_widget.yview)
        v_sc.pack(side="right", fill="y")
        text_widget.config(yscrollcommand=v_sc.set)

        h_sc = ttk.Scrollbar(frame, orient="horizontal", command=text_widget.xview)
        h_sc.pack(fill="x")
        text_widget.config(xscrollcommand=h_sc.set)

        def load_lines():
            text_widget.delete("1.0", tk.END)
            if os.path.exists(LOG_FILE):
                try:
                    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
                        lines = f.readlines()
                    text_widget.insert("1.0", "".join(lines[-300:]))
                    text_widget.see(tk.END)
                except OSError as e:
                    text_widget.insert("1.0", f"Не удалось прочитать журнал: {e}")
            else:
                text_widget.insert("1.0", "Журнал пока пуст.")

        def clear_log():
            if not messagebox.askyesno("Очистить журнал", "Очистить файл журнала?", parent=win):
                return
            try:
                with open(LOG_FILE, "w", encoding="utf-8") as f:
                    f.write("")
                os.chmod(LOG_FILE, 0o600)
                LOG.info("Журнал очищен пользователем")
            except OSError as e:
                messagebox.showerror("Ошибка", f"Не удалось очистить журнал:\n{e}", parent=win)
            load_lines()

        btns = ttk.Frame(frame)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Обновить", command=load_lines).pack(side="left")
        ttk.Button(btns, text="Очистить журнал", command=clear_log).pack(side="left", padx=(6, 0))
        ttk.Button(btns, text="Закрыть", command=win.destroy).pack(side="right")
        load_lines()

    def _open_ssh_key_dialog(
        self,
        parent: tk.Toplevel,
        get_current_creds: Callable[[], Tuple[str, str, int, List[Dict[str, str]]]],
        on_key_changed: Callable[[], None],
    ):
        dlg = tk.Toplevel(parent)
        dlg.title("SSH-ключ учителя (работа без паролей)")
        dlg.transient(parent)
        dlg.grab_set()

        frame = ttk.Frame(dlg, padding=14)
        frame.pack(fill="both", expand=True)

        status_var = tk.StringVar()
        ttk.Label(frame, textvariable=status_var, font=("Sans", 9, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text=f"Файл ключа: {TEACHER_PUB_FILE}",
            foreground="#555555",
            font=("Sans", 8),
        ).pack(anchor="w", pady=(2, 8))

        key_text = tk.Text(frame, height=5, wrap="word", font=("Monospace", 8))
        key_text.pack(fill="x", pady=(0, 10))

        def refresh_key_box():
            pub = read_teacher_public_key()
            key_text.config(state="normal")
            key_text.delete("1.0", tk.END)
            if pub:
                fp = short_fingerprint(ssh_key_fingerprint(pub))
                status_var.set(f"Статус ключа: создан (отпечаток: ...{fp})")
                key_text.insert("1.0", pub)
            else:
                status_var.set("Статус ключа: не создан — нажмите «Создать ключ SSH»")
                key_text.insert(
                    "1.0",
                    "Ключ пока не создан. Нажмите «Создать / пересоздать ключ» и сохраните teacher_key.pub.",
                )
            key_text.config(state="disabled")
            on_key_changed()

        def create_key():
            if read_teacher_public_key():
                if not messagebox.askyesno(
                    "Пересоздать ключ?",
                    "SSH-ключ учителя уже существует.\n"
                    "После пересоздания потребуется обновить ключ на ПК учеников.\n\nСоздать новый?",
                    parent=dlg,
                ):
                    return
                overwrite = True
            else:
                overwrite = False
            try:
                ensure_teacher_ssh_key(overwrite=overwrite)
                refresh_key_box()
                if overwrite and messagebox.askyesno(
                    "Ключ пересоздан",
                    "Новый SSH-ключ учителя создан.\n"
                    "Старый ключ на ПК учеников перестанет работать.\n\n"
                    "Развернуть новый ключ на ПК текущего кабинета сейчас?",
                    parent=dlg,
                ):
                    deploy_to_cabinet()
                    return
                messagebox.showinfo(
                    "Ключ создан",
                    f"SSH-ключ учителя сохранён:\n{TEACHER_KEY_FILE}\n\n"
                    "Сохраните teacher_key.pub на флешку или положите рядом с build-rpm.sh.",
                    parent=dlg,
                )
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось создать ключ:\n{e}", parent=dlg)

        def export_pub():
            pub = read_teacher_public_key()
            if not pub:
                try:
                    _, pub = ensure_teacher_ssh_key(overwrite=False)
                    refresh_key_box()
                except Exception as e:
                    messagebox.showerror("Ошибка", f"Не удалось создать ключ:\n{e}", parent=dlg)
                    return
            path = filedialog.asksaveasfilename(
                parent=dlg,
                title="Сохранить публичный ключ учителя",
                defaultextension=".pub",
                initialfile="teacher_key.pub",
                filetypes=[("Публичный ключ SSH", "*.pub"), ("Все файлы", "*.*")],
            )
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(pub.strip() + "\n")
                messagebox.showinfo(
                    "Ключ сохранён",
                    f"Публичный ключ сохранён:\n{path}\n\n"
                    "Загрузите его на ПК учеников в режиме «Ученик» → «Загрузить ключ учителя (.pub)...».",
                    parent=dlg,
                )
            except OSError as e:
                messagebox.showerror("Ошибка записи", f"Не удалось сохранить файл:\n{e}", parent=dlg)

        deploy_status = ttk.Label(frame, text="", foreground="#444444", font=("Sans", 9))
        deploy_status.pack(anchor="w", pady=(0, 6))

        def deploy_to_cabinet():
            pub = read_teacher_public_key()
            if not pub:
                try:
                    _, pub = ensure_teacher_ssh_key(overwrite=False)
                    refresh_key_box()
                except Exception as e:
                    messagebox.showerror("Ошибка", f"Не удалось создать ключ:\n{e}", parent=dlg)
                    return
            user, password, port, computers = get_current_creds()
            if not computers:
                messagebox.showwarning("Нет ПК", "Сначала добавьте компьютеры в таблицу.", parent=dlg)
                return
            if not messagebox.askyesno(
                "Отправить ключ на ПК",
                f"Установить публичный SSH-ключ учителя для «{user}» на {len(computers)} ПК?",
                parent=dlg,
            ):
                return
            btn_deploy.config(state="disabled")
            deploy_status.config(text=f"Отправка ключа на {len(computers)} ПК...", foreground="#444444")

            def worker(_prog):
                ok_cnt = 0
                errs: List[str] = []
                workers = max(1, min(10, len(computers)))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = [
                        pool.submit(deploy_key_to_host, c, user, password, port, pub)
                        for c in computers
                    ]
                    for fut in as_completed(futs):
                        lbl, ok, msg = fut.result()
                        if ok:
                            ok_cnt += 1
                        else:
                            errs.append(f"{lbl}: {msg}")
                return ok_cnt, errs

            def on_done(res: object) -> None:
                ok_cnt, errs = res  # type: ignore[misc]
                btn_deploy.config(state="normal")
                if errs:
                    deploy_status.config(
                        text=f"Установлено: {ok_cnt} из {len(computers)} (ошибок: {len(errs)})",
                        foreground="#c0392b",
                    )
                    messagebox.showwarning(
                        "Результат установки ключа",
                        f"Успешно: {ok_cnt} из {len(computers)}\n\nОшибки:\n" + "\n".join(errs[:10]),
                        parent=dlg,
                    )
                else:
                    deploy_status.config(
                        text=f"Ключ установлен на все ПК: {ok_cnt} из {len(computers)}",
                        foreground="#27ae60",
                    )
                    LOG.info("SSH-ключ учителя развёрнут на %d ПК (логин: %s)", ok_cnt, user)

            run_in_background(
                dlg,
                worker,
                on_done=on_done,
                on_error=lambda e: (
                    btn_deploy.config(state="normal"),
                    deploy_status.config(text=f"Ошибка: {e}", foreground="#c0392b"),
                ),
            )

        btn_row1 = ttk.Frame(frame)
        btn_row1.pack(fill="x", pady=(0, 6))
        ttk.Button(btn_row1, text="Создать / пересоздать ключ", command=create_key).pack(
            side="left", expand=True, fill="x", padx=(0, 5)
        )
        ttk.Button(btn_row1, text="Сохранить teacher_key.pub...", command=export_pub).pack(
            side="left", expand=True, fill="x", padx=(5, 0)
        )

        btn_deploy = ttk.Button(
            frame,
            text="Развернуть ключ на ПК этого кабинета (по текущему логину/паролю)",
            command=deploy_to_cabinet,
        )
        btn_deploy.pack(fill="x", pady=(0, 10))
        ttk.Button(frame, text="Закрыть", command=dlg.destroy).pack(anchor="e")
        refresh_key_box()
        fit_and_center_window(dlg, min_w=580, min_h=380, resizable=(True, True))

    def _open_discovery_dialog(
        self,
        parent: tk.Toplevel,
        default_user: str,
        default_password: str,
        default_port: int,
        existing_ips: Set[str],
        on_add_computers: Callable[[List[Dict[str, str]], bool], None],
    ):
        dlg = tk.Toplevel(parent)
        dlg.title("Автопоиск ПК учеников в сети")
        dlg.transient(parent)
        dlg.geometry("680x500")
        dlg.minsize(600, 440)
        dlg.grab_set()

        frame = ttk.Frame(dlg, padding=12)
        frame.pack(fill="both", expand=True)

        subnets, own_ips = detect_local_subnets()

        top = ttk.Frame(frame)
        top.pack(fill="x", pady=(0, 6))

        ttk.Label(top, text="Подсеть / диапазон IP:").pack(side="left", padx=(0, 6))
        subnet_var = tk.StringVar(value=subnets[0])
        ttk.Combobox(top, textvariable=subnet_var, values=subnets, width=24).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        btn_scan = ttk.Button(top, text="Найти ПК")
        btn_scan.pack(side="right")

        use_agent_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            frame,
            text="Искать ПК в режиме «Ученик» (логин «classfilter», вход по ключу без пароля)",
            variable=use_agent_var,
        ).pack(anchor="w", pady=(0, 3))

        prefer_mdns_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            frame,
            text="Сохранять адрес как <имя>.local (только если ключ ПК совпадает с доверенным)",
            variable=prefer_mdns_var,
        ).pack(anchor="w", pady=(0, 3))

        spray_password_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            frame,
            text="Пробовать пароль на всех найденных SSH-портах (не рекомендуется; только для первичной привязки)",
            variable=spray_password_var,
        ).pack(anchor="w", pady=(0, 6))

        prog = ttk.Progressbar(frame, mode="determinate", maximum=100, value=0)
        prog.pack(fill="x", pady=(0, 4))

        scan_status = ttk.Label(
            frame,
            text="Нажмите «Найти ПК» для сканирования подсети кабинета",
            foreground="#444444",
            font=("Sans", 9),
        )
        scan_status.pack(anchor="w", pady=(0, 6))

        tbl_frame = ttk.Frame(frame)
        tbl_frame.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("pick", "name", "ip", "status")
        tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", selectmode="extended")
        tree.heading("pick", text="Выбор")
        tree.heading("name", text="Имя ПК")
        tree.heading("ip", text="IP-адрес")
        tree.heading("status", text="Статус")

        tree.column("pick", width=55, anchor="center", stretch=False)
        tree.column("name", width=165, anchor="w")
        tree.column("ip", width=130, anchor="w")
        tree.column("status", width=285, anchor="w")

        tree.tag_configure("agent", foreground="#1e8449")
        tree.tag_configure("ssh_ok", foreground="#1f618d")
        tree.tag_configure("auth_error", foreground="#b9770e")
        tree.tag_configure("cmd_error", foreground="#b9770e")
        tree.tag_configure("ssh_error", foreground="#c0392b")
        tree.tag_configure("host_key_changed", foreground="#8e44ad")

        tree.pack(side="left", fill="both", expand=True)
        sc = ttk.Scrollbar(tbl_frame, orient="vertical", command=tree.yview)
        sc.pack(side="right", fill="y")
        tree.config(yscrollcommand=sc.set)

        checked_map: Dict[str, bool] = {}
        item_meta: Dict[str, Dict[str, str]] = {}

        def set_checked(item_id: str, val: bool):
            checked_map[item_id] = val
            vals = list(tree.item(item_id, "values"))
            vals[0] = "☑" if val else "☐"
            tree.item(item_id, values=tuple(vals))

        def on_click(event):
            item_id = tree.identify_row(event.y)
            if item_id and item_id in checked_map:
                set_checked(item_id, not checked_map[item_id])

        tree.bind("<Double-1>", on_click)
        tree.bind(
            "<space>",
            lambda _: [set_checked(i, not checked_map[i]) for i in tree.selection() if i in checked_map],
        )
        tree.bind("<Button-1>", lambda e: on_click(e) if tree.identify_column(e.x) == "#1" else None)

        def start_scan():
            raw_ips = parse_ips(subnet_var.get())
            target_ips = [ip for ip in raw_ips if is_ip_address(ip) and ip not in own_ips]
            if not target_ips:
                messagebox.showwarning(
                    "Неверный диапазон",
                    "Укажите корректную подсеть (например, 192.168.2.0/24) или диапазон IP.",
                    parent=dlg,
                )
                return

            for iid in tree.get_children():
                tree.delete(iid)
            checked_map.clear()
            item_meta.clear()

            btn_scan.config(state="disabled")
            btn_add.config(state="disabled")
            prog["maximum"] = len(target_ips)
            prog["value"] = 0
            scan_status.config(text=f"Сканирование {len(target_ips)} адресов...", foreground="#444444")

            scan_user = AGENT_USER if use_agent_var.get() else default_user
            spray = bool(spray_password_var.get() and default_password)
            if spray and not messagebox.askyesno(
                "Проверка паролем по всей подсети",
                "Пароль будет предложен КАЖДОМУ найденному SSH-порту в диапазоне.\n"
                "Продолжить только если вы уверены, что в подсети нет чужих устройств?",
                parent=dlg,
            ):
                return
            scan_pass = default_password if spray else ""

            def on_prog(stage: str, done: int, total: int) -> None:
                prog["maximum"] = max(1, total)
                prog["value"] = done
                scan_status.config(text=f"{stage}: {done} / {total}...")

            def worker(emit_progress):
                return discover_hosts_in_network(
                    target_ips,
                    scan_user,
                    scan_pass,
                    default_port,
                    progress_cb=lambda stg, d, t: emit_progress(stg, d, t),
                    allow_password_spray=bool(spray_password_var.get()),
                )

            def on_done(found_obj: object) -> None:
                found = found_obj  # type: ignore[assignment]
                btn_scan.config(state="normal")
                btn_add.config(state="normal")
                prog["value"] = prog["maximum"]

                agents_cnt = 0
                for idx, rec in enumerate(found, start=1):
                    st = rec["status"]
                    hn = rec.get("hostname", "")
                    mdns_cand = f"{hn}.local" if hn and not is_ip_address(hn) else ""
                    is_new = (rec["ip"] not in existing_ips) and (mdns_cand not in existing_ips)
                    auto_pick = is_new and (
                        st == "agent" or (not use_agent_var.get() and st == "ssh_ok")
                    )
                    if st == "agent":
                        agents_cnt += 1
                    display_name = rec.get("display_name") or hn or f"ПК-{idx}"
                    details = rec["details"] + ("" if is_new else " [уже в списке]")
                    iid = tree.insert(
                        "",
                        tk.END,
                        values=("☑" if auto_pick else "☐", display_name, rec["ip"], details),
                        tags=(st,),
                    )
                    checked_map[iid] = auto_pick
                    item_meta[iid] = rec

                if not found:
                    scan_status.config(
                        text="ПК с открытым SSH в указанной подсети не найдены.", foreground="#c0392b"
                    )
                else:
                    scan_status.config(
                        text=f"Найдено хостов с SSH: {len(found)} (в режиме «Ученик»: {agents_cnt}).",
                        foreground="#27ae60" if agents_cnt else "#444444",
                    )

            run_in_background(
                dlg,
                worker,
                on_done=on_done,
                on_error=lambda e: (
                    btn_scan.config(state="normal"),
                    btn_add.config(state="normal"),
                    scan_status.config(text=f"Ошибка сканирования: {e}", foreground="#c0392b"),
                ),
                on_progress=on_prog,
            )

        btn_scan.config(command=start_scan)

        def add_selected():
            selected: List[Dict[str, str]] = []
            has_agents = False
            use_mdns = prefer_mdns_var.get()
            for iid, picked in checked_map.items():
                if not picked:
                    continue
                vals = tree.item(iid, "values")
                meta = item_meta.get(iid, {})
                if meta.get("status") == "agent":
                    has_agents = True
                hname = meta.get("hostname", "").strip()
                mdns_ok = meta.get("mdns_ok") == "1"
                fp = meta.get("fingerprint", "").strip()
                addr = str(vals[2]).strip()
                if use_mdns and mdns_ok and hname and not is_ip_address(hname):
                    cand = f"{hname}.local" if not hname.endswith(".local") else hname
                    # Имя привязано к отпечатку ключа при сканировании
                    addr = cand
                rec: Dict[str, str] = {"name": str(vals[1]).strip(), "ip": addr}
                if mdns_ok and hname:
                    rec["hostname"] = hname
                if fp:
                    rec["host_key_fp"] = fp
                selected.append(rec)

            if not selected:
                messagebox.showinfo(
                    "Ничего не выбрано",
                    "Отметьте галочкой хотя бы один компьютер для добавления.",
                    parent=dlg,
                )
                return
            on_add_computers(selected, has_agents and use_agent_var.get())
            dlg.destroy()

        btn_row = ttk.Frame(frame)
        btn_row.pack(fill="x")
        ttk.Button(
            btn_row,
            text="Выбрать все",
            command=lambda: [set_checked(i, True) for i in list(checked_map.keys())],
        ).pack(side="left", padx=(0, 5))
        ttk.Button(
            btn_row,
            text="Снять все",
            command=lambda: [set_checked(i, False) for i in list(checked_map.keys())],
        ).pack(side="left")
        btn_add = ttk.Button(
            btn_row, text="Добавить выбранные в кабинет", command=add_selected
        )
        btn_add.pack(side="right")

    def open_settings(self):
        win = tk.Toplevel(self)
        win.title("Настройки кабинетов и SSH")
        win.transient(self)
        win.geometry("680x650")
        win.minsize(600, 560)
        win.grab_set()

        working_profiles: Dict[str, dict] = json.loads(json.dumps(self.cfg["profiles"]))
        current_prof_name, _ = get_active_profile(self.cfg)
        state_holder = {"current": current_prof_name}
        row_hostnames: Dict[str, str] = {}

        frame = ttk.Frame(win, padding=14)
        frame.pack(fill="both", expand=True)

        prof_box = ttk.LabelFrame(frame, text="Профили кабинетов / групп ПК", padding=8)
        prof_box.pack(fill="x", pady=(0, 10))

        prof_var = tk.StringVar(value=current_prof_name)
        prof_combo = ttk.Combobox(
            prof_box, textvariable=prof_var, values=list(working_profiles.keys()), state="readonly"
        )
        prof_combo.pack(side="left", fill="x", expand=True, padx=(0, 6))

        ssh_box = ttk.LabelFrame(frame, text="Подключение SSH", padding=8)
        ssh_box.pack(fill="x", pady=(0, 10))
        ssh_box.columnconfigure(1, weight=1)

        ttk.Label(ssh_box, text="Логин SSH:").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=3)
        user_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=user_var).grid(row=0, column=1, sticky="ew", pady=3)

        ttk.Label(ssh_box, text="Порт:").grid(row=0, column=2, sticky="w", padx=(12, 6), pady=3)
        port_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=port_var, width=7).grid(row=0, column=3, sticky="ew", pady=3)

        ttk.Label(ssh_box, text="Пароль (запасной, если без ключа):").grid(
            row=1, column=0, sticky="w", padx=(0, 8), pady=3
        )
        pass_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=pass_var, show="*").grid(
            row=1, column=1, columnspan=3, sticky="ew", pady=3
        )

        key_bar = ttk.Frame(ssh_box)
        key_bar.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(5, 0))
        key_state_label = ttk.Label(key_bar, text="", font=("Sans", 8))
        key_state_label.pack(side="left")

        def refresh_key_indicator():
            pub = read_teacher_public_key()
            if pub:
                fp = short_fingerprint(ssh_key_fingerprint(pub))
                key_state_label.config(
                    text=f"SSH-ключ учителя готов (отпечаток: ...{fp}) — всегда используется первым",
                    foreground="#1e8449",
                )
            else:
                key_state_label.config(
                    text="SSH-ключ учителя: не создан (нажмите «Ключ SSH...»)",
                    foreground="#7f8c8d",
                )

        ttk.Label(
            frame, text="Список компьютеров учеников (IP или имя вида mos-xxxx.local):", font=("Sans", 9, "bold")
        ).pack(anchor="w")

        table_frame = ttk.Frame(frame)
        table_frame.pack(fill="both", expand=True, pady=(4, 8))

        columns = ("num", "name", "ip")
        tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="extended")
        tree.heading("num", text="№")
        tree.heading("name", text="Имя")
        tree.heading("ip", text="IP или адрес (.local)")
        tree.column("num", width=50, minwidth=40, anchor="center", stretch=False)
        tree.column("name", width=230, minwidth=120, anchor="w")
        tree.column("ip", width=230, minwidth=140, anchor="w")
        tree.pack(side="left", fill="both", expand=True)

        t_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
        t_scroll.pack(side="right", fill="y")
        tree.config(yscrollcommand=t_scroll.set)

        edit_frame = ttk.Frame(frame)
        edit_frame.pack(fill="x", pady=(0, 6))
        ttk.Label(edit_frame, text="Имя:").pack(side="left")
        name_var = tk.StringVar()
        name_entry = ttk.Entry(edit_frame, textvariable=name_var, width=18)
        name_entry.pack(side="left", padx=(4, 10), fill="x", expand=True)

        ttk.Label(edit_frame, text="IP / адрес:").pack(side="left")
        ip_var = tk.StringVar()
        ip_entry = ttk.Entry(edit_frame, textvariable=ip_var, width=20)
        ip_entry.pack(side="left", padx=(4, 0), fill="x", expand=True)

        def get_current_table_computers() -> List[Dict[str, str]]:
            res: List[Dict[str, str]] = []
            for item_id in tree.get_children():
                _, cname, cip = tree.item(item_id, "values")
                ip_clean = str(cip).strip()
                if ip_clean:
                    rec: Dict[str, str] = {"name": str(cname).strip(), "ip": ip_clean}
                    hn = row_hostnames.get(item_id, "").strip()
                    if hn:
                        rec["hostname"] = hn
                    res.append(rec)
            return res

        def get_current_creds() -> Tuple[str, str, int, List[Dict[str, str]]]:
            try:
                p = int(port_var.get().strip())
            except ValueError:
                p = 22
            return user_var.get().strip() or AGENT_USER, pass_var.get(), p, get_current_table_computers()

        ttk.Button(
            key_bar,
            text="Ключ SSH...",
            command=lambda: self._open_ssh_key_dialog(win, get_current_creds, refresh_key_indicator),
        ).pack(side="right")
        refresh_key_indicator()

        def renumber_rows():
            for idx, item_id in enumerate(tree.get_children(), start=1):
                vals = tree.item(item_id, "values")
                tree.item(item_id, values=(idx, vals[1], vals[2]))

        def stash_current_form() -> bool:
            p_name = state_holder["current"]
            if p_name not in working_profiles:
                return True
            try:
                port = int(port_var.get().strip())
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                messagebox.showwarning("Ошибка", "Порт SSH должен быть числом 1–65535.", parent=win)
                return False
            ssh_user = user_var.get().strip() or AGENT_USER
            if not SSH_USER_RE.fullmatch(ssh_user):
                messagebox.showwarning(
                    "Некорректный логин SSH",
                    "Логин SSH может содержать только латинские буквы, цифры, '_', '.', '-' "
                    "и не должен начинаться с '-'.",
                    parent=win,
                )
                return False
            working_profiles[p_name] = {
                "ssh_user": ssh_user,
                "ssh_password": pass_var.get(),
                "ssh_port": port,
                "computers": get_current_table_computers(),
            }
            return True

        def load_profile_to_form(p_name: str):
            state_holder["current"] = p_name
            prof_combo["values"] = list(working_profiles.keys())
            prof_var.set(p_name)
            p = working_profiles[p_name]
            user_var.set(p.get("ssh_user", AGENT_USER))
            pass_var.set(p.get("ssh_password", ""))
            port_var.set(str(p.get("ssh_port", 22)))
            for item_id in tree.get_children():
                tree.delete(item_id)
            row_hostnames.clear()
            for idx, comp in enumerate(p.get("computers", []), start=1):
                iid = tree.insert(
                    "", tk.END, values=(idx, comp.get("name", f"ПК-{idx}"), comp.get("ip", ""))
                )
                if comp.get("hostname"):
                    row_hostnames[iid] = comp["hostname"]
            name_var.set("")
            ip_var.set("")

        def on_prof_switch(_event=None):
            target = prof_var.get().strip()
            if target == state_holder["current"]:
                return
            if not stash_current_form():
                prof_var.set(state_holder["current"])
                return
            load_profile_to_form(target)

        def create_profile():
            if not stash_current_form():
                return
            new_name = simpledialog.askstring("Новый профиль", "Название кабинета / группы ПК:", parent=win)
            if not new_name or not new_name.strip():
                return
            new_name = new_name.strip()
            if new_name in working_profiles:
                messagebox.showwarning("Уже существует", f"Профиль «{new_name}» уже есть.", parent=win)
                return
            base = working_profiles[state_holder["current"]]
            working_profiles[new_name] = {
                "ssh_user": base.get("ssh_user", AGENT_USER),
                "ssh_password": base.get("ssh_password", ""),
                "ssh_port": base.get("ssh_port", 22),
                "computers": [],
            }
            load_profile_to_form(new_name)

        def rename_profile():
            if not stash_current_form():
                return
            old_name = state_holder["current"]
            new_name = simpledialog.askstring(
                "Переименовать профиль", "Новое название:", initialvalue=old_name, parent=win
            )
            if not new_name or not new_name.strip() or new_name.strip() == old_name:
                return
            new_name = new_name.strip()
            if new_name in working_profiles:
                messagebox.showwarning("Уже существует", f"Профиль «{new_name}» уже есть.", parent=win)
                return
            rebuilt = {(new_name if k == old_name else k): v for k, v in working_profiles.items()}
            working_profiles.clear()
            working_profiles.update(rebuilt)
            load_profile_to_form(new_name)

        def delete_profile():
            if len(working_profiles) <= 1:
                messagebox.showinfo("Нельзя удалить", "Должен остаться хотя бы один профиль.", parent=win)
                return
            p_name = state_holder["current"]
            if not messagebox.askyesno("Удалить профиль", f"Удалить профиль «{p_name}»?", parent=win):
                return
            del working_profiles[p_name]
            load_profile_to_form(next(iter(working_profiles.keys())))

        prof_combo.bind("<<ComboboxSelected>>", on_prof_switch)
        ttk.Button(prof_box, text="Новый", command=create_profile).pack(side="left", padx=(0, 4))
        ttk.Button(prof_box, text="Переим.", command=rename_profile).pack(side="left", padx=(0, 4))
        ttk.Button(prof_box, text="Удалить", command=delete_profile).pack(side="left")

        def on_select(_event=None):
            sel = tree.selection()
            if len(sel) == 1:
                vals = tree.item(sel[0], "values")
                name_var.set(vals[1])
                ip_var.set(vals[2])

        tree.bind("<<TreeviewSelect>>", on_select)

        def add_row():
            ip = ip_var.get().strip()
            if not ip:
                messagebox.showwarning("Нет адреса", "Введите IP или адрес компьютера.", parent=win)
                return
            next_num = len(tree.get_children()) + 1
            name = name_var.get().strip() or f"ПК-{next_num}"
            tree.insert("", tk.END, values=(next_num, name, ip))
            name_var.set("")
            ip_var.set("")
            name_entry.focus_set()

        def update_row():
            sel = tree.selection()
            if len(sel) != 1:
                messagebox.showinfo("Выберите строку", "Выберите один компьютер в таблице.", parent=win)
                return
            ip = ip_var.get().strip()
            if not ip:
                messagebox.showwarning("Нет адреса", "Адрес не может быть пустым.", parent=win)
                return
            cur_num = tree.item(sel[0], "values")[0]
            name = name_var.get().strip() or f"ПК-{cur_num}"
            tree.item(sel[0], values=(cur_num, name, ip))

        def delete_rows():
            sel = tree.selection()
            if not sel:
                return
            for item_id in sel:
                row_hostnames.pop(item_id, None)
                tree.delete(item_id)
            renumber_rows()
            name_var.set("")
            ip_var.set("")

        def add_range_dialog():
            dlg = tk.Toplevel(win)
            dlg.title("Добавить диапазон ПК")
            dlg.transient(win)
            dlg.grab_set()

            df = ttk.Frame(dlg, padding=12)
            df.pack(fill="both", expand=True)
            ttk.Label(df, text="Префикс имени (например, ПК-):").pack(anchor="w")
            pref_var = tk.StringVar(value="ПК-")
            ttk.Entry(df, textvariable=pref_var).pack(fill="x", pady=(2, 8))
            ttk.Label(df, text="Диапазон IP (192.168.2.101-130 или 192.168.2.0/24):").pack(anchor="w")
            rng_var = tk.StringVar(value="192.168.2.101-130")
            ttk.Entry(df, textvariable=rng_var).pack(fill="x", pady=(2, 12))

            def apply_range():
                ips = parse_ips(rng_var.get())
                if not ips:
                    messagebox.showwarning("Ошибка", "Укажите корректный диапазон IP.", parent=dlg)
                    return
                existing = {tree.item(i, "values")[2] for i in tree.get_children()}
                prefix = pref_var.get()
                for ip in ips:
                    if ip in existing:
                        continue
                    num = len(tree.get_children()) + 1
                    tree.insert("", tk.END, values=(num, f"{prefix}{num}", ip))
                    existing.add(ip)
                dlg.destroy()

            ttk.Button(df, text="Добавить в таблицу", command=apply_range).pack(fill="x")
            fit_and_center_window(dlg, min_w=420, min_h=190, resizable=(True, False))

        def open_discovery():
            try:
                p = int(port_var.get().strip())
            except ValueError:
                p = 22
            existing = {str(tree.item(i, "values")[2]).strip() for i in tree.get_children()}

            def on_found(new_comps: List[Dict[str, str]], switch_to_agent: bool):
                cur_ips = {str(tree.item(i, "values")[2]).strip() for i in tree.get_children()}
                for c in new_comps:
                    if c["ip"] in cur_ips:
                        continue
                    num = len(tree.get_children()) + 1
                    iid = tree.insert("", tk.END, values=(num, c["name"], c["ip"]))
                    if c.get("hostname"):
                        row_hostnames[iid] = c["hostname"]
                    cur_ips.add(c["ip"])
                if switch_to_agent and user_var.get().strip() != AGENT_USER:
                    user_var.set(AGENT_USER)
                    pass_var.set("")

            self._open_discovery_dialog(
                win, user_var.get().strip() or AGENT_USER, pass_var.get(), p, existing, on_found
            )

        ip_entry.bind("<Return>", lambda _: add_row())

        row_btns = ttk.Frame(frame)
        row_btns.pack(fill="x", pady=(0, 10))
        ttk.Button(row_btns, text="Добавить", command=add_row).pack(side="left", padx=(0, 4))
        ttk.Button(row_btns, text="Изменить", command=update_row).pack(side="left", padx=(0, 4))
        ttk.Button(row_btns, text="Удалить", command=delete_rows).pack(side="left", padx=(0, 4))
        ttk.Button(row_btns, text="Найти ПК в классе...", command=open_discovery).pack(side="right")
        ttk.Button(row_btns, text="Диапазон...", command=add_range_dialog).pack(side="right", padx=(0, 5))

        check_updates_var = tk.BooleanVar(value=bool(self.cfg.get("check_updates", True)))
        ttk.Checkbutton(
            frame,
            text="Проверять новые версии на GitHub при запуске",
            variable=check_updates_var,
        ).pack(anchor="w", pady=(6, 4))

        def save_and_close():
            if not stash_current_form():
                return
            self.cfg["profiles"] = working_profiles
            self.cfg["active_profile"] = state_holder["current"]
            self.cfg["check_updates"] = bool(check_updates_var.get())
            save_config(self.cfg)
            LOG.info("Сохранены настройки (активный профиль: %s)", self.cfg["active_profile"])
            self._refresh_ui_state()
            win.destroy()

        ttk.Button(frame, text="Сохранить настройки", command=save_and_close).pack(fill="x")
        load_profile_to_form(current_prof_name)


def launch_gui() -> int:
    priv = PrivilegeManager()
    app = ClassFilterApp(priv)

    if not priv.is_authenticated:
        auth_dlg = SuperuserAuthDialog(app, priv)
        app.wait_window(auth_dlg)
        if not auth_dlg.authenticated:
            app.destroy()
            return 0

    current_role = read_local_role()
    role_dlg = RoleSelectDialog(app, current_role)
    app.wait_window(role_dlg)
    chosen_role = role_dlg.selected_role

    if not chosen_role:
        app.destroy()
        return 0

    app.start_with_role(chosen_role)
    app.mainloop()
    return 0


if __name__ == "__main__":
    if "--agent" in sys.argv[1:]:
        sys.exit(run_agent_cli(sys.argv[1:]))
    sys.exit(launch_gui())
