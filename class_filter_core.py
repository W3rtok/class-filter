# -*- coding: utf-8 -*-
"""Чистое ядро class-filter: конфиг, валидация, политики и нативный OpenSSH.

Модуль не импортирует tkinter, fcntl, termios, pty или pwd и потому
проверяется юнит-тестами на любой ОС без системных заглушек.
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

LOG = logging.getLogger("class_filter")



APP_VERSION = "2.0.4"

UPDATE_CHECK_URL = "https://api.github.com/repos/W3rtok/class-filter/releases/latest"


AGENT_USER = "classfilter"

AGENT_HOME = "/var/lib/class-filter-student"

AGENT_BINARY = "/usr/sbin/class-filter-apply"

SSH_WRAPPER_BINARY = "/usr/sbin/class-filter-ssh-wrap"

RESTRICTED_KEY_OPTS = (
    f'command="{SSH_WRAPPER_BINARY}",no-pty,no-agent-forwarding,'
    "no-port-forwarding,no-X11-forwarding,no-user-rc"
)

SSH_DEPLOY_KEY_CMD = (
    'bash -c \'set -e; '
    'CF_KEY=$(echo "$1" | base64 -d); '
    'printf "%s\\n" "$CF_KEY" | ssh-keygen -l -f - >/dev/null 2>&1; '
    'read -r CF_TYPE CF_BLOB _ <<< "$CF_KEY"; '
    'case "$CF_TYPE" in ssh-*|ecdsa-sha2-*|sk-*) ;; *) echo "Некорректный тип ключа" >&2; exit 1 ;; esac; '
    'CF_MAT="$CF_TYPE $CF_BLOB"; '
    'CF_OPTS=""; '
    '[ -x /usr/sbin/class-filter-ssh-wrap ] && CF_OPTS="command=\\"'
    + SSH_WRAPPER_BINARY
    + '\\",no-pty,no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc "; '
    'mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"; '
    'touch "$HOME/.ssh/authorized_keys"; chmod 600 "$HOME/.ssh/authorized_keys"; '
    'grep -qF "$CF_MAT" "$HOME/.ssh/authorized_keys" || '
    'printf "%s%s\\n" "$CF_OPTS" "$CF_KEY" >> "$HOME/.ssh/authorized_keys"\' _ '
)

AGENT_SUDOERS = "/etc/sudoers.d/class-filter-student"

ROLE_FILE = "/etc/class-filter/role.json"

DEFAULT_BUNDLED_KEY = "/usr/share/class-filter/default_teacher_key.pub"


SAFE_PATH_EXPORT = 'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"'


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)


SSH_PUBKEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]+(?:\s+.*)?$"
)


CHROMIUM_POLICY_DIRS = [
    "/etc/chromium/policies/managed",
    "/etc/chromium-browser/policies/managed",
    "/etc/chromium-gost/policies/managed",
    "/etc/opt/chrome/policies/managed",
    "/etc/opt/yandex/browser/policies/managed",
]


BROWSER_CANDIDATES = [
    "yandex-browser",
    "yandex-browser-stable",
    "yandex-browser-corporate",
    "yandex-browser-beta",
    "chromium-browser-stable",
    "chromium-browser",
    "chromium",
    "chromium-gost",
    "google-chrome",
    "google-chrome-stable",
    "firefox",
]


SESSION_PROCS = [
    "plasmashell",
    "kwin_x11",
    "kwin_wayland",
    "startplasma-x11",
    "startplasma-wayland",
    "gnome-shell",
    "xfce4-session",
    "mate-session",
    "lxqt-session",
    "yandex_browser",
    "chromium",
    "chromium-browser",
    "firefox",
]


XML_ALLOWED_TAGS = {"url", "site", "domain", "link", "host", "website", "item", "entry"}

XML_ALLOWED_ATTRS = {"url", "href", "link", "domain", "site", "value", "host"}



def is_ip_address(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False



def to_punycode(domain: str) -> str:
    try:
        return domain.encode("idna").decode("ascii")
    except Exception:
        return domain



def is_valid_domain(domain: str) -> bool:
    if not domain:
        return False
    if is_ip_address(domain):
        return True
    puny = to_punycode(domain).lower().strip(".")
    return bool(DOMAIN_RE.match(puny))



def normalize_url(url_text: str) -> str:
    text = url_text.strip()
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    p = urlparse(text)
    if not p.path and not p.query:
        text += "/"
    return text



def extract_domain(url_text: str) -> str:
    text = normalize_url(url_text)
    if not text:
        return ""
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host



def validate_agent_url(url_text: str) -> Optional[str]:
    """Проверяет URL, который учитель открывает на ПК учеников."""
    if not isinstance(url_text, str):
        return None
    text = url_text.strip()
    if not text or len(text) > 2048:
        return None
    if any(ord(ch) < 32 or ch.isspace() for ch in text):
        return None
    try:
        parsed = urlparse(text)
        _ = parsed.port  # выбрасывает ValueError при некорректном порте
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return None
    # Локальные адреса на ПК ученика бессмысленны и могут использоваться для обхода политики
    if host == "localhost" or host.endswith(".localhost"):
        return None
    try:
        if ipaddress.ip_address(host).is_loopback:
            return None
    except ValueError:
        pass
    if not is_valid_domain(to_punycode(host)):
        return None
    return text



def extract_valid_ssh_keys(raw_text: str) -> List[str]:
    keys: List[str] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if line and SSH_PUBKEY_RE.match(line) and line not in keys:
            keys.append(line)
    return keys



def ssh_key_fingerprint(pub_line: str) -> str:
    """Вычисляет стандартный отпечаток SHA256 публичного SSH-ключа без внешних утилит."""
    parts = pub_line.strip().split()
    if len(parts) < 2:
        return ""
    try:
        raw = base64.b64decode(parts[1])
        digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        return f"SHA256:{digest}"
    except Exception:
        return ""



def short_fingerprint(fp: str) -> str:
    if not fp:
        return ""
    return fp[-10:] if len(fp) > 14 else fp



def _run_capture(cmd: List[str], timeout: float = 5.0) -> str:
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout or ""
    except Exception:
        return ""



def _agent_atomic_write_if_changed(target_path: str, content: str, mode: int = 0o644) -> bool:
    parent = os.path.dirname(target_path)
    os.makedirs(parent, exist_ok=True)
    new_bytes = content.encode("utf-8")

    try:
        with open(target_path, "rb") as f:
            if f.read() == new_bytes:
                try:
                    os.chmod(target_path, mode)
                except OSError:
                    pass
                return False
    except OSError:
        pass

    tmp_dir = os.path.dirname(parent) if os.path.basename(parent) == "managed" else parent
    os.makedirs(tmp_dir, exist_ok=True)
    tmp_path = os.path.join(tmp_dir, f".class_filter_tmp_{os.getpid()}.json")
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(new_bytes)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target_path)
        return True
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass



def agent_write_browser_policies(domains: List[str], enabled: bool) -> bool:
    unique_domains: List[str] = []
    for raw in domains:
        if not isinstance(raw, str):
            continue
        dom = to_punycode(raw.strip().lower().strip("."))
        if dom.startswith("www."):
            dom = dom[4:]
        if is_valid_domain(dom) and dom not in unique_domains:
            unique_domains.append(dom)

    if enabled:
        chromium_policy = {
            "URLBlocklist": ["*"],
            "URLAllowlist": ["localhost", "127.0.0.1"] + unique_domains,
        }
        ff_exceptions = ["*://localhost/*", "*://127.0.0.1/*"]
        for dom in unique_domains:
            ff_exceptions.append(f"*://{dom}/*")
            if not is_ip_address(dom):
                ff_exceptions.append(f"*://*.{dom}/*")
        firefox_policy = {
            "policies": {
                "WebsiteFilter": {
                    "Block": ["<all_urls>"],
                    "Exceptions": ff_exceptions,
                }
            }
        }
    else:
        chromium_policy = {"URLBlocklist": [], "URLAllowlist": []}
        firefox_policy = {"policies": {}}

    chr_json = json.dumps(chromium_policy, indent=2) + "\n"
    ff_json = json.dumps(firefox_policy, indent=2) + "\n"

    changed = False
    for d in CHROMIUM_POLICY_DIRS:
        if _agent_atomic_write_if_changed(os.path.join(d, "class_whitelist.json"), chr_json, 0o644):
            changed = True

    if os.path.isdir("/var/snap/chromium/current"):
        snap_path = "/var/snap/chromium/current/policies/managed/class_whitelist.json"
        if _agent_atomic_write_if_changed(snap_path, chr_json, 0o644):
            changed = True

    if _agent_atomic_write_if_changed("/etc/firefox/policies/policies.json", ff_json, 0o644):
        changed = True

    for ff_base in ("/usr/lib64/firefox", "/usr/lib/firefox"):
        if os.path.isdir(ff_base):
            dist_path = os.path.join(ff_base, "distribution", "policies.json")
            if _agent_atomic_write_if_changed(dist_path, ff_json, 0o644):
                changed = True

    return changed



def build_ssh_wrapper_script() -> str:
    """Ограниченный диспетчер команд для ключа учителя в authorized_keys.

    Разрешает только: опрос статуса, применение политик и установку ключа учителя.
    Любой интерактивный shell, sudo и произвольные команды отклоняются.
    """
    probe = f"if [ -x {AGENT_BINARY} ]; then {AGENT_BINARY} --status; else hostname; fi"
    apply_cmd = f"sudo -n {AGENT_BINARY} --apply"
    return f"""#!/bin/bash
# Установлен class-filter: единственная команда, разрешённая ключу учителя.
set -e
CMD="${{SSH_ORIGINAL_COMMAND:-}}"
EXPECTED_PROBE={shlex.quote(probe)}
EXPECTED_APPLY={shlex.quote(apply_cmd)}
EXPECTED_DEPLOY={shlex.quote(SSH_DEPLOY_KEY_CMD)}

case "$CMD" in
  "$EXPECTED_PROBE"|"{AGENT_BINARY} --status"|"hostname")
    exec sh -c "$CMD"
    ;;
  "$EXPECTED_APPLY"|"{AGENT_BINARY} --apply")
    exec sudo -n {AGENT_BINARY} --apply
    ;;
  "$EXPECTED_DEPLOY"*)
    ARG="${{CMD:${{#EXPECTED_DEPLOY}}}}"
    case "$ARG" in
      ''|*[!A-Za-z0-9+/=]*)
        echo "Отклонено: некорректный аргумент ключа" >&2
        exit 1
        ;;
    esac
    exec sh -c "$CMD"
    ;;
  *)
    echo "Отклонено: команда не разрешена политикой class-filter" >&2
    exit 1
    ;;
esac
"""



def build_deps_install_script(
    need_tkinter: bool = False,
    need_ssh_client: bool = False,
    need_openssh_server: bool = False,
) -> str:
    lines = [
        "set -e",
        SAFE_PATH_EXPORT,
        'PKG_MGR=""',
        "if command -v dnf >/dev/null 2>&1; then PKG_MGR=dnf",
        "elif command -v apt-get >/dev/null 2>&1; then PKG_MGR=apt",
        "elif command -v urpmi >/dev/null 2>&1; then PKG_MGR=urpmi",
        "fi",
        '[ "$PKG_MGR" = "apt" ] && DEBIAN_FRONTEND=noninteractive apt-get update -qq || true',
    ]

    if need_tkinter:
        lines.extend(
            [
                'if ! /usr/bin/python3 -c "import tkinter" >/dev/null 2>&1; then',
                '  if [ "$PKG_MGR" = "dnf" ]; then',
                "    for pkg in tkinter3 python3-tkinter python3-tk; do",
                '      dnf install -y "$pkg" >/dev/null 2>&1 || true',
                '      /usr/bin/python3 -c "import tkinter" >/dev/null 2>&1 && break',
                "    done",
                '  elif [ "$PKG_MGR" = "apt" ]; then',
                "    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-tk >/dev/null 2>&1 || true",
                '  elif [ "$PKG_MGR" = "urpmi" ]; then',
                "    for pkg in tkinter3 python3-tkinter; do",
                '      urpmi --auto "$pkg" >/dev/null 2>&1 || true',
                '      /usr/bin/python3 -c "import tkinter" >/dev/null 2>&1 && break',
                "    done",
                "  fi",
                '  if ! /usr/bin/python3 -c "import tkinter" >/dev/null 2>&1; then',
                '    echo "Не удалось установить tkinter. Проверьте подключение к интернету." >&2',
                "    exit 1",
                "  fi",
                "fi",
            ]
        )

    if need_ssh_client:
        lines.extend(
            [
                "if ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then",
                '  [ "$PKG_MGR" = "dnf" ] && dnf install -y openssh-clients >/dev/null 2>&1 || true',
                '  [ "$PKG_MGR" = "apt" ] && DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-client >/dev/null 2>&1 || true',
                '  [ "$PKG_MGR" = "urpmi" ] && urpmi --auto openssh-clients >/dev/null 2>&1 || true',
                "  if ! command -v ssh >/dev/null 2>&1; then",
                '    echo "Не удалось установить openssh-clients (ssh)." >&2',
                "    exit 1",
                "  fi",
                "fi",
            ]
        )

    if need_openssh_server:
        lines.extend(
            [
                "if [ ! -f /etc/ssh/sshd_config ] || ! command -v sshd >/dev/null 2>&1; then",
                '  [ "$PKG_MGR" = "dnf" ] && dnf install -y openssh-server >/dev/null 2>&1 || true',
                '  [ "$PKG_MGR" = "apt" ] && DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server >/dev/null 2>&1 || true',
                '  [ "$PKG_MGR" = "urpmi" ] && urpmi --auto openssh-server >/dev/null 2>&1 || true',
                "  if [ ! -f /etc/ssh/sshd_config ]; then",
                '    echo "Не удалось установить openssh-server." >&2',
                "    exit 1",
                "  fi",
                "fi",
            ]
        )

    lines.append('echo "OK"')
    return "\n".join(lines)



def _resolve_user_home() -> str:
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    geteuid = getattr(os, "geteuid", lambda: 1000)
    if geteuid() == 0 and sudo_user and sudo_user != "root":
        try:
            import pwd
            return pwd.getpwnam(sudo_user).pw_dir
        except (ImportError, KeyError, OSError):
            pass
    return os.path.expanduser("~")



USER_HOME = _resolve_user_home()

CONFIG_FILE = os.path.join(USER_HOME, ".config", "class_filter_config.json")

TEACHER_KEY_DIR = os.path.join(USER_HOME, ".config", "class-filter")

TEACHER_KEY_FILE = os.path.join(TEACHER_KEY_DIR, "id_ed25519")

TEACHER_PUB_FILE = TEACHER_KEY_FILE + ".pub"

KNOWN_HOSTS_FILE = os.path.join(TEACHER_KEY_DIR, "known_hosts")

SSH_USER_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")

HOST_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}$")

LOG_DIR = os.path.join(USER_HOME, ".local", "share", "class-filter")

LOG_FILE = os.path.join(LOG_DIR, "class-filter.log")


DEFAULT_PROFILE_NAME = "Основной кабинет"

DEFAULT_PROFILE = {
    "ssh_user": AGENT_USER,
    "ssh_password": "",
    "ssh_port": 22,
    "computers": [],
}

DEFAULT_CONFIG = {
    "active_profile": DEFAULT_PROFILE_NAME,
    "profiles": {
        DEFAULT_PROFILE_NAME: {
            "ssh_user": AGENT_USER,
            "ssh_password": "",
            "ssh_port": 22,
            "computers": [],
        }
    },
    "whitelist": [],
    "enabled": True,
    "check_updates": True,
}


TIMER_MODE_LOCK_THEN_OPEN = "Белый список → потом открыть"

TIMER_MODE_OPEN_THEN_LOCK = "Свободный → потом ограничить"



def setup_logger() -> logging.Logger:
    logger = LOG
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
        try:
            os.chmod(LOG_DIR, 0o700)
        except OSError:
            pass
        handler = RotatingFileHandler(
            LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        try:
            os.chmod(LOG_FILE, 0o600)
        except OSError:
            pass
        user = getpass.getuser()
        formatter = logging.Formatter(
            f"%(asctime)s [%(levelname)s] [{user}] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    except OSError:
        logger.addHandler(logging.NullHandler())
    return logger



def read_local_role() -> str:
    if os.path.isfile(ROLE_FILE):
        try:
            with open(ROLE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            role = str(data.get("role", "")).strip().lower()
            if role in ("teacher", "student"):
                return role
        except Exception:
            pass
    if os.path.exists(AGENT_SUDOERS):
        return "student"
    return ""



def get_local_ipv4_addresses() -> List[str]:
    ips: List[str] = []
    ip_bin = shutil.which("ip")
    if ip_bin:
        out = _run_capture([ip_bin, "-4", "-o", "addr", "show", "scope", "global"], timeout=3.0)
        for line in out.splitlines():
            m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", line)
            if m and m.group(1) not in ips:
                ips.append(m.group(1))
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                ips.append(s.getsockname()[0])
            finally:
                s.close()
        except OSError:
            pass
    return ips



def read_bundled_public_keys() -> List[str]:
    candidates = [
        DEFAULT_BUNDLED_KEY,
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "teacher_key.pub"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    keys = extract_valid_ssh_keys(f.read())
                if keys:
                    return keys
            except OSError:
                pass
    return []



def build_local_student_setup_script(
    pub_keys: List[str],
    replace_keys: bool = False,
    pairing_password: Optional[str] = None,
    disable_password_auth: bool = False,
) -> str:
    """Полная автономная настройка ПК ученика:
    - Гарантированно отключает UseDNS и GSSAPI на самом верху /etc/ssh/sshd_config (без 30с задержек!).
    - Создаёт скрытого системного пользователя classfilter и строгий sudoers.
    - Включает avahi-daemon (для <hostname>.local при смене IP по DHCP) и открывает порты SSH/mDNS.
    """
    if pairing_password and ("\n" in pairing_password or "\r" in pairing_password):
        raise ValueError("Пароль привязки не должен содержать переводы строк")
    pub_keys = extract_valid_ssh_keys("\n".join(pub_keys))
    script_self = os.path.abspath(__file__)
    keys_b64 = base64.b64encode(
        ("\n".join(pub_keys) + ("\n" if pub_keys else "")).encode("utf-8")
    ).decode("ascii")
    wrapper_b64 = base64.b64encode(build_ssh_wrapper_script().encode("utf-8")).decode("ascii")
    pw_mode = "keep"
    pw_b64 = ""
    if pairing_password:
        pw_mode = "set"
        pw_b64 = base64.b64encode(f"{AGENT_USER}:{pairing_password}\n".encode("utf-8")).decode("ascii")
    elif disable_password_auth:
        pw_mode = "lock"

    role_json = json.dumps(
        {
            "role": "student",
            "version": APP_VERSION,
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        ensure_ascii=False,
        indent=2,
    )
    role_b64 = base64.b64encode(role_json.encode("utf-8")).decode("ascii")

    return f"""set -e

# Резервная копия конфигов до изменений + откат при любом сбое ниже
CF_BACKUP_DIR="/var/lib/class-filter/backup-$(date +%Y%m%d-%H%M%S)"
CF_BACKUP_OK=0
CF_PROTECTED="/etc/ssh/sshd_config /etc/sudoers.d/class-filter-student /var/lib/class-filter-student/.ssh/authorized_keys /etc/class-filter/role.json"
cf_backup() {{
  mkdir -p "$CF_BACKUP_DIR"
  chmod 700 "$CF_BACKUP_DIR"
  for f in $CF_PROTECTED; do
    if [ -f "$f" ]; then
      rel="${{f#/}}"
      mkdir -p "$CF_BACKUP_DIR/$(dirname "$rel")"
      cp -p "$f" "$CF_BACKUP_DIR/$rel"
    fi
  done
  CF_BACKUP_OK=1
}}
cf_restore() {{
  if [ "$CF_BACKUP_OK" -eq 1 ] && [ -d "$CF_BACKUP_DIR" ]; then
    echo "Ошибка настройки: выполняется откат из $CF_BACKUP_DIR" >&2
    for f in $CF_PROTECTED; do
      rel="${{f#/}}"
      if [ -f "$CF_BACKUP_DIR/$rel" ]; then
        cp -p "$CF_BACKUP_DIR/$rel" "$f"
      else
        rm -f "$f"
      fi
    done
    if command -v sshd >/dev/null 2>&1; then
      sshd -t >/dev/null 2>&1 && systemctl restart sshd >/dev/null 2>&1 || true
    fi
  fi
}}
trap 'rc=$?; trap - EXIT; if [ "$rc" -ne 0 ]; then cf_restore; fi; exit "$rc"' EXIT
cf_backup

# 1. Гарантируем наличие root-обёртки /usr/sbin/class-filter-apply
if [ ! -x /usr/sbin/class-filter-apply ]; then
  mkdir -p /usr/share/class-filter
  if [ ! -f /usr/share/class-filter/class_filter.py ] && [ -f {shlex.quote(script_self)} ]; then
    install -m 644 -o root -g root {shlex.quote(script_self)} /usr/share/class-filter/class_filter.py
    CORE_SRC="$(dirname {shlex.quote(script_self)})/class_filter_core.py"
    if [ -f "$CORE_SRC" ]; then
      install -m 644 -o root -g root "$CORE_SRC" /usr/share/class-filter/class_filter_core.py
    fi
  fi
  cat << 'WRAP' > /usr/sbin/class-filter-apply
#!/bin/sh
exec /usr/bin/python3 /usr/share/class-filter/class_filter.py --agent "$@"
WRAP
  chown root:root /usr/sbin/class-filter-apply
  chmod 755 /usr/sbin/class-filter-apply
fi

# 2. Создаём скрытого системного пользователя classfilter (UID < 1000 — не виден в SDDM)
if ! id classfilter >/dev/null 2>&1; then
  useradd -r -m -d /var/lib/class-filter-student -s /bin/bash -c "Class Filter Agent" classfilter
fi

PW_MODE={shlex.quote(pw_mode)}
if [ "$PW_MODE" = "set" ]; then
  echo {shlex.quote(pw_b64)} | base64 -d | chpasswd
  PASS_AUTH="yes"
elif [ "$PW_MODE" = "lock" ]; then
  usermod -p '*' classfilter >/dev/null 2>&1 || true
  PASS_AUTH="no"
else
  SH_HASH=$(awk -F: '$1=="classfilter"{{print $2}}' /etc/shadow 2>/dev/null || true)
  if [ -z "$SH_HASH" ] || [ "$SH_HASH" = "!" ] || [ "$SH_HASH" = "!!" ]; then
    usermod -p '*' classfilter >/dev/null 2>&1 || true
  fi
  PASS_AUTH="no"
  if command -v sshd >/dev/null 2>&1; then
    CUR_PA=$(sshd -T -C user=classfilter,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1=="passwordauthentication"{{print $2; exit}}')
    [ "$CUR_PA" = "yes" ] && PASS_AUTH="yes"
  fi
fi

# 3. Устанавливаем ограниченную обёртку SSH и публичные ключи учителя
HOME_DIR="/var/lib/class-filter-student"
mkdir -p "$HOME_DIR/.ssh"
AUTH_FILE="$HOME_DIR/.ssh/authorized_keys"
AUTH_NEW=$(mktemp /etc/ssh/.cf_authorized_keys.XXXXXX)
chmod 600 "$AUTH_NEW"

cf_key_mat() {{ awk '{{for(i=1;i<=NF;i++) if($i ~ /^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-)/){{print $i" "$(i+1); exit}}}}'; }}

if [ "{1 if replace_keys else 0}" != "1" ] && [ -f "$AUTH_FILE" ]; then
  awk -v opts={shlex.quote(RESTRICTED_KEY_OPTS)} '
    /^#/ || NF==0 {{ print; next }}
    {{
      m=""
      for(i=1;i<=NF;i++) if($i ~ /^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-)/) {{ m=$i" "$(i+1); break }}
      if (m=="") {{ print; next }}
      if ($0 ~ /^command=".*class-filter-ssh-wrap"/) print
      else print opts " " m
    }}
  ' "$AUTH_FILE" >> "$AUTH_NEW"
fi

NEW_KEYS=$(echo {shlex.quote(keys_b64)} | base64 -d)
if [ -n "$NEW_KEYS" ]; then
  printf '%s\\n' "$NEW_KEYS" | while IFS= read -r k || [ -n "$k" ]; do
    [ -n "$k" ] || continue
    km=$(printf '%s\\n' "$k" | cf_key_mat)
    [ -n "$km" ] || continue
    grep -qxF {shlex.quote(RESTRICTED_KEY_OPTS + " $km")} "$AUTH_NEW" 2>/dev/null || \\
      printf '%s %s\\n' {shlex.quote(RESTRICTED_KEY_OPTS)} "$km" >> "$AUTH_NEW"
  done
fi
mv -f "$AUTH_NEW" "$AUTH_FILE"

echo {shlex.quote(wrapper_b64)} | base64 -d > {SSH_WRAPPER_BINARY}
chown root:root {SSH_WRAPPER_BINARY}
chmod 755 {SSH_WRAPPER_BINARY}

chown -R classfilter:classfilter "$HOME_DIR"
chmod 700 "$HOME_DIR" "$HOME_DIR/.ssh"
chmod 600 "$AUTH_FILE"
command -v restorecon >/dev/null 2>&1 && restorecon -RF "$HOME_DIR" >/dev/null 2>&1 || true

# 4. Строгий sudoers только для конкретной команды агента политик
mkdir -p /etc/sudoers.d
SUDOERS_TMP=$(mktemp /etc/sudoers.d/.class-filter-student.XXXXXX)
cat << 'SUD' > "$SUDOERS_TMP"
Defaults:classfilter !requiretty
classfilter ALL=(root) NOPASSWD: {AGENT_BINARY} --apply
SUD
chown root:root "$SUDOERS_TMP"
chmod 440 "$SUDOERS_TMP"
if ! command -v visudo >/dev/null 2>&1 || ! visudo -cf "$SUDOERS_TMP" >/dev/null 2>&1; then
  rm -f "$SUDOERS_TMP"
  echo "Ошибка проверки sudoers (visudo)" >&2
  exit 1
fi
mv -f "$SUDOERS_TMP" {AGENT_SUDOERS}

# 5. Гарантируем установку OpenSSH-сервера
SSHD_CONF="/etc/ssh/sshd_config"
if [ ! -f "$SSHD_CONF" ] || ! command -v sshd >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then
    dnf install -y openssh-server >/dev/null 2>&1 || true
  elif command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server >/dev/null 2>&1 || true
  elif command -v urpmi >/dev/null 2>&1; then
    urpmi --auto openssh-server >/dev/null 2>&1 || true
  fi
fi

if [ ! -f "$SSHD_CONF" ]; then
  echo "Ошибка: openssh-server не установлен (/etc/ssh/sshd_config не найден)." >&2
  exit 1
fi

# 6. Настраиваем /etc/ssh/sshd_config напрямую:
#    - Глобальный блок (UseDNS no + GSSAPIAuthentication no) в САМОЕ НАЧАЛО файла (выше всех Match!)
#    - Блок Match User classfilter в САМЫЙ КОНЕЦ файла
#    Убираем старые drop-in файлы от v1.x, чтобы не было конфликтов.
rm -f /etc/ssh/sshd_config.d/89-class-filter-fast.conf /etc/ssh/sshd_config.d/90-class-filter.conf 2>/dev/null || true
[ ! -f /etc/ssh/sshd_config.class-filter.bak ] && cp -p "$SSHD_CONF" /etc/ssh/sshd_config.class-filter.bak

CLEAN_SSHD=$(mktemp)
awk '
  /^# BEGIN class-filter-global$/ {{ skip=1; next }}
  /^# END class-filter-global$/ {{ skip=0; next }}
  /^# BEGIN class-filter-student$/ {{ skip=1; next }}
  /^# END class-filter-student$/ {{ skip=0; next }}
  !skip {{ print }}
' "$SSHD_CONF" > "$CLEAN_SSHD"

SSHD_NEW=$(mktemp /etc/ssh/.class-filter.sshd.XXXXXX)
chmod 644 "$SSHD_NEW"
cat << 'GLOB' > "$SSHD_NEW"
# BEGIN class-filter-global
UseDNS no
GSSAPIAuthentication no
# END class-filter-global
GLOB
cat "$CLEAN_SSHD" >> "$SSHD_NEW"
cat << MATCH_BLK >> "$SSHD_NEW"

# BEGIN class-filter-student
Match User classfilter
    PubkeyAuthentication yes
    AuthorizedKeysFile .ssh/authorized_keys
    PasswordAuthentication $PASS_AUTH
    AllowTcpForwarding no
    X11Forwarding no
# END class-filter-student
MATCH_BLK

write_min_sshd() {{
  cat << 'GLOB2' > "$SSHD_NEW"
# BEGIN class-filter-global
UseDNS no
GSSAPIAuthentication no
# END class-filter-global
GLOB2
  cat "$CLEAN_SSHD" >> "$SSHD_NEW"
  cat << MATCH_BLK2 >> "$SSHD_NEW"

# BEGIN class-filter-student
Match User classfilter
    PubkeyAuthentication yes
    AuthorizedKeysFile .ssh/authorized_keys
    PasswordAuthentication $PASS_AUTH
    AllowTcpForwarding no
    X11Forwarding no
# END class-filter-student
MATCH_BLK2
}}

if command -v sshd >/dev/null 2>&1; then
  if ! sshd -t -f "$SSHD_NEW" >/dev/null 2>&1; then
    write_min_sshd
    if ! sshd -t -f "$SSHD_NEW" >/dev/null 2>&1; then
      rm -f "$CLEAN_SSHD" "$SSHD_NEW"
      echo "Ошибка проверки конфигурации sshd -t" >&2
      exit 1
    fi
  fi
else
  write_min_sshd
fi
# Атомарная замена в том же каталоге (/etc/ssh), чтобы не повредить sshd_config при сбое
mv -f "$SSHD_NEW" "$SSHD_CONF"
rm -f "$CLEAN_SSHD"

# 7. Хост-ключи, перезапуск sshd, запуск avahi-daemon (для .local) и брандмауэр
if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
  ssh-keygen -A >/dev/null 2>&1 || true
fi

if command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q '^sshd\\.service'; then
    systemctl enable sshd >/dev/null 2>&1 || true
    systemctl restart sshd
  elif systemctl list-unit-files 2>/dev/null | grep -q '^ssh\\.service'; then
    systemctl enable ssh >/dev/null 2>&1 || true
    systemctl restart ssh
  fi
  if systemctl list-unit-files 2>/dev/null | grep -q '^avahi-daemon\\.service'; then
    systemctl enable --now avahi-daemon >/dev/null 2>&1 || true
  fi
fi

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-service=mdns >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 5353/udp >/dev/null 2>&1 || true
fi

# 8. Сохраняем роль ПК
mkdir -p /etc/class-filter
echo {shlex.quote(role_b64)} | base64 -d > /etc/class-filter/role.json
chmod 644 /etc/class-filter/role.json
echo "OK"
"""



def build_local_teacher_mode_script(disable_student_agent: bool = True, unlock_browsers: bool = True) -> str:
    role_json = json.dumps(
        {
            "role": "teacher",
            "version": APP_VERSION,
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        ensure_ascii=False,
        indent=2,
    )
    role_b64 = base64.b64encode(role_json.encode("utf-8")).decode("ascii")
    script_self = os.path.abspath(__file__)

    lines = ["set -e"]
    if disable_student_agent:
        lines.append(
            """
rm -f /etc/sudoers.d/class-filter-student
rm -f /var/lib/class-filter-student/.ssh/authorized_keys
if id classfilter >/dev/null 2>&1; then
  usermod -p '*' classfilter >/dev/null 2>&1 || true
fi
rm -f /etc/ssh/sshd_config.d/89-class-filter-fast.conf /etc/ssh/sshd_config.d/90-class-filter.conf 2>/dev/null || true
SSHD_CONF="/etc/ssh/sshd_config"
if [ -f "$SSHD_CONF" ] && grep -Eq '^# BEGIN class-filter-(student|global)$' "$SSHD_CONF"; then
  TMP_SSHD=$(mktemp /etc/ssh/.class-filter.sshd.XXXXXX)
  chmod 644 "$TMP_SSHD"
  awk '
    /^# BEGIN class-filter-global$/ { skip=1; next }
    /^# END class-filter-global$/ { skip=0; next }
    /^# BEGIN class-filter-student$/ { skip=1; next }
    /^# END class-filter-student$/ { skip=0; next }
    !skip { print }
  ' "$SSHD_CONF" > "$TMP_SSHD"
  if ! command -v sshd >/dev/null 2>&1 || sshd -t -f "$TMP_SSHD" >/dev/null 2>&1; then
    mv -f "$TMP_SSHD" "$SSHD_CONF"
  else
    rm -f "$TMP_SSHD"
  fi
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl reload sshd >/dev/null 2>&1 || systemctl reload ssh >/dev/null 2>&1 || true
fi
"""
        )
    if unlock_browsers:
        lines.append(
            f"""
if [ -x /usr/sbin/class-filter-apply ]; then
  printf '{{"enabled": false, "domains": [], "open_urls": []}}\\n' | /usr/sbin/class-filter-apply --apply >/dev/null 2>&1 || true
elif [ -f {shlex.quote(script_self)} ]; then
  printf '{{"enabled": false, "domains": [], "open_urls": []}}\\n' | /usr/bin/python3 {shlex.quote(script_self)} --agent --apply >/dev/null 2>&1 || true
fi
"""
        )
    lines.append(
        f"""
mkdir -p /etc/class-filter
echo {shlex.quote(role_b64)} | base64 -d > /etc/class-filter/role.json
chmod 644 /etc/class-filter/role.json
echo "OK"
"""
    )
    return "\n".join(lines)



def build_local_unlock_browsers_script() -> str:
    script_self = os.path.abspath(__file__)
    return f"""set -e
if [ -x /usr/sbin/class-filter-apply ]; then
  printf '{{"enabled": false, "domains": [], "open_urls": []}}\\n' | /usr/sbin/class-filter-apply --apply
else
  printf '{{"enabled": false, "domains": [], "open_urls": []}}\\n' | /usr/bin/python3 {shlex.quote(script_self)} --agent --apply
fi
"""



def get_teacher_key_files() -> List[str]:
    keys: List[str] = []
    if os.path.isfile(TEACHER_KEY_FILE):
        try:
            os.chmod(TEACHER_KEY_FILE, 0o600)
        except OSError:
            pass
        keys.append(TEACHER_KEY_FILE)
    return keys



def read_teacher_public_key() -> Optional[str]:
    if not os.path.isfile(TEACHER_PUB_FILE):
        return None
    try:
        with open(TEACHER_PUB_FILE, "r", encoding="utf-8") as f:
            keys = extract_valid_ssh_keys(f.read())
        return "\n".join(keys) if keys else None
    except OSError:
        return None



def ensure_teacher_ssh_key(overwrite: bool = False) -> Tuple[str, str]:
    os.makedirs(TEACHER_KEY_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(TEACHER_KEY_DIR, 0o700)
    except OSError:
        pass

    if not overwrite and os.path.isfile(TEACHER_KEY_FILE) and os.path.isfile(TEACHER_PUB_FILE):
        pub = read_teacher_public_key()
        if pub:
            return TEACHER_KEY_FILE, pub

    if overwrite:
        # Генерируем новую пару во временные файлы и заменяем атомарно:
        # при сбое ssh-keygen старый рабочий ключ не теряется.
        fd_priv, tmp_priv = tempfile.mkstemp(prefix=".id_ed25519.", dir=TEACHER_KEY_DIR)
        os.close(fd_priv)
        os.chmod(tmp_priv, 0o600)
        os.unlink(tmp_priv)
        tmp_pub = tmp_priv + ".pub"

        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            raise RuntimeError("Не найдена утилита ssh-keygen (установите пакет openssh-clients).")

        try:
            res = subprocess.run(
                [
                    ssh_keygen,
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    f"class-filter-{socket.gethostname()}",
                    "-f",
                    tmp_priv,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if res.returncode != 0 or not os.path.isfile(tmp_pub):
                raise RuntimeError(res.stderr.strip() or "Ошибка ssh-keygen")
            os.chmod(tmp_priv, 0o600)
            os.chmod(tmp_pub, 0o644)
            os.replace(tmp_priv, TEACHER_KEY_FILE)
            os.replace(tmp_pub, TEACHER_PUB_FILE)
        finally:
            for p in (tmp_priv, tmp_pub):
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
    else:
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            raise RuntimeError("Не найдена утилита ssh-keygen (установите пакет openssh-clients).")

        res = subprocess.run(
            [
                ssh_keygen,
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                f"class-filter-{socket.gethostname()}",
                "-f",
                TEACHER_KEY_FILE,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or "Ошибка ssh-keygen")
        os.chmod(TEACHER_KEY_FILE, 0o600)
        os.chmod(TEACHER_PUB_FILE, 0o644)

    pub = read_teacher_public_key()
    if not pub:
        raise RuntimeError("Не удалось прочитать созданный публичный ключ")
    LOG.info("Создан SSH-ключ учителя (ed25519): %s (%s)", TEACHER_KEY_FILE, short_fingerprint(ssh_key_fingerprint(pub)))
    return TEACHER_KEY_FILE, pub



def detect_local_subnets() -> Tuple[List[str], Set[str]]:
    subnets: List[str] = []
    own_ips: Set[str] = set()

    ip_bin = shutil.which("ip")
    if ip_bin:
        out = _run_capture([ip_bin, "-4", "-o", "addr", "show", "scope", "global"], timeout=3.0)
        for line in out.splitlines():
            m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if not m:
                continue
            ip_str, pref_str = m.group(1), m.group(2)
            try:
                iface = ipaddress.IPv4Interface(f"{ip_str}/{pref_str}")
                if iface.ip.is_loopback or iface.ip.is_link_local:
                    continue
                own_ips.add(str(iface.ip))
                net_str = (
                    str(ipaddress.IPv4Network(f"{ip_str}/24", strict=False))
                    if iface.network.prefixlen < 22
                    else str(iface.network)
                )
                if net_str not in subnets:
                    subnets.append(net_str)
            except ValueError:
                continue

    if not subnets:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
                own_ips.add(local_ip)
                subnets.append(str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False)))
            finally:
                s.close()
        except OSError:
            pass

    if not subnets:
        subnets.append("192.168.1.0/24")
    return subnets, own_ips



def parse_version(ver: str) -> Tuple[int, ...]:
    clean = (ver or "").strip().lstrip("vV").split("-", 1)[0].split("+", 1)[0]
    nums = re.findall(r"\d+", clean)
    return tuple(int(n) for n in nums) if nums else (0,)



def check_latest_version(url: str) -> Optional[Tuple[str, str]]:
    """Проверяет последний GitHub Release; возвращает (версия, ссылка), только если вышла новая."""
    if not url:
        return None
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"class-filter/{APP_VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        return None
    if data.get("draft") or data.get("prerelease"):
        return None
    tag = str(data.get("tag_name") or data.get("version") or "").strip()
    html_url = str(data.get("html_url") or url).strip()
    if tag and parse_version(tag) > parse_version(APP_VERSION):
        return tag.lstrip("vV"), html_url
    return None



def parse_ips(raw_text: str) -> List[str]:
    ips: List[str] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "/" in line:
            try:
                net = ipaddress.IPv4Network(line, strict=False)
                if 22 <= net.prefixlen <= 32 and net.num_addresses <= 1024:
                    hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
                    ips.extend(str(ip_obj) for ip_obj in hosts)
                    continue
            except ValueError:
                pass
        if "-" in line and line.count(".") == 3:
            base, end_part = line.rsplit("-", 1)
            prefix, start_octet = base.rsplit(".", 1)
            if start_octet.isdigit() and end_part.isdigit():
                start_n, end_n = int(start_octet), int(end_part)
                if 0 <= start_n <= end_n <= 255:
                    for i in range(start_n, end_n + 1):
                        ips.append(f"{prefix}.{i}")
                    continue
        ips.append(line)
    return ips



def parse_whitelist_file(path: str) -> List[str]:
    raw_items: List[str] = []
    if path.lower().endswith(".xml"):
        root = ET.parse(path).getroot()
        for elem in root.iter():
            tag_name = elem.tag.rsplit("}", 1)[-1].lower()
            if tag_name in XML_ALLOWED_TAGS and elem.text and elem.text.strip():
                raw_items.append(elem.text.strip())
            for k, v in elem.attrib.items():
                attr_name = k.rsplit("}", 1)[-1].lower()
                if attr_name in XML_ALLOWED_ATTRS and v.strip():
                    raw_items.append(v.strip())
    else:
        for enc in ("utf-8-sig", "cp1251"):
            try:
                with open(path, "r", encoding=enc) as f:
                    lines = f.readlines()
                break
            except UnicodeDecodeError:
                continue
        else:
            raise ValueError("Неподдерживаемая кодировка файла")
        for line in lines:
            line = line.strip()
            if line and not line.startswith("#"):
                raw_items.append(line)

    result: List[str] = []
    for item in raw_items:
        if any(ch.isspace() for ch in item):
            continue
        url = normalize_url(item)
        dom = extract_domain(url)
        if is_valid_domain(dom) and url not in result:
            result.append(url)
    return result



def export_whitelist_file(path: str, whitelist: List[str]) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# Белый список сайтов (экспорт {ts})\n")
        for url in whitelist:
            f.write(f"{url}\n")



def _normalize_profile(raw: object) -> dict:
    prof = json.loads(json.dumps(DEFAULT_PROFILE))
    if not isinstance(raw, dict):
        return prof
    raw_user = str(raw.get("ssh_user", prof["ssh_user"])).strip()
    prof["ssh_user"] = raw_user if SSH_USER_RE.fullmatch(raw_user) else AGENT_USER
    prof["ssh_password"] = str(raw.get("ssh_password", ""))
    try:
        prof["ssh_port"] = int(raw.get("ssh_port", 22))
    except (TypeError, ValueError):
        prof["ssh_port"] = 22

    comps: List[Dict[str, str]] = []
    raw_comps = raw.get("computers")
    if isinstance(raw_comps, list):
        for idx, item in enumerate(raw_comps, start=1):
            if isinstance(item, dict):
                ip = str(item.get("ip", "")).strip()
                if ip:
                    name = str(item.get("name", f"ПК-{idx}")).strip() or f"ПК-{idx}"
                    rec: Dict[str, str] = {"name": name, "ip": ip}
                    fp = str(item.get("host_key_fp", "")).strip()
                    if fp:
                        rec["host_key_fp"] = fp
                    hname = str(item.get("hostname", "")).strip()
                    if hname and fp:
                        rec["hostname"] = hname
                    comps.append(rec)
    elif "ips_text" in raw:
        old_ips = parse_ips(str(raw.get("ips_text", "")))
        comps = [{"name": f"ПК-{idx}", "ip": ip} for idx, ip in enumerate(old_ips, start=1)]
    prof["computers"] = comps
    return prof



def get_active_profile(cfg: dict) -> Tuple[str, dict]:
    profiles = cfg.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        cfg["profiles"] = {DEFAULT_PROFILE_NAME: json.loads(json.dumps(DEFAULT_PROFILE))}
        profiles = cfg["profiles"]
    active = str(cfg.get("active_profile", "")).strip()
    if active not in profiles:
        active = next(iter(profiles.keys()))
        cfg["active_profile"] = active
    return active, profiles[active]



def load_config() -> Tuple[dict, Optional[str]]:
    if os.path.exists(CONFIG_FILE):
        try:
            os.chmod(CONFIG_FILE, 0o600)
        except OSError:
            pass
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("Корневой элемент JSON не является объектом")

            profiles: Dict[str, dict] = {}
            raw_profiles = data.get("profiles")
            if isinstance(raw_profiles, dict) and raw_profiles:
                for p_name, p_data in raw_profiles.items():
                    clean_name = str(p_name).strip()
                    if clean_name:
                        profiles[clean_name] = _normalize_profile(p_data)
            else:
                profiles[DEFAULT_PROFILE_NAME] = _normalize_profile(data)

            if not profiles:
                profiles[DEFAULT_PROFILE_NAME] = json.loads(json.dumps(DEFAULT_PROFILE))

            active = str(data.get("active_profile", DEFAULT_PROFILE_NAME)).strip()
            if active not in profiles:
                active = next(iter(profiles.keys()))

            raw_wl = data.get("whitelist", [])
            whitelist = [
                normalize_url(item)
                for item in (raw_wl if isinstance(raw_wl, list) else [])
                if str(item).strip()
            ]
            cfg = {
                "active_profile": active,
                "profiles": profiles,
                "whitelist": whitelist,
                "enabled": bool(data.get("enabled", True)),
                "check_updates": bool(data.get("check_updates", True)),
            }
            return cfg, None
        except Exception as e:
            LOG.error("Ошибка загрузки конфига %s: %s", CONFIG_FILE, e)
            return json.loads(json.dumps(DEFAULT_CONFIG)), str(e)
    return json.loads(json.dumps(DEFAULT_CONFIG)), None



def save_config(cfg: dict) -> None:
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    if os.path.exists(CONFIG_FILE):
        bak_file = CONFIG_FILE + ".bak"
        try:
            shutil.copy2(CONFIG_FILE, bak_file)
            os.chmod(bak_file, 0o600)
        except OSError:
            pass

    tmp_file = CONFIG_FILE + ".tmp"
    fd = os.open(tmp_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp_file, 0o600)
    os.replace(tmp_file, CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)



def _clean_ssh_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    for var in ("LANGUAGE", "SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY"):
        env.pop(var, None)
    return env



def validated_ssh_user(user: str) -> str:
    """Проверяет логин SSH: запрещает опции -o... и любые служебные символы."""
    clean = str(user or "").strip()
    if not SSH_USER_RE.fullmatch(clean):
        raise ValueError(
            "Некорректный логин SSH: разрешены латинские буквы, цифры, '_', '.', '-' (не в начале)"
        )
    return clean



def validated_ssh_target(user: str, host: str) -> str:
    """Возвращает безопасный аргумент user@host для OpenSSH."""
    safe_user = validated_ssh_user(user)
    safe_host = str(host or "").strip()
    if not HOST_NAME_RE.fullmatch(safe_host) or safe_host.startswith("-"):
        raise ValueError(f"Некорректный адрес ПК: {safe_host!r}")
    return f"{safe_user}@{safe_host}"



def _ensure_known_hosts_file() -> None:
    os.makedirs(TEACHER_KEY_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(TEACHER_KEY_DIR, 0o700)
    except OSError:
        pass
    if not os.path.exists(KNOWN_HOSTS_FILE):
        fd = os.open(KNOWN_HOSTS_FILE, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
    else:
        try:
            os.chmod(KNOWN_HOSTS_FILE, 0o600)
        except OSError:
            pass



def list_known_hosts() -> Dict[str, List[str]]:
    """Возвращает {хост: [SHA256-отпечатки]} из файла доверенных ключей ПК."""
    _ensure_known_hosts_file()
    result: Dict[str, List[str]] = {}
    try:
        with open(KNOWN_HOSTS_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3 or parts[0].startswith("#"):
                    continue
                fp = ssh_key_fingerprint(f"{parts[1]} {parts[2]}")
                if fp:
                    fps = result.setdefault(parts[0], [])
                    if fp not in fps:
                        fps.append(fp)
    except OSError:
        pass
    return result



def forget_known_host(host: str) -> int:
    """Удаляет доверенные ключи для хоста (или все при '*')."""
    _ensure_known_hosts_file()
    try:
        with open(KNOWN_HOSTS_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return 0
    target = str(host or "").strip()
    kept: List[str] = []
    removed = 0
    for line in lines:
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            kept.append(line)
            continue
        token = parts[0].strip(",")
        match = (
            target == "*"
            or token == target
            or token == f"[{target}]"
            or token.startswith(f"[{target}]:")
        )
        if match:
            removed += 1
        else:
            kept.append(line)
    if removed:
        tmp = KNOWN_HOSTS_FILE + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(kept)
        os.chmod(tmp, 0o600)
        os.replace(tmp, KNOWN_HOSTS_FILE)
        LOG.info("Сброшено доверенных ключей SSH: %d (хост: %s)", removed, target)
    return removed



def known_host_fingerprint(host: str, port: int = 22) -> str:
    """Возвращает SHA256-отпечаток доверенного ключа хоста из known_hosts."""
    _ensure_known_hosts_file()
    keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    targets = [host]
    if int(port) != 22:
        targets.insert(0, f"[{host}]:{int(port)}")
    for target in targets:
        try:
            p = subprocess.run(
                [keygen, "-F", target, "-f", KNOWN_HOSTS_FILE],
                capture_output=True,
                text=True,
                timeout=4,
                env=_clean_ssh_env(),
            )
            if p.returncode == 0:
                for line in p.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and not parts[0].startswith("#"):
                        fp = ssh_key_fingerprint(f"{parts[1]} {parts[2]}")
                        if fp:
                            return fp
        except (OSError, subprocess.SubprocessError):
            pass
    return ""



def verify_mdns_alias(hostname: str, port: int, expected_fp: str) -> bool:
    """Проверяет, что <hostname>.local открывает тот же ключ хоста, что и IP.

    Имя добавляется в known_hosts только при совпадении отпечатка с уже
    доверенным ключом; в противном случае подмена mDNS не будет принята.
    """
    h = str(hostname or "").strip()
    if not h or is_ip_address(h) or not expected_fp or not HOST_NAME_RE.fullmatch(h):
        return False
    mdns = h if h.endswith(".local") else f"{h}.local"
    if not HOST_NAME_RE.fullmatch(mdns):
        return False
    scan = shutil.which("ssh-keyscan") or "/usr/bin/ssh-keyscan"
    try:
        p = subprocess.run(
            [scan, "-T", "3", "-p", str(int(port)), "-t", "ed25519,rsa", mdns],
            capture_output=True,
            text=True,
            timeout=6,
            env=_clean_ssh_env(),
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    for line in (p.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        key_text = f"{parts[1]} {parts[2]}"
        fp = ssh_key_fingerprint(key_text)
        if fp and fp == expected_fp:
            token = parts[0]
            if known_host_fingerprint(token, int(port)) != fp:
                _ensure_known_hosts_file()
                with open(KNOWN_HOSTS_FILE, "a", encoding="utf-8") as f:
                    f.write(f"{token} {key_text}\n")
                os.chmod(KNOWN_HOSTS_FILE, 0o600)
            return True
    return False



def _base_ssh_args(port: int, connect_timeout: int) -> List[str]:
    _ensure_known_hosts_file()
    ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
    return [
        ssh_bin,
        "-p",
        str(port),
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"UserKnownHostsFile={KNOWN_HOSTS_FILE}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
    ]



def _classify_ssh_error(stderr: str, rc: int = 255) -> Tuple[str, str]:
    """Различает ошибку команды (rc != 255), сеть (offline) и авторизацию (auth_error)."""
    low = (stderr or "").lower()
    clean = " | ".join(ln.strip() for ln in (stderr or "").splitlines() if ln.strip())
    if not clean:
        if rc == 0:
            return "ok", ""
        if rc != 255:
            return "cmd_error", f"Команда на ПК завершилась с кодом {rc}"
        return "ssh_error", "Неизвестная ошибка SSH"

    if rc != 255:
        return "cmd_error", f"Команда на ПК завершилась с кодом {rc}: {clean}"

    if (
        "host key verification failed" in low
        or "remote host identification has changed" in low
        or "hostkey verification" in low
    ):
        return (
            "host_key_changed",
            "Отпечаток ключа ПК изменился — подключение отклонено (защита от подмены). "
            "Проверьте ПК/IP и сбросьте доверие кнопкой «Ключи ПК» в главном окне.",
        )

    net_markers = (
        "no route to host",
        "connection refused",
        "connection timed out",
        "operation timed out",
        "could not resolve hostname",
        "name or service not known",
        "temporary failure in name resolution",
        "network is unreachable",
        "host is down",
    )
    if any(m in low for m in net_markers):
        if "no route to host" in low:
            return "offline", "Нет маршрута до ПК (выключен, спит или сменился IP)"
        if "connection refused" in low:
            return "offline", "Порт SSH закрыт (на ПК не включён режим «Ученик» / sshd)"
        if "timed out" in low:
            return "offline", "Таймаут подключения (ПК недоступен или закрыт фаерволом)"
        if "resolve" in low or "name or service" in low:
            return "offline", f"Не удалось найти имя ПК в сети ({clean})"
        return "offline", clean

    if "permission denied" in low or "authentication failed" in low:
        return "auth_error", f"Ключ или пароль не подошли ({clean})"

    return "ssh_error", clean



def _ssh_exec_key(
    host: str,
    user: str,
    port: int,
    remote_cmd: str,
    key_file: str,
    stdin_data: Optional[str],
    connect_timeout: int,
    cmd_timeout: int,
) -> Tuple[int, str, str]:
    try:
        target = validated_ssh_target(user, host)
        safe_port = int(port)
        if not (1 <= safe_port <= 65535):
            raise ValueError("Некорректный порт SSH")
    except ValueError as e:
        return 255, "", str(e)
    cmd = _base_ssh_args(safe_port, connect_timeout) + [
        "-o",
        "BatchMode=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PubkeyAuthentication=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "IdentitiesOnly=yes",
        "-i",
        key_file,
        target,
        remote_cmd,
    ]
    try:
        res = subprocess.run(
            cmd,
            input=stdin_data,
            stdin=subprocess.DEVNULL if stdin_data is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=cmd_timeout,
            env=_clean_ssh_env(),
            check=False,
        )
        return res.returncode, res.stdout or "", res.stderr or ""
    except subprocess.TimeoutExpired:
        return 255, "", f"Превышено время ожидания SSH ({cmd_timeout} с)"
    except FileNotFoundError:
        return 255, "", "Утилита ssh не найдена (установите openssh-clients)"
    except Exception as e:
        return 255, "", str(e)



def _ssh_exec_password(
    host: str,
    user: str,
    port: int,
    remote_cmd: str,
    password: str,
    stdin_data: Optional[str],
    connect_timeout: int,
    cmd_timeout: int,
) -> Tuple[int, str, str]:
    """Вход по паролю через стандартный SSH_ASKPASS без контроля терминала (stdin остаётся свободным)."""
    try:
        target = validated_ssh_target(user, host)
        safe_port = int(port)
        if not (1 <= safe_port <= 65535):
            raise ValueError("Некорректный порт SSH")
    except ValueError as e:
        return 255, "", str(e)
    tmp_dir = tempfile.mkdtemp(prefix="cf_ask_")
    ask_script = os.path.join(tmp_dir, "askpass.sh")
    try:
        fd = os.open(ask_script, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nprintf '%s\\n' \"$CLASS_FILTER_SSH_PW\"\n")
        os.chmod(ask_script, 0o700)

        env = _clean_ssh_env()
        env["SSH_ASKPASS"] = ask_script
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = ":0"
        env["CLASS_FILTER_SSH_PW"] = password

        cmd = _base_ssh_args(safe_port, connect_timeout) + [
            "-o",
            "PreferredAuthentications=password,keyboard-interactive",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "NumberOfPasswordPrompts=1",
            target,
            remote_cmd,
        ]
        res = subprocess.run(
            cmd,
            input=stdin_data,
            stdin=subprocess.DEVNULL if stdin_data is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=cmd_timeout,
            env=env,
            start_new_session=True,
            check=False,
        )
        return res.returncode, res.stdout or "", res.stderr or ""
    except subprocess.TimeoutExpired:
        return 255, "", f"Превышено время ожидания SSH ({cmd_timeout} с)"
    except FileNotFoundError:
        return 255, "", "Утилита ssh не найдена (установите openssh-clients)"
    except Exception as e:
        return 255, "", str(e)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)



def run_ssh_smart(
    host: str,
    user: str,
    password: str,
    port: int,
    remote_cmd: str,
    stdin_data: Optional[str] = None,
    connect_timeout: int = 5,
    cmd_timeout: int = 25,
    fallback_hostname: str = "",
    expected_fp: str = "",
) -> Tuple[int, str, str, str]:
    """Умное выполнение SSH-команды:
    1. Всегда сначала пробует SSH-ключ учителя (даже если в поле пароля случайно остался текст!).
    2. Если ключ отклонён И задан пароль — пробует вход по паролю.
    3. Если IP недоступен по сети И известно имя ПК (hostname) — автоматически пробует <hostname>.local!
    Возвращает (returncode, stdout, stderr, used_host).
    """
    try:
        validated_ssh_user(user)
        safe_port = int(port)
        if not (1 <= safe_port <= 65535):
            raise ValueError("Некорректный порт SSH")
    except ValueError as e:
        return 255, "", str(e), str(host)

    candidates = [host.strip()]
    h_clean = fallback_hostname.strip()
    if h_clean:
        mdns_name = h_clean if h_clean.endswith(".local") else f"{h_clean}.local"
        if mdns_name.lower() != candidates[0].lower():
            # .local добавляем только если его ключ совпадает с сохранённым отпечатком ПК
            if not expected_fp or known_host_fingerprint(mdns_name, safe_port) == expected_fp:
                candidates.append(mdns_name)

    key_files = get_teacher_key_files()
    last_rc, last_out, last_err, last_host = 255, "", "Неизвестная ошибка", candidates[0]

    for target_host in candidates:
        last_host = target_host
        tried_key = False
        if key_files:
            tried_key = True
            rc, out, err = _ssh_exec_key(
                target_host, user, safe_port, remote_cmd, key_files[0], stdin_data, connect_timeout, cmd_timeout
            )
            if rc != 255:
                return rc, out, err, target_host
            last_rc, last_out, last_err = rc, out, err
            err_kind, _ = _classify_ssh_error(err)
            if err_kind in ("offline", "host_key_changed"):
                # Сеть/IP не отвечает или ключ сменился — пробуем следующий адрес (например .local)
                continue

        if password:
            rc, out, err = _ssh_exec_password(
                target_host, user, safe_port, remote_cmd, password, stdin_data, connect_timeout, cmd_timeout
            )
            if rc != 255:
                return rc, out, err, target_host
            last_rc, last_out, last_err = rc, out, err
            err_kind, _ = _classify_ssh_error(err)
            if err_kind in ("offline", "host_key_changed"):
                continue
            return rc, out, err, target_host

        if not tried_key:
            return 255, "", "SSH-ключ учителя не создан и пароль не задан", target_host

        # Если ключ отклонён на доступном хосте — дальше .local не нужен
        return last_rc, last_out, last_err, target_host

    return last_rc, last_out, last_err, last_host



def build_agent_payload(
    whitelist_entries: List[str],
    enabled: bool,
    open_urls: Optional[List[str]] = None,
) -> str:
    unique_domains: List[str] = []
    for entry in whitelist_entries:
        dom = to_punycode(extract_domain(entry))
        if is_valid_domain(dom) and dom not in unique_domains:
            unique_domains.append(dom)
    return json.dumps(
        {
            "enabled": bool(enabled),
            "domains": unique_domains,
            "open_urls": list(open_urls) if open_urls else [],
        },
        ensure_ascii=False,
    )



def build_remote_script(
    whitelist_entries: List[str],
    enabled: bool,
    open_urls: Optional[List[str]] = None,
) -> str:
    """Скрипт для совместимости с ПК без включённого режима ученика (логин admin/teacher/root)."""
    unique_domains: List[str] = []
    for entry in whitelist_entries:
        dom = to_punycode(extract_domain(entry))
        if is_valid_domain(dom) and dom not in unique_domains:
            unique_domains.append(dom)

    if enabled:
        chromium_policy = {
            "URLBlocklist": ["*"],
            "URLAllowlist": ["localhost", "127.0.0.1"] + unique_domains,
        }
        ff_exceptions = ["*://localhost/*", "*://127.0.0.1/*"]
        for dom in unique_domains:
            ff_exceptions.append(f"*://{dom}/*")
            if not is_ip_address(dom):
                ff_exceptions.append(f"*://*.{dom}/*")
        firefox_policy = {
            "policies": {
                "WebsiteFilter": {
                    "Block": ["<all_urls>"],
                    "Exceptions": ff_exceptions,
                }
            }
        }
    else:
        chromium_policy = {"URLBlocklist": [], "URLAllowlist": []}
        firefox_policy = {"policies": {}}

    chr_b64 = base64.b64encode(json.dumps(chromium_policy, indent=2).encode("utf-8")).decode("ascii")
    ff_b64 = base64.b64encode(json.dumps(firefox_policy, indent=2).encode("utf-8")).decode("ascii")

    lines = [
        "set -e",
        SAFE_PATH_EXPORT,
        "for dir in "
        "/etc/chromium/policies/managed "
        "/etc/chromium-browser/policies/managed "
        "/etc/chromium-gost/policies/managed "
        "/etc/opt/chrome/policies/managed "
        "/etc/opt/yandex/browser/policies/managed; do",
        '  mkdir -p "$dir"',
        f'  echo "{chr_b64}" | base64 -d > "$dir/../.tmp.json"',
        '  chmod 644 "$dir/../.tmp.json"',
        '  mv -f "$dir/../.tmp.json" "$dir/class_whitelist.json"',
        "done",
        "if [ -d /var/snap/chromium/current ]; then",
        "  mkdir -p /var/snap/chromium/current/policies/managed",
        f'  echo "{chr_b64}" | base64 -d > /var/snap/chromium/current/policies/.tmp.json',
        "  chmod 644 /var/snap/chromium/current/policies/.tmp.json",
        "  mv -f /var/snap/chromium/current/policies/.tmp.json /var/snap/chromium/current/policies/managed/class_whitelist.json",
        "fi",
        "mkdir -p /etc/firefox/policies",
        f'echo "{ff_b64}" | base64 -d > /etc/firefox/policies/.tmp.json',
        "chmod 644 /etc/firefox/policies/.tmp.json",
        "mv -f /etc/firefox/policies/.tmp.json /etc/firefox/policies/policies.json",
        "for ff_base in /usr/lib64/firefox /usr/lib/firefox; do",
        '  if [ -d "$ff_base" ]; then',
        '    mkdir -p "$ff_base/distribution"',
        f'    echo "{ff_b64}" | base64 -d > "$ff_base/.tmp.json"',
        '    chmod 644 "$ff_base/.tmp.json"',
        '    mv -f "$ff_base/.tmp.json" "$ff_base/distribution/policies.json"',
        "  fi",
        "done",
    ]

    if open_urls:
        urls_b64 = base64.b64encode(("\n".join(open_urls) + "\n").encode("utf-8")).decode("ascii")
        browser_candidates = list(BROWSER_CANDIDATES)
        if not enabled:
            browser_candidates.append("xdg-open")
        browsers_str = " ".join(browser_candidates)
        lines.extend(
            [
                "sleep 6",
                "URLS=()",
                f'while IFS= read -r u || [ -n "$u" ]; do [ -n "$u" ] && URLS+=("$u"); done < <(echo "{urls_b64}" | base64 -d)',
                'BROWSER=""',
                f"for b in {browsers_str}; do",
                '  if command -v "$b" >/dev/null 2>&1; then BROWSER=$(command -v "$b"); break; fi',
                "done",
                'if [ -z "$BROWSER" ]; then echo "Поддерживаемый браузер не найден" >&2; exit 1; fi',
                '[ "$(basename "$BROWSER")" = "xdg-open" ] && URLS=("${URLS[0]}")',
                'TARGET_USER=""',
                'TARGET_UID=""',
                'TARGET_DISP=""',
                'TARGET_STYPE=""',
                "if command -v loginctl >/dev/null 2>&1; then",
                "  for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do",
                '    props=$(loginctl show-session "$sid" -p State -p Type -p Name -p User -p Display 2>/dev/null || true)',
                "    state=$(printf '%s\\n' \"$props\" | sed -n 's/^State=//p' | head -n1)",
                "    stype=$(printf '%s\\n' \"$props\" | sed -n 's/^Type=//p' | head -n1)",
                '    if [ "$state" = "active" ] && { [ "$stype" = "x11" ] || [ "$stype" = "wayland" ]; }; then',
                "      TARGET_USER=$(printf '%s\\n' \"$props\" | sed -n 's/^Name=//p' | head -n1)",
                "      TARGET_UID=$(printf '%s\\n' \"$props\" | sed -n 's/^User=//p' | head -n1)",
                "      TARGET_DISP=$(printf '%s\\n' \"$props\" | sed -n 's/^Display=//p' | head -n1)",
                '      TARGET_STYPE="$stype"',
                "      break",
                "    fi",
                "  done",
                "fi",
                'if [ -z "$TARGET_USER" ]; then',
                "  for proc in plasmashell kwin_x11 kwin_wayland gnome-shell xfce4-session mate-session lxqt-session; do",
                '    pid=$(pgrep -n "$proc" 2>/dev/null || true)',
                '    if [ -n "$pid" ]; then TARGET_UID=$(stat -c "%u" "/proc/$pid" 2>/dev/null || true); TARGET_USER=$(id -nu "$TARGET_UID" 2>/dev/null || true); break; fi',
                "  done",
                "fi",
                'if [ -z "$TARGET_USER" ] || [ -z "$TARGET_UID" ]; then echo "Нет активной графической сессии" >&2; exit 1; fi',
                'TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)',
                'XDG_RT="/run/user/$TARGET_UID"',
                'ENV_DISP="$TARGET_DISP"',
                'ENV_XAUTH=""',
                'ENV_WAYLAND=""',
                'ENV_DBUS=""',
                'ENV_SESSION_TYPE="$TARGET_STYPE"',
                'ENV_DESKTOP=""',
                'for pid in $(pgrep -u "$TARGET_UID" 2>/dev/null || true); do',
                '  [ -r "/proc/$pid/environ" ] || continue',
                '  env_dump=$(tr "\\0" "\\n" < "/proc/$pid/environ" 2>/dev/null || true)',
                "  d=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^DISPLAY=//p' | head -n1)",
                "  w=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^WAYLAND_DISPLAY=//p' | head -n1)",
                "  xa=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^XAUTHORITY=//p' | head -n1)",
                "  db=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^DBUS_SESSION_BUS_ADDRESS=//p' | head -n1)",
                "  st=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^XDG_SESSION_TYPE=//p' | head -n1)",
                "  cd=$(printf '%s\\n' \"$env_dump\" | sed -n 's/^XDG_CURRENT_DESKTOP=//p' | head -n1)",
                '  [ -z "$ENV_DISP" ] && [ -n "$d" ] && ENV_DISP="$d"',
                '  [ -z "$ENV_WAYLAND" ] && [ -n "$w" ] && ENV_WAYLAND="$w"',
                '  [ -z "$ENV_XAUTH" ] && [ -n "$xa" ] && [ -r "$xa" ] && ENV_XAUTH="$xa"',
                '  [ -z "$ENV_DBUS" ] && [ -n "$db" ] && ENV_DBUS="$db"',
                '  [ -z "$ENV_SESSION_TYPE" ] && [ -n "$st" ] && ENV_SESSION_TYPE="$st"',
                '  [ -z "$ENV_DESKTOP" ] && [ -n "$cd" ] && ENV_DESKTOP="$cd"',
                '  if { [ -n "$ENV_DISP" ] && [ -n "$ENV_XAUTH" ]; } || [ -n "$ENV_WAYLAND" ]; then [ -n "$ENV_DBUS" ] && break; fi',
                "done",
                '[ -z "$ENV_DISP" ] && [ -z "$ENV_WAYLAND" ] && ENV_DISP=":0"',
                '[ -z "$ENV_DBUS" ] && [ -S "$XDG_RT/bus" ] && ENV_DBUS="unix:path=$XDG_RT/bus"',
                'RUN_AS=$(command -v runuser 2>/dev/null || echo "")',
                'ENV_CMD=(env "HOME=$TARGET_HOME" "USER=$TARGET_USER" "LOGNAME=$TARGET_USER" "XDG_RUNTIME_DIR=$XDG_RT")',
                '[ -n "$ENV_DISP" ] && ENV_CMD+=("DISPLAY=$ENV_DISP")',
                '[ -n "$ENV_XAUTH" ] && ENV_CMD+=("XAUTHORITY=$ENV_XAUTH")',
                '[ -n "$ENV_WAYLAND" ] && ENV_CMD+=("WAYLAND_DISPLAY=$ENV_WAYLAND" "MOZ_ENABLE_WAYLAND=1" "OZONE_PLATFORM_HINT=auto")',
                '[ -n "$ENV_SESSION_TYPE" ] && ENV_CMD+=("XDG_SESSION_TYPE=$ENV_SESSION_TYPE")',
                '[ -n "$ENV_DESKTOP" ] && ENV_CMD+=("XDG_CURRENT_DESKTOP=$ENV_DESKTOP")',
                '[ -n "$ENV_DBUS" ] && ENV_CMD+=("DBUS_SESSION_BUS_ADDRESS=$ENV_DBUS")',
                'if [ -n "$RUN_AS" ]; then',
                '  setsid "$RUN_AS" -u "$TARGET_USER" -- "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "else",
                '  setsid sudo -u "$TARGET_USER" "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "fi",
                "sleep 0.3",
            ]
        )
    return "\n".join(lines)



def _parse_agent_json(stdout: str) -> Optional[dict]:
    for line in (stdout or "").splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                data = json.loads(s)
                if isinstance(data, dict) and data.get("agent") == "class-filter-student":
                    return data
            except Exception:
                pass
    return None



def _verified_mdns_hostname(
    remote_name: str, used_host: str, port: int
) -> Tuple[str, bool, str]:
    """Привязывает имя ПК к отпечатку доверенного хостового ключа.

    Возвращает (имя_для_сохранения, mdns_проверено, отпечаток).
    Имя принимается только если <hostname>.local отдаёт тот же ключ, что и
    уже доверенный адрес подключения (защита от подмены mDNS/имени).
    """
    fp = known_host_fingerprint(used_host, port)
    name = str(remote_name or "").strip()
    if not fp or not name or not HOST_NAME_RE.fullmatch(name) or is_ip_address(name):
        return "", False, fp
    if verify_mdns_alias(name, port, fp):
        return name, True, fp
    LOG.warning(
        "Имя хоста «%s» не принято: <hostname>.local не совпадает с доверенным ключом %s",
        name,
        fp,
    )
    return "", False, fp



def probe_ssh_host(ip: str, user: str, password: str, port: int) -> Dict[str, str]:
    probe_cmd = f"if [ -x {AGENT_BINARY} ]; then {AGENT_BINARY} --status; else hostname; fi"
    rc, out, err, used_host = run_ssh_smart(
        ip, user, password, port, probe_cmd, connect_timeout=4, cmd_timeout=10
    )
    if rc == 0:
        agent_info = _parse_agent_json(out)
        if agent_info:
            raw_host = str(agent_info.get("hostname") or "").strip()
            host, mdns_ok, fp = _verified_mdns_hostname(raw_host, used_host, port)
            ver = str(agent_info.get("version") or "").strip()
            active = str(agent_info.get("active_user") or "").strip()
            details = f"Агент v{ver}" if ver else "Агент ученика"
            if active:
                details += f" ({active})"
            return {
                "ip": ip,
                "hostname": host,
                "display_name": raw_host or ip,
                "mdns_ok": "1" if mdns_ok else "0",
                "fingerprint": fp,
                "status": "agent",
                "details": details,
            }
        first = next((ln.strip() for ln in out.splitlines() if ln.strip()), ip)
        host, mdns_ok, fp = _verified_mdns_hostname(first, used_host, port)
        return {
            "ip": ip,
            "hostname": host,
            "display_name": first or ip,
            "mdns_ok": "1" if mdns_ok else "0",
            "fingerprint": fp,
            "status": "ssh_ok",
            "details": "SSH OK (режим ученика не активирован)",
        }

    err_kind, err_msg = _classify_ssh_error(err, rc)
    return {
        "ip": ip,
        "hostname": "",
        "display_name": "",
        "mdns_ok": "0",
        "fingerprint": "",
        "status": err_kind,
        "details": err_msg,
    }



def discover_hosts_in_network(
    target_ips: List[str],
    user: str,
    password: str,
    port: int,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    allow_password_spray: bool = False,
) -> List[Dict[str, str]]:
    open_ips: List[str] = []
    total_tcp = len(target_ips)
    # По умолчанию пароль не рассылается по подсети — только по явному разрешению
    probe_password = password if allow_password_spray else ""

    def check_tcp(ip_addr: str) -> Optional[str]:
        try:
            with socket.create_connection((ip_addr, port), timeout=0.45):
                return ip_addr
        except OSError:
            return None

    tcp_workers = max(1, min(60, total_tcp))
    done_tcp = 0
    with ThreadPoolExecutor(max_workers=tcp_workers) as pool:
        futures = [pool.submit(check_tcp, ip) for ip in target_ips]
        for fut in as_completed(futures):
            found = fut.result()
            if found:
                open_ips.append(found)
            done_tcp += 1
            if progress_cb and (done_tcp % 5 == 0 or done_tcp == total_tcp):
                progress_cb("Поиск открытых портов SSH", done_tcp, total_tcp)

    if not open_ips:
        return []

    open_ips.sort(key=lambda x: tuple(int(p) for p in x.split(".")) if is_ip_address(x) else (999,))

    results: List[Dict[str, str]] = []
    ssh_workers = max(1, min(10, len(open_ips)))
    done_ssh = 0
    with ThreadPoolExecutor(max_workers=ssh_workers) as pool:
        futures = [pool.submit(probe_ssh_host, ip, user, probe_password, port) for ip in open_ips]
        for fut in as_completed(futures):
            results.append(fut.result())
            done_ssh += 1
            if progress_cb:
                progress_cb("Опрос найденных ПК по SSH", done_ssh, len(open_ips))

    order = {
        "agent": 0,
        "ssh_ok": 1,
        "auth_error": 2,
        "cmd_error": 3,
        "ssh_error": 4,
        "host_key_changed": 5,
        "offline": 6,
    }
    results.sort(
        key=lambda r: (
            order.get(r["status"], 9),
            tuple(int(p) for p in r["ip"].split(".")) if is_ip_address(r["ip"]) else (999,),
        )
    )
    return results



def deploy_key_to_host(
    comp: Dict[str, str], user: str, password: str, port: int, pub_key: str
) -> Tuple[str, bool, str]:
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
    keys = extract_valid_ssh_keys(pub_key)
    if not keys:
        return label, False, "Некорректный публичный ключ учителя"
    key_b64 = base64.b64encode(keys[0].strip().encode("utf-8")).decode("ascii")
    cmd = SSH_DEPLOY_KEY_CMD + shlex.quote(key_b64)
    rc, _, err, _ = run_ssh_smart(
        ip,
        user,
        password,
        port,
        cmd,
        connect_timeout=5,
        cmd_timeout=15,
        fallback_hostname=comp.get("hostname", ""),
        expected_fp=comp.get("host_key_fp", ""),
    )
    if rc == 0:
        return label, True, "Ключ установлен"
    _, msg = _classify_ssh_error(err, rc)
    return label, False, msg



def check_host_connection(
    comp: Dict[str, str], user: str, password: str, port: int
) -> Tuple[str, str, str, int, str, str, bool]:
    """Проверяет связь одним прямым SSH-вызовом.
    Возвращает (label, status, details, ms, verified_hostname, fingerprint, mdns_ok).
    """
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
    t0 = time.monotonic()

    probe_cmd = f"if [ -x {AGENT_BINARY} ]; then {AGENT_BINARY} --status; else hostname; fi"
    rc, out, err, used_host = run_ssh_smart(
        ip,
        user,
        password,
        port,
        probe_cmd,
        connect_timeout=5,
        cmd_timeout=15,
        fallback_hostname=comp.get("hostname", ""),
        expected_fp=comp.get("host_key_fp", ""),
    )
    ms = int((time.monotonic() - t0) * 1000)

    if rc == 0:
        agent_info = _parse_agent_json(out)
        via = f" [через {used_host}]" if used_host != ip else ""
        if agent_info:
            ver = str(agent_info.get("version") or "").strip()
            active = str(agent_info.get("active_user") or "").strip()
            hname, mdns_ok, fp = _verified_mdns_hostname(
                agent_info.get("hostname"), used_host, port
            )
            details = f"Агент v{ver}" if ver else "Агент OK"
            if active:
                details += f" ({active})"
            return label, "online", details + via, ms, hname, fp, mdns_ok
        raw_name = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
        hname, mdns_ok, fp = _verified_mdns_hostname(raw_name, used_host, port)
        return label, "online", "SSH OK" + via, ms, hname, fp, mdns_ok

    if rc == 255:
        status_kind, err_msg = _classify_ssh_error(err, rc)
        return label, status_kind, err_msg, ms, "", "", False

    clean_err = (err or out or f"Код ошибки {rc}").strip()
    return label, "ssh_error", clean_err, ms, "", "", False



def push_to_host(
    comp: Dict[str, str],
    user: str,
    password: str,
    port: int,
    script: str,
    agent_payload: Optional[str] = None,
) -> Tuple[str, bool, str]:
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
    use_agent = (user == AGENT_USER) and (agent_payload is not None)
    fallback_hn = comp.get("hostname", "")

    if use_agent:
        remote_cmd = f"sudo -n {AGENT_BINARY} --apply"
        stdin_data = (agent_payload or "") + "\n"
    else:
        script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        runner = f"bash -c 'echo \"$1\" | base64 -d | bash' _ {shlex.quote(script_b64)}"
        if user == "root":
            remote_cmd = runner
            stdin_data = None
        elif password:
            remote_cmd = f"sudo -S -p '' {runner}"
            stdin_data = password + "\n"
        else:
            remote_cmd = f"sudo -n {runner}"
            stdin_data = None

    last_err = "Неизвестная ошибка"
    for attempt in range(2):
        rc, out, err, _ = run_ssh_smart(
            ip,
            user,
            password,
            port,
            remote_cmd,
            stdin_data=stdin_data,
            connect_timeout=6,
            cmd_timeout=65,
            fallback_hostname=fallback_hn,
            expected_fp=comp.get("host_key_fp", ""),
        )
        if rc == 0:
            return label, True, "OK"
        if rc == 255:
            err_kind, err_msg = _classify_ssh_error(err)
            last_err = err_msg
            if err_kind == "auth_error":
                return label, False, last_err
            if attempt == 0:
                time.sleep(1.0)
                continue
            return label, False, last_err
        clean_err = (err or out or f"Код ошибки {rc}").strip()
        return label, False, clean_err

    return label, False, last_err
