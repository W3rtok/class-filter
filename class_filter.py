#!/usr/bin/env python3
from __future__ import annotations

import base64
import getpass
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import threading
import time
import tkinter as tk
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from logging.handlers import RotatingFileHandler
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import paramiko

APP_VERSION = "1.3.0"
# URL API релизов GitHub (оставьте пустым "", чтобы отключить проверку обновлений)
UPDATE_CHECK_URL = "https://api.github.com/repos/W3rtok/class-filter/releases/latest"

CONFIG_FILE = os.path.expanduser("~/.config/class_filter_config.json")
LOG_DIR = os.path.expanduser("~/.local/share/class-filter")
LOG_FILE = os.path.join(LOG_DIR, "class-filter.log")

DEFAULT_PROFILE_NAME = "Основной кабинет"

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)

XML_ALLOWED_TAGS = {
    "url",
    "site",
    "domain",
    "link",
    "host",
    "website",
    "item",
    "entry",
}
XML_ALLOWED_ATTRS = {"url", "href", "link", "domain", "site", "value", "host"}

DEFAULT_PROFILE = {
    "ssh_user": "student",
    "ssh_password": "",
    "ssh_port": 22,
    "computers": [
        {"name": "ПК-1", "ip": "192.168.1.101"},
    ],
}

DEFAULT_CONFIG = {
    "active_profile": DEFAULT_PROFILE_NAME,
    "profiles": {
        DEFAULT_PROFILE_NAME: {
            "ssh_user": "student",
            "ssh_password": "",
            "ssh_port": 22,
            "computers": [
                {"name": "ПК-1", "ip": "192.168.1.101"},
            ],
        }
    },
    "whitelist": [],
    "enabled": True,
}

TIMER_MODE_LOCK_THEN_OPEN = "Белый список → потом открыть"
TIMER_MODE_OPEN_THEN_LOCK = "Свободный → потом ограничить"


def setup_logger() -> logging.Logger:
    logger = logging.getLogger("class_filter")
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


LOG = setup_logger()


def parse_version(ver: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", ver or "")
    return tuple(int(n) for n in nums) if nums else (0,)


def check_latest_version(url: str) -> Optional[Tuple[str, str]]:
    """Возвращает (новая_версия, ссылка), если на сервере есть версия новее APP_VERSION."""
    if not url:
        return None
    req = urllib.request.Request(
        url, headers={"User-Agent": f"class-filter/{APP_VERSION}"}
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tag = str(data.get("tag_name") or data.get("version") or "").strip()
    html_url = str(data.get("html_url") or url).strip()
    if tag and parse_version(tag) > parse_version(APP_VERSION):
        return tag.lstrip("vV"), html_url
    return None


def parse_ips(raw_text: str) -> List[str]:
    """Поддерживает одиночные IP (192.168.1.10), диапазоны (192.168.1.101-130) и CIDR (192.168.1.0/24)."""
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
                    for ip_obj in hosts:
                        ips.append(str(ip_obj))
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


def normalize_url(url_text: str) -> str:
    """Добавляет https:// и завершающий /, если путь не указан."""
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
    """Извлекает чистый домен из полной ссылки для политик браузера."""
    text = normalize_url(url_text)
    if not text:
        return ""
    parsed = urlparse(text)
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def to_punycode(domain: str) -> str:
    """Конвертирует кириллические домены (.рф) в punycode."""
    try:
        return domain.encode("idna").decode("ascii")
    except Exception:
        return domain


def is_ip_address(value: str) -> bool:
    """Проверяет, является ли строка корректным IPv4-адресом."""
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    """Проверяет корректность домена (включая punycode для .рф) или IPv4-адреса."""
    if not domain:
        return False
    if is_ip_address(domain):
        return True
    puny = to_punycode(domain).lower().strip(".")
    return bool(DOMAIN_RE.match(puny))


def parse_whitelist_file(path: str) -> List[str]:
    """Читает список ссылок из TXT или XML файла с проверкой тегов и доменов."""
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
    """Сохраняет белый список в текстовый файл (UTF-8)."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# Белый список сайтов (экспорт {ts})\n")
        for url in whitelist:
            f.write(f"{url}\n")


def _normalize_profile(raw: object) -> dict:
    prof = json.loads(json.dumps(DEFAULT_PROFILE))
    if not isinstance(raw, dict):
        return prof
    prof["ssh_user"] = str(raw.get("ssh_user", prof["ssh_user"])).strip() or "student"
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
                    comps.append({"name": name, "ip": ip})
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
                # Плавная миграция конфигурации v1/v2 без потери списка ПК и настроек SSH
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
        except OSError as e:
            LOG.warning("Не удалось создать резервную копию конфига %s: %s", bak_file, e)

    tmp_file = CONFIG_FILE + ".tmp"
    fd = os.open(tmp_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp_file, 0o600)
    os.replace(tmp_file, CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)


def build_remote_script(
    whitelist_entries: List[str],
    enabled: bool,
    open_urls: Optional[List[str]] = None,
) -> str:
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

    chr_b64 = base64.b64encode(
        json.dumps(chromium_policy, indent=2).encode("utf-8")
    ).decode("ascii")
    ff_b64 = base64.b64encode(
        json.dumps(firefox_policy, indent=2).encode("utf-8")
    ).decode("ascii")

    lines = [
        "set -e",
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
        urls_payload = "\n".join(open_urls)
        urls_b64 = base64.b64encode(urls_payload.encode("utf-8")).decode("ascii")

        browser_candidates = [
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
        # В режиме белого списка не используем xdg-open, чтобы не запустить нефильтруемый браузер
        if not enabled:
            browser_candidates.append("xdg-open")
        browsers_str = " ".join(browser_candidates)

        lines.extend(
            [
                # Пауза 6 сек: уже запущенный Chromium/Яндекс Браузер перечитывает политики ~5 сек;
                # без паузы новая вкладка может открыться заблокированной до нажатия F5.
                "sleep 6",
                "URLS=()",
                f'while IFS= read -r u; do [ -n "$u" ] && URLS+=("$u"); done < <(echo "{urls_b64}" | base64 -d)',
                'BROWSER=""',
                f"for b in {browsers_str}; do",
                '  if command -v "$b" >/dev/null 2>&1; then',
                '    BROWSER=$(command -v "$b")',
                "    break",
                "  fi",
                "done",
                'if [ -z "$BROWSER" ]; then',
                '  echo "Поддерживаемый браузер не найден" >&2',
                "  exit 1",
                "fi",
                'if [ "$(basename "$BROWSER")" = "xdg-open" ]; then',
                '  URLS=("${URLS[0]}")',
                "fi",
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
                '    if [ -n "$pid" ]; then',
                '      TARGET_UID=$(stat -c "%u" "/proc/$pid" 2>/dev/null || true)',
                '      TARGET_USER=$(id -nu "$TARGET_UID" 2>/dev/null || true)',
                "      break",
                "    fi",
                "  done",
                "fi",
                'if [ -z "$TARGET_USER" ]; then',
                "  TARGET_USER=$(who | awk '$2 ~ /^:/ || $NF ~ /\\(:[0-9]/ {print $1; exit}')",
                '  [ -n "$TARGET_USER" ] && TARGET_UID=$(id -u "$TARGET_USER" 2>/dev/null || true)',
                "fi",
                'if [ -z "$TARGET_USER" ] || [ -z "$TARGET_UID" ]; then',
                '  echo "Нет активной графической сессии (никто не вошел в систему)" >&2',
                "  exit 1",
                "fi",
                'TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)',
                'XDG_RT="/run/user/$TARGET_UID"',
                'ENV_DISP="$TARGET_DISP"',
                'ENV_XAUTH=""',
                'ENV_WAYLAND=""',
                'ENV_DBUS=""',
                'ENV_SESSION_TYPE="$TARGET_STYPE"',
                'ENV_DESKTOP=""',
                'CANDIDATE_PIDS=""',
                "for proc in plasmashell kwin_x11 kwin_wayland startplasma-x11 startplasma-wayland gnome-shell xfce4-session yandex_browser chromium chromium-browser firefox; do",
                '  pids=$(pgrep -u "$TARGET_UID" -x "$proc" 2>/dev/null || true)',
                '  [ -n "$pids" ] && CANDIDATE_PIDS="$CANDIDATE_PIDS $pids"',
                "done",
                'ALL_PIDS="$CANDIDATE_PIDS $(pgrep -u "$TARGET_UID" 2>/dev/null || true)"',
                "for pid in $ALL_PIDS; do",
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
                '  if { [ -n "$ENV_DISP" ] && [ -n "$ENV_XAUTH" ]; } || [ -n "$ENV_WAYLAND" ]; then',
                '    [ -n "$ENV_DBUS" ] && break',
                "  fi",
                "done",
                # Фоллбэк поиска Wayland-сокета в XDG_RUNTIME_DIR для сессий KDE Plasma Wayland
                'if [ -z "$ENV_WAYLAND" ] && [ -d "$XDG_RT" ]; then',
                '  for wf in "$XDG_RT"/wayland-*; do',
                '    case "$wf" in *.lock) continue ;; esac',
                '    if [ -S "$wf" ]; then',
                '      owner=$(stat -c "%u" "$wf" 2>/dev/null || true)',
                '      if [ "$owner" = "$TARGET_UID" ]; then',
                '        ENV_WAYLAND=$(basename "$wf")',
                '        [ -z "$ENV_SESSION_TYPE" ] && ENV_SESSION_TYPE="wayland"',
                "        break",
                "      fi",
                "    fi",
                "  done",
                "fi",
                'if [ -z "$ENV_XAUTH" ]; then',
                '  for xf in "$XDG_RT"/xauth_* /tmp/xauth_* "$TARGET_HOME/.Xauthority"; do',
                '    if [ -r "$xf" ]; then',
                '      owner=$(stat -c "%u" "$xf" 2>/dev/null || true)',
                '      if [ "$owner" = "$TARGET_UID" ]; then',
                '        ENV_XAUTH="$xf"',
                "        break",
                "      fi",
                "    fi",
                "  done",
                "fi",
                '[ -z "$ENV_DISP" ] && [ -z "$ENV_WAYLAND" ] && ENV_DISP=":0"',
                '[ -z "$ENV_DBUS" ] && [ -S "$XDG_RT/bus" ] && ENV_DBUS="unix:path=$XDG_RT/bus"',
                'RUN_AS=""',
                "if command -v runuser >/dev/null 2>&1; then",
                '  RUN_AS="runuser"',
                "elif [ -x /sbin/runuser ]; then",
                '  RUN_AS="/sbin/runuser"',
                "fi",
                "LAUNCHED=0",
                'if command -v systemd-run >/dev/null 2>&1 && [ -S "$XDG_RT/bus" ]; then',
                '  SR_ARGS=(--user --no-block "--setenv=HOME=$TARGET_HOME" "--setenv=XDG_RUNTIME_DIR=$XDG_RT")',
                '  [ -n "$ENV_DISP" ] && SR_ARGS+=("--setenv=DISPLAY=$ENV_DISP")',
                '  [ -n "$ENV_XAUTH" ] && SR_ARGS+=("--setenv=XAUTHORITY=$ENV_XAUTH")',
                '  [ -n "$ENV_WAYLAND" ] && SR_ARGS+=("--setenv=WAYLAND_DISPLAY=$ENV_WAYLAND" "--setenv=MOZ_ENABLE_WAYLAND=1" "--setenv=OZONE_PLATFORM_HINT=auto")',
                '  [ -n "$ENV_SESSION_TYPE" ] && SR_ARGS+=("--setenv=XDG_SESSION_TYPE=$ENV_SESSION_TYPE")',
                '  [ -n "$ENV_DESKTOP" ] && SR_ARGS+=("--setenv=XDG_CURRENT_DESKTOP=$ENV_DESKTOP")',
                '  [ -n "$ENV_DBUS" ] && SR_ARGS+=("--setenv=DBUS_SESSION_BUS_ADDRESS=$ENV_DBUS")',
                '  if [ -n "$RUN_AS" ]; then',
                '    if "$RUN_AS" -u "$TARGET_USER" -- env "XDG_RUNTIME_DIR=$XDG_RT" "DBUS_SESSION_BUS_ADDRESS=$ENV_DBUS" systemd-run "${SR_ARGS[@]}" "$BROWSER" "${URLS[@]}" >/dev/null 2>&1; then',
                "      LAUNCHED=1",
                "    fi",
                "  else",
                '    if sudo -u "$TARGET_USER" env "XDG_RUNTIME_DIR=$XDG_RT" "DBUS_SESSION_BUS_ADDRESS=$ENV_DBUS" systemd-run "${SR_ARGS[@]}" "$BROWSER" "${URLS[@]}" >/dev/null 2>&1; then',
                "      LAUNCHED=1",
                "    fi",
                "  fi",
                "fi",
                'if [ "$LAUNCHED" -eq 0 ]; then',
                '  ENV_CMD=(env "HOME=$TARGET_HOME" "USER=$TARGET_USER" "LOGNAME=$TARGET_USER" "XDG_RUNTIME_DIR=$XDG_RT")',
                '  [ -n "$ENV_DISP" ] && ENV_CMD+=("DISPLAY=$ENV_DISP")',
                '  [ -n "$ENV_XAUTH" ] && ENV_CMD+=("XAUTHORITY=$ENV_XAUTH")',
                '  [ -n "$ENV_WAYLAND" ] && ENV_CMD+=("WAYLAND_DISPLAY=$ENV_WAYLAND" "MOZ_ENABLE_WAYLAND=1" "OZONE_PLATFORM_HINT=auto")',
                '  [ -n "$ENV_SESSION_TYPE" ] && ENV_CMD+=("XDG_SESSION_TYPE=$ENV_SESSION_TYPE")',
                '  [ -n "$ENV_DESKTOP" ] && ENV_CMD+=("XDG_CURRENT_DESKTOP=$ENV_DESKTOP")',
                '  [ -n "$ENV_DBUS" ] && ENV_CMD+=("DBUS_SESSION_BUS_ADDRESS=$ENV_DBUS")',
                '  if [ -n "$RUN_AS" ]; then',
                '    if command -v setsid >/dev/null 2>&1; then',
                '      setsid "$RUN_AS" -u "$TARGET_USER" -- "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "    else",
                '      nohup "$RUN_AS" -u "$TARGET_USER" -- "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "    fi",
                "  else",
                '    if command -v setsid >/dev/null 2>&1; then',
                '      setsid sudo -u "$TARGET_USER" "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "    else",
                '      nohup sudo -u "$TARGET_USER" "${ENV_CMD[@]}" "$BROWSER" "${URLS[@]}" </dev/null >/dev/null 2>&1 &',
                "    fi",
                "  fi",
                "  sleep 0.3",
                "fi",
            ]
        )

    return "\n".join(lines)


def check_host_connection(
    comp: Dict[str, str], user: str, password: str, port: int
) -> Tuple[str, str, str, int]:
    """Проверяет TCP-доступность порта и авторизацию SSH. Возвращает (label, status, details, ms)."""
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
    t0 = time.monotonic()

    try:
        with socket.create_connection((ip, port), timeout=2.5):
            pass
    except OSError as e:
        ms = int((time.monotonic() - t0) * 1000)
        return label, "offline", f"Недоступен ({e})", ms

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(
            hostname=ip,
            port=port,
            username=user,
            password=password if password else None,
            look_for_keys=True,
            allow_agent=True,
            timeout=4,
            banner_timeout=4,
            auth_timeout=4,
        )
        ms = int((time.monotonic() - t0) * 1000)
        return label, "online", "SSH OK", ms
    except paramiko.AuthenticationException:
        ms = int((time.monotonic() - t0) * 1000)
        return label, "auth_error", "Порт открыт, ошибка логина/пароля SSH", ms
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        return label, "ssh_error", str(e), ms
    finally:
        ssh.close()


def push_to_host(
    comp: Dict[str, str], user: str, password: str, port: int, script: str
) -> Tuple[str, bool, str]:
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
    script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    runner = f"bash -c 'echo \"$1\" | base64 -d | bash' _ {shlex.quote(script_b64)}"

    ssh = None
    last_err = "Неизвестная ошибка"
    try:
        for attempt in range(2):
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    hostname=ip,
                    port=port,
                    username=user,
                    password=password if password else None,
                    look_for_keys=True,
                    allow_agent=True,
                    timeout=5,
                    banner_timeout=5,
                    auth_timeout=5,
                )
                ssh = client
                break
            except paramiko.AuthenticationException as e:
                client.close()
                return label, False, f"Ошибка авторизации SSH: {e}"
            except (paramiko.SSHException, OSError, EOFError) as e:
                client.close()
                last_err = str(e)
                if attempt == 0:
                    time.sleep(1.0)
                    continue
                return label, False, last_err
            except Exception as e:
                client.close()
                return label, False, str(e)

        if ssh is None:
            return label, False, last_err

        if user == "root":
            stdin, stdout, stderr = ssh.exec_command(runner, timeout=60)
        elif password:
            cmd = f"sudo -S -p '' {runner}"
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=60)
            stdin.write(password + "\n")
            stdin.flush()
            stdin.channel.shutdown_write()
        else:
            cmd = f"sudo -n {runner}"
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=60)

        exit_code = stdout.channel.recv_exit_status()
        err_msg = stderr.read().decode("utf-8", errors="ignore").strip()
        if exit_code != 0:
            return label, False, err_msg or f"Код ошибки {exit_code}"
        return label, True, "OK"
    except Exception as e:
        return label, False, str(e)
    finally:
        if ssh is not None:
            ssh.close()


class ClassFilterApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"Контроль интернета в классе (v{APP_VERSION})")
        self.geometry("680x640")
        self.minsize(620, 560)

        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        self.cfg, self.config_load_error = load_config()
        self.is_busy = False
        self.last_failed: List[str] = []

        # Состояние таймера урока
        self.timer_deadline: Optional[float] = None
        self.timer_target_enabled: Optional[bool] = None
        self.timer_after_id: Optional[str] = None

        self._build_ui()
        self._refresh_ui_state()
        LOG.info("Запуск программы v%s (активный профиль: %s)", APP_VERSION, self.cfg.get("active_profile"))
        self.after(150, self._show_startup_warnings)
        if UPDATE_CHECK_URL:
            self.after(1000, self._start_update_check)

    def _show_startup_warnings(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            LOG.warning("Программа запущена от имени root")
            messagebox.showwarning(
                "Запуск от имени root",
                "Программа запущена от имени root.\n"
                "Настройки сохраняются в /root/.config/ вместо профиля учителя.\n"
                "Рекомендуется запускать её от обычного пользователя.",
            )
        if self.config_load_error:
            messagebox.showwarning(
                "Ошибка чтения конфигурации",
                f"Не удалось прочитать файл настроек:\n{CONFIG_FILE}\n\n"
                f"Причина: {self.config_load_error}\n\n"
                "Загружены настройки по умолчанию. При следующем сохранении старый файл будет сохранён как .bak.",
            )

    def _start_update_check(self):
        def worker():
            try:
                res = check_latest_version(UPDATE_CHECK_URL)
                if res:
                    new_ver, url = res
                    LOG.info("Доступна новая версия: %s (%s)", new_ver, url)
                    self.after(
                        0,
                        lambda: messagebox.showinfo(
                            "Доступно обновление",
                            f"Доступна новая версия программы: v{new_ver} (текущая: v{APP_VERSION}).\n\n{url}",
                        ),
                    )
            except Exception as e:
                LOG.info("Проверка обновлений не выполнена: %s", e)

        threading.Thread(target=worker, daemon=True).start()

    def _build_ui(self):
        self.mode_banner = tk.Label(
            self, text="", font=("Sans", 11, "bold"), fg="white", pady=9
        )
        self.mode_banner.pack(fill="x")

        main = ttk.Frame(self, padding=14)
        main.pack(fill="both", expand=True)

        # Строка выбора профиля кабинета и быстрой проверки связи
        prof_bar = ttk.Frame(main)
        prof_bar.pack(fill="x", pady=(0, 10))

        ttk.Label(prof_bar, text="Кабинет / профиль:", font=("Sans", 9, "bold")).pack(
            side="left", padx=(0, 6)
        )
        self.profile_var = tk.StringVar()
        self.profile_combo = ttk.Combobox(
            prof_bar, textvariable=self.profile_var, state="readonly", width=24
        )
        self.profile_combo.pack(side="left", padx=(0, 8))
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_changed)

        self.profile_count_label = ttk.Label(
            prof_bar, text="", foreground="#555555", font=("Sans", 9)
        )
        self.profile_count_label.pack(side="left")

        self.btn_check = ttk.Button(
            prof_bar, text="Проверить связь", command=self.check_connections
        )
        self.btn_check.pack(side="right")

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
            url_btns,
            text="Открыть сайт на всех ПК",
            command=self.open_site_on_all,
        )
        self.btn_open_all.pack(side="left", expand=True, fill="x", padx=(6, 0))

        ttk.Label(
            main,
            text="Белый список (разрешенные сайты — Shift / Ctrl для выбора нескольких):",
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

        v_scroll = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.listbox.yview
        )
        v_scroll.grid(row=0, column=1, sticky="ns")

        h_scroll = ttk.Scrollbar(
            list_frame, orient="horizontal", command=self.listbox.xview
        )
        h_scroll.grid(row=1, column=0, sticky="ew")

        self.listbox.config(
            yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set
        )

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
            mode_btns,
            text="Включить белый список",
            command=lambda: self.set_mode(True),
        )
        self.btn_lock.pack(side="left", expand=True, fill="x", padx=(0, 6))

        self.btn_unlock = ttk.Button(
            mode_btns,
            text="Открыть весь интернет",
            command=lambda: self.set_mode(False),
        )
        self.btn_unlock.pack(side="left", expand=True, fill="x", padx=(6, 0))

        # Панель таймера урока
        timer_frame = ttk.Frame(main)
        timer_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(timer_frame, text="Таймер (мин):").pack(side="left", padx=(0, 4))
        self.timer_min_var = tk.StringVar(value="45")
        self.timer_spin = ttk.Spinbox(
            timer_frame,
            from_=1,
            to=240,
            width=4,
            textvariable=self.timer_min_var,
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

        # Прогресс-бар операций
        self.progress_bar = ttk.Progressbar(main, mode="determinate", maximum=100, value=0)
        self.progress_bar.pack(fill="x", pady=(0, 6))

        bottom = ttk.Frame(main)
        bottom.pack(fill="x", pady=(2, 0))

        self.btn_settings = ttk.Button(
            bottom, text="Настройки ПК и SSH", command=self.open_settings
        )
        self.btn_settings.pack(side="left")

        self.btn_log = ttk.Button(
            bottom, text="Журнал", command=self.open_log_viewer
        )
        self.btn_log.pack(side="left", padx=(6, 0))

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
        timer_suffix = ""
        if self.timer_deadline is not None:
            rem = max(0, int(self.timer_deadline - time.monotonic()))
            mins, secs = divmod(rem, 60)
            hrs, mins = divmod(mins, 60)
            if hrs:
                timer_suffix = f"  •  Таймер: {hrs}:{mins:02d}:{secs:02d}"
            else:
                timer_suffix = f"  •  Таймер: {mins:02d}:{secs:02d}"

        if self.cfg["enabled"]:
            self.mode_banner.config(
                text=f"РЕЖИМ: ОГРАНИЧЕН (работает только белый список){timer_suffix}",
                bg="#c0392b",
            )
        else:
            self.mode_banner.config(
                text=f"РЕЖИМ: СВОБОДНЫЙ (открыт весь интернет){timer_suffix}",
                bg="#27ae60",
            )

    def _refresh_ui_state(self):
        active_name, prof = get_active_profile(self.cfg)
        profile_names = list(self.cfg["profiles"].keys())
        self.profile_combo["values"] = profile_names
        self.profile_var.set(active_name)
        comp_count = len([c for c in prof.get("computers", []) if str(c.get("ip", "")).strip()])
        self.profile_count_label.config(text=f"({comp_count} ПК)")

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
            self.status_label.config(
                text=f"Выбран профиль: {selected}", foreground="#444444"
            )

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
        ):
            btn.config(state=state)
        self.profile_combo.config(state="readonly" if enabled else "disabled")
        if self.timer_deadline is None:
            self.timer_spin.config(state="normal" if enabled else "disabled")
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
                "Неверное время", "Укажите длительность таймера от 1 до 240 минут."
            )
            return

        mode_str = self.timer_mode_var.get()
        start_enabled = mode_str == TIMER_MODE_LOCK_THEN_OPEN
        target_enabled = not start_enabled

        self.timer_deadline = time.monotonic() + minutes * 60
        self.timer_target_enabled = target_enabled
        self.btn_timer.config(text="Отменить таймер")
        self.timer_spin.config(state="disabled")
        self.timer_mode_combo.config(state="disabled")

        LOG.info(
            "Запущен таймер на %d мин (%s)",
            minutes,
            mode_str,
        )
        self.cfg["enabled"] = start_enabled
        save_config(self.cfg)
        self._refresh_ui_state()
        self.apply_to_class()
        self._timer_tick()

    def _timer_tick(self):
        if self.timer_deadline is None:
            return
        rem = self.timer_deadline - time.monotonic()
        if rem <= 0:
            if self.is_busy:
                # Дожидаемся завершения текущей операции, чтобы не потерять переключение
                self.timer_after_id = self.after(1000, self._timer_tick)
                return
            target = bool(self.timer_target_enabled)
            self._cancel_timer(silent=True)
            LOG.info(
                "Таймер завершён — автоматическое переключение режима (enabled=%s)",
                target,
            )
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
        domain = extract_domain(full_url)
        if not is_valid_domain(domain):
            messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.")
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
            domain = extract_domain(full_url)
            if not is_valid_domain(domain):
                messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.")
                return
            urls.append(full_url)
        else:
            sel = self.listbox.curselection()
            for idx in sel:
                u = normalize_url(self.listbox.get(idx))
                dom = extract_domain(u)
                if is_valid_domain(dom) and u not in urls:
                    urls.append(u)

        if not urls:
            messagebox.showwarning(
                "Нет ссылки",
                "Вставьте ссылку в поле выше или выберите один или несколько сайтов в белом списке.",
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
        self.cfg["whitelist"] = [
            item for item in self.cfg["whitelist"] if item not in to_remove
        ]
        save_config(self.cfg)
        LOG.info("Удалены сайты из белого списка (%d шт.)", len(to_remove))
        self._refresh_ui_state()
        self.apply_to_class()

    def clear_all_whitelist(self):
        if self.is_busy:
            return
        if not self.cfg["whitelist"]:
            return
        if not messagebox.askyesno(
            "Удалить все сайты",
            f"Удалить все сайты ({len(self.cfg['whitelist'])}) из белого списка?",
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
            title="Импорт белого списка",
            filetypes=[("TXT и XML файлы", "*.txt *.xml"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            items = parse_whitelist_file(path)
        except Exception as e:
            LOG.error("Ошибка импорта файла %s: %s", path, e)
            messagebox.showerror("Ошибка чтения", f"Не удалось прочитать файл:\n{e}")
            return

        if not items:
            messagebox.showwarning("Пустой файл", "Подходящие ссылки не найдены.")
            return

        if self.cfg["whitelist"]:
            ans = messagebox.askyesnocancel(
                "Импорт списка",
                f"Найдено ссылок: {len(items)}.\n\n"
                "Да — заменить текущий список\n"
                "Нет — добавить к текущему",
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
        LOG.info("Импортирован белый список из %s (%d ссылок)", os.path.basename(path), len(items))
        self._refresh_ui_state()
        self.apply_to_class()

    def export_whitelist(self):
        if self.is_busy:
            return
        if not self.cfg["whitelist"]:
            messagebox.showinfo("Пустой список", "Белый список пуст — экспортировать нечего.")
            return
        path = filedialog.asksaveasfilename(
            title="Экспорт белого списка",
            defaultextension=".txt",
            initialfile="whitelist.txt",
            filetypes=[("Текстовый файл", "*.txt"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            export_whitelist_file(path, self.cfg["whitelist"])
            LOG.info("Экспортирован белый список в %s (%d ссылок)", path, len(self.cfg["whitelist"]))
            self.status_label.config(
                text=f"Экспортировано ссылок: {len(self.cfg['whitelist'])}",
                foreground="#27ae60",
            )
        except Exception as e:
            LOG.error("Ошибка экспорта в %s: %s", path, e)
            messagebox.showerror("Ошибка записи", f"Не удалось сохранить файл:\n{e}")

    def set_mode(self, restrict: bool):
        if self.is_busy:
            return
        if self.timer_deadline is not None:
            self._cancel_timer()
        self.cfg["enabled"] = restrict
        save_config(self.cfg)
        LOG.info("Ручное переключение режима (enabled=%s)", restrict)
        self._refresh_ui_state()
        self.apply_to_class()

    def show_last_errors(self):
        if not self.last_failed:
            return
        details = "\n".join(self.last_failed[:20])
        if len(self.last_failed) > 20:
            details += f"\n... и еще {len(self.last_failed) - 20} (полный список в Журнале)"
        messagebox.showinfo("Ошибки на компьютерах", details)

    def _update_progress(self, done: int, total: int, label_prefix: str):
        self.progress_bar["maximum"] = max(1, total)
        self.progress_bar["value"] = done
        self.status_label.config(
            text=f"{label_prefix}: {done} / {total}...", foreground="#444444"
        )

    def check_connections(self):
        if self.is_busy:
            return
        prof_name, prof = get_active_profile(self.cfg)
        computers = [
            c for c in prof.get("computers", []) if str(c.get("ip", "")).strip()
        ]
        if not computers:
            messagebox.showwarning(
                "Нет компьютеров", "Добавьте компьютеры в таблице в настройках."
            )
            return

        self._set_controls_state(False)
        self._update_progress(0, len(computers), "Проверка связи")
        LOG.info("Проверка связи: профиль '%s' (%d ПК)", prof_name, len(computers))

        user = prof["ssh_user"]
        password = prof["ssh_password"]
        port = int(prof["ssh_port"])
        workers = max(1, min(15, len(computers)))

        def worker():
            results: List[Tuple[int, str, str, str, int]] = []
            done = 0
            with ThreadPoolExecutor(max_workers=workers) as pool:
                fut_map = {
                    pool.submit(check_host_connection, comp, user, password, port): idx
                    for idx, comp in enumerate(computers)
                }
                for fut in as_completed(fut_map):
                    idx = fut_map[fut]
                    label, status, details, ms = fut.result()
                    results.append((idx, label, status, details, ms))
                    done += 1
                    self.after(
                        0,
                        lambda d=done, t=len(computers): self._update_progress(
                            d, t, "Проверка связи"
                        ),
                    )
            results.sort(key=lambda x: x[0])
            self.after(0, lambda: self._on_check_done(prof_name, results))

        threading.Thread(target=worker, daemon=True).start()

    def _on_check_done(
        self, prof_name: str, results: List[Tuple[int, str, str, str, int]]
    ):
        self._set_controls_state(True)
        total = len(results)
        online = sum(1 for r in results if r[2] == "online")
        auth_err = sum(1 for r in results if r[2] in ("auth_error", "ssh_error"))
        offline = total - online - auth_err

        self.progress_bar["value"] = total
        color = "#27ae60" if online == total else "#c0392b"
        self.status_label.config(
            text=f"Связь ({prof_name}): онлайн {online} из {total}", foreground=color
        )
        LOG.info(
            "Проверка связи '%s': онлайн=%d, ошибки SSH=%d, офлайн=%d",
            prof_name,
            online,
            auth_err,
            offline,
        )
        for _, label, status, details, ms in results:
            if status != "online":
                LOG.warning("Связь [%s] %s: %s (%d мс)", status, label, details, ms)

        win = tk.Toplevel(self)
        win.title(f"Проверка связи — {prof_name}")
        win.geometry("620x420")
        win.minsize(520, 320)

        frame = ttk.Frame(win, padding=12)
        frame.pack(fill="both", expand=True)

        summary = f"Всего ПК: {total}   |   Онлайн (SSH OK): {online}   |   Ошибки SSH: {auth_err}   |   Офлайн: {offline}"
        ttk.Label(frame, text=summary, font=("Sans", 9, "bold")).pack(
            anchor="w", pady=(0, 8)
        )

        tbl_frame = ttk.Frame(frame)
        tbl_frame.pack(fill="both", expand=True)

        cols = ("host", "status", "ms", "details")
        tree = ttk.Treeview(tbl_frame, columns=cols, show="headings")
        tree.heading("host", text="Компьютер")
        tree.heading("status", text="Статус")
        tree.heading("ms", text="Время")
        tree.heading("details", text="Подробности")

        tree.column("host", width=180, anchor="w")
        tree.column("status", width=105, anchor="center")
        tree.column("ms", width=70, anchor="center")
        tree.column("details", width=230, anchor="w")

        tree.tag_configure("online", foreground="#1e8449")
        tree.tag_configure("auth_error", foreground="#b9770e")
        tree.tag_configure("ssh_error", foreground="#b9770e")
        tree.tag_configure("offline", foreground="#c0392b")

        status_titles = {
            "online": "ОНЛАЙН",
            "auth_error": "ОШИБКА SSH",
            "ssh_error": "ОШИБКА SSH",
            "offline": "ОФЛАЙН",
        }

        for _, label, status, details, ms in results:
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

        ttk.Button(frame, text="Закрыть", command=win.destroy).pack(
            anchor="e", pady=(8, 0)
        )

    def apply_to_class(self, open_urls: Optional[List[str]] = None):
        prof_name, prof = get_active_profile(self.cfg)
        computers = [
            c for c in prof.get("computers", []) if str(c.get("ip", "")).strip()
        ]
        if not computers:
            messagebox.showwarning(
                "Нет компьютеров", "Добавьте компьютеры в таблице в настройках."
            )
            return

        self._set_controls_state(False)
        self.last_failed = []
        if open_urls:
            label_prefix = (
                "Открываем сайт"
                if len(open_urls) == 1
                else f"Открываем сайты ({len(open_urls)})"
            )
        else:
            label_prefix = "Применяем политики"

        self._update_progress(0, len(computers), label_prefix)
        LOG.info(
            "Старт операции '%s' (профиль: %s, ПК: %d, enabled=%s, whitelist=%d)",
            label_prefix,
            prof_name,
            len(computers),
            self.cfg["enabled"],
            len(self.cfg["whitelist"]),
        )

        script = build_remote_script(
            self.cfg["whitelist"], self.cfg["enabled"], open_urls=open_urls
        )
        user = prof["ssh_user"]
        password = prof["ssh_password"]
        port = int(prof["ssh_port"])
        workers = max(1, min(15, len(computers)))

        def worker():
            ok_count = 0
            done = 0
            failed: List[str] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(
                        push_to_host,
                        comp,
                        user,
                        password,
                        port,
                        script,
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
                    self.after(
                        0,
                        lambda d=done, t=len(computers), p=label_prefix: self._update_progress(
                            d, t, p
                        ),
                    )

            self.after(
                0,
                lambda: self._on_apply_done(
                    prof_name, ok_count, len(computers), failed, bool(open_urls)
                ),
            )

        threading.Thread(target=worker, daemon=True).start()

    def _on_apply_done(
        self,
        prof_name: str,
        ok_count: int,
        total: int,
        failed: List[str],
        was_open: bool,
    ):
        self._set_controls_state(True)
        self.last_failed = failed
        self.progress_bar["value"] = total
        prefix = "Открыто на ПК" if was_open else "Обновлено ПК"
        if failed:
            self.status_label.config(
                text=f"{prefix}: {ok_count} из {total} (ошибки — нажмите)",
                foreground="#c0392b",
            )
            LOG.warning(
                "Завершено [%s] %s: %d из %d. Ошибок: %d",
                prof_name,
                prefix,
                ok_count,
                total,
                len(failed),
            )
            for err_line in failed:
                LOG.error("  %s", err_line)
        else:
            self.status_label.config(
                text=f"{prefix}: {ok_count} из {total}", foreground="#27ae60"
            )
            LOG.info("Завершено [%s] %s: %d из %d (без ошибок)", prof_name, prefix, ok_count, total)

        if ok_count == 0 and failed:
            sample = "\n".join(failed[:6])
            messagebox.showerror(
                "Ошибка выполнения",
                f"Ни один компьютер не выполнил команду.\nПримеры ошибок:\n{sample}",
            )

    def open_log_viewer(self):
        win = tk.Toplevel(self)
        win.title("Журнал действий")
        win.geometry("720x460")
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
                    tail = lines[-300:]
                    text_widget.insert("1.0", "".join(tail))
                    text_widget.see(tk.END)
                except OSError as e:
                    text_widget.insert("1.0", f"Не удалось прочитать журнал: {e}")
            else:
                text_widget.insert("1.0", "Журнал пока пуст.")

        def clear_log():
            if not messagebox.askyesno(
                "Очистить журнал", "Очистить содержимое файла журнала?", parent=win
            ):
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
        ttk.Button(btns, text="Очистить журнал", command=clear_log).pack(
            side="left", padx=(6, 0)
        )
        ttk.Button(btns, text="Закрыть", command=win.destroy).pack(side="right")

        load_lines()

    def open_settings(self):
        win = tk.Toplevel(self)
        win.title("Настройки кабинетов и SSH")
        win.geometry("600x600")
        win.minsize(550, 520)
        win.grab_set()

        working_profiles: Dict[str, dict] = json.loads(
            json.dumps(self.cfg["profiles"])
        )
        current_prof_name, _ = get_active_profile(self.cfg)
        state_holder = {"current": current_prof_name}

        frame = ttk.Frame(win, padding=14)
        frame.pack(fill="both", expand=True)

        # Управление профилями кабинетов
        prof_box = ttk.LabelFrame(frame, text="Профили кабинетов / групп ПК", padding=8)
        prof_box.pack(fill="x", pady=(0, 10))

        prof_var = tk.StringVar(value=current_prof_name)
        prof_combo = ttk.Combobox(
            prof_box,
            textvariable=prof_var,
            values=list(working_profiles.keys()),
            state="readonly",
        )
        prof_combo.pack(side="left", fill="x", expand=True, padx=(0, 6))

        ssh_box = ttk.LabelFrame(frame, text="Подключение SSH", padding=8)
        ssh_box.pack(fill="x", pady=(0, 10))
        ssh_box.columnconfigure(1, weight=1)

        ttk.Label(ssh_box, text="Логин SSH:").grid(
            row=0, column=0, sticky="w", padx=(0, 8), pady=3
        )
        user_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=user_var).grid(row=0, column=1, sticky="ew", pady=3)

        ttk.Label(ssh_box, text="Порт:").grid(
            row=0, column=2, sticky="w", padx=(12, 6), pady=3
        )
        port_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=port_var, width=7).grid(
            row=0, column=3, sticky="ew", pady=3
        )

        ttk.Label(ssh_box, text="Пароль SSH / sudo:").grid(
            row=1, column=0, sticky="w", padx=(0, 8), pady=3
        )
        pass_var = tk.StringVar()
        ttk.Entry(ssh_box, textvariable=pass_var, show="*").grid(
            row=1, column=1, columnspan=3, sticky="ew", pady=3
        )

        ttk.Label(
            frame,
            text="Список компьютеров учеников:",
            font=("Sans", 9, "bold"),
        ).pack(anchor="w")

        table_frame = ttk.Frame(frame)
        table_frame.pack(fill="both", expand=True, pady=(4, 8))

        columns = ("num", "name", "ip")
        tree = ttk.Treeview(
            table_frame, columns=columns, show="headings", selectmode="extended"
        )
        tree.heading("num", text="№")
        tree.heading("name", text="Имя")
        tree.heading("ip", text="IP-адрес")

        tree.column("num", width=50, minwidth=40, anchor="center", stretch=False)
        tree.column("name", width=210, minwidth=120, anchor="w")
        tree.column("ip", width=200, minwidth=130, anchor="w")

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

        ttk.Label(edit_frame, text="IP:").pack(side="left")
        ip_var = tk.StringVar()
        ip_entry = ttk.Entry(edit_frame, textvariable=ip_var, width=18)
        ip_entry.pack(side="left", padx=(4, 0), fill="x", expand=True)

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
                messagebox.showwarning(
                    "Ошибка", "Порт SSH должен быть числом от 1 до 65535.", parent=win
                )
                return False

            computers: List[Dict[str, str]] = []
            for item_id in tree.get_children():
                _, cname, cip = tree.item(item_id, "values")
                ip_clean = str(cip).strip()
                if ip_clean:
                    computers.append({"name": str(cname).strip(), "ip": ip_clean})

            working_profiles[p_name] = {
                "ssh_user": user_var.get().strip() or "student",
                "ssh_password": pass_var.get(),
                "ssh_port": port,
                "computers": computers,
            }
            return True

        def load_profile_to_form(p_name: str):
            state_holder["current"] = p_name
            prof_combo["values"] = list(working_profiles.keys())
            prof_var.set(p_name)
            p = working_profiles[p_name]
            user_var.set(p.get("ssh_user", "student"))
            pass_var.set(p.get("ssh_password", ""))
            port_var.set(str(p.get("ssh_port", 22)))
            for item_id in tree.get_children():
                tree.delete(item_id)
            for idx, comp in enumerate(p.get("computers", []), start=1):
                tree.insert(
                    "",
                    tk.END,
                    values=(idx, comp.get("name", f"ПК-{idx}"), comp.get("ip", "")),
                )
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
            new_name = simpledialog.askstring(
                "Новый профиль", "Введите название кабинета / группы ПК:", parent=win
            )
            if not new_name:
                return
            new_name = new_name.strip()
            if not new_name:
                return
            if new_name in working_profiles:
                messagebox.showwarning(
                    "Уже существует", f"Профиль «{new_name}» уже существует.", parent=win
                )
                return
            base = working_profiles[state_holder["current"]]
            working_profiles[new_name] = {
                "ssh_user": base.get("ssh_user", "student"),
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
                "Переименовать профиль",
                "Новое название профиля:",
                initialvalue=old_name,
                parent=win,
            )
            if not new_name:
                return
            new_name = new_name.strip()
            if not new_name or new_name == old_name:
                return
            if new_name in working_profiles:
                messagebox.showwarning(
                    "Уже существует", f"Профиль «{new_name}» уже существует.", parent=win
                )
                return
            # Сохраняем порядок профилей
            rebuilt: Dict[str, dict] = {}
            for k, v in working_profiles.items():
                rebuilt[new_name if k == old_name else k] = v
            working_profiles.clear()
            working_profiles.update(rebuilt)
            load_profile_to_form(new_name)

        def delete_profile():
            if len(working_profiles) <= 1:
                messagebox.showinfo(
                    "Нельзя удалить", "Должен оставаться хотя бы один профиль.", parent=win
                )
                return
            p_name = state_holder["current"]
            if not messagebox.askyesno(
                "Удалить профиль", f"Удалить профиль «{p_name}»?", parent=win
            ):
                return
            del working_profiles[p_name]
            next_name = next(iter(working_profiles.keys()))
            load_profile_to_form(next_name)

        prof_combo.bind("<<ComboboxSelected>>", on_prof_switch)
        ttk.Button(prof_box, text="Новый", command=create_profile).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(prof_box, text="Переим.", command=rename_profile).pack(
            side="left", padx=(0, 4)
        )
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
                messagebox.showwarning("Нет IP", "Введите IP-адрес компьютера.", parent=win)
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
                messagebox.showinfo(
                    "Выберите строку",
                    "Выберите один компьютер в таблице для изменения.",
                    parent=win,
                )
                return
            ip = ip_var.get().strip()
            if not ip:
                messagebox.showwarning("Нет IP", "IP-адрес не может быть пустым.", parent=win)
                return
            cur_num = tree.item(sel[0], "values")[0]
            name = name_var.get().strip() or f"ПК-{cur_num}"
            tree.item(sel[0], values=(cur_num, name, ip))

        def delete_rows():
            sel = tree.selection()
            if not sel:
                return
            for item_id in sel:
                tree.delete(item_id)
            renumber_rows()
            name_var.set("")
            ip_var.set("")

        def add_range_dialog():
            dlg = tk.Toplevel(win)
            dlg.title("Добавить диапазон ПК")
            dlg.geometry("380x190")
            dlg.resizable(False, False)
            dlg.grab_set()

            df = ttk.Frame(dlg, padding=12)
            df.pack(fill="both", expand=True)

            ttk.Label(df, text="Префикс имени (например, ПК-):").pack(anchor="w")
            pref_var = tk.StringVar(value="ПК-")
            ttk.Entry(df, textvariable=pref_var).pack(fill="x", pady=(2, 8))

            ttk.Label(
                df, text="Диапазон IP (192.168.1.101-130 или 192.168.1.0/24):"
            ).pack(anchor="w")
            rng_var = tk.StringVar(value="192.168.1.101-130")
            ttk.Entry(df, textvariable=rng_var).pack(fill="x", pady=(2, 12))

            def apply_range():
                ips = parse_ips(rng_var.get())
                if not ips:
                    messagebox.showwarning("Ошибка", "Укажите корректный диапазон IP.", parent=dlg)
                    return
                existing_ips = {tree.item(i, "values")[2] for i in tree.get_children()}
                prefix = pref_var.get()
                for ip in ips:
                    if ip in existing_ips:
                        continue
                    num = len(tree.get_children()) + 1
                    tree.insert("", tk.END, values=(num, f"{prefix}{num}", ip))
                    existing_ips.add(ip)
                dlg.destroy()

            ttk.Button(df, text="Добавить в таблицу", command=apply_range).pack(fill="x")

        ip_entry.bind("<Return>", lambda _: add_row())

        row_btns = ttk.Frame(frame)
        row_btns.pack(fill="x", pady=(0, 10))

        ttk.Button(row_btns, text="Добавить", command=add_row).pack(side="left", padx=(0, 5))
        ttk.Button(row_btns, text="Изменить", command=update_row).pack(side="left", padx=(0, 5))
        ttk.Button(row_btns, text="Удалить", command=delete_rows).pack(side="left", padx=(0, 5))
        ttk.Button(row_btns, text="Добавить диапазон...", command=add_range_dialog).pack(side="right")

        def save_and_close():
            if not stash_current_form():
                return
            self.cfg["profiles"] = working_profiles
            self.cfg["active_profile"] = state_holder["current"]
            save_config(self.cfg)
            LOG.info(
                "Сохранены настройки (профилей: %d, активный: %s)",
                len(working_profiles),
                self.cfg["active_profile"],
            )
            self._refresh_ui_state()
            win.destroy()

        ttk.Button(frame, text="Сохранить настройки", command=save_and_close).pack(fill="x")
        load_profile_to_form(current_prof_name)


if __name__ == "__main__":
    app = ClassFilterApp()
    app.mainloop()
