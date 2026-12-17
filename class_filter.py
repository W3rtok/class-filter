#!/usr/bin/env python3
from __future__ import annotations

import base64
import json
import os
import threading
import tkinter as tk
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import paramiko

CONFIG_FILE = os.path.expanduser("~/.config/class_filter_config.json")

DEFAULT_CONFIG = {
    "ssh_user": "student",
    "ssh_password": "",
    "ssh_port": 22,
    "computers": [
        {"name": "ПК-1", "ip": "192.168.1.101"},
    ],
    "whitelist": [],
    "enabled": True,
}


def parse_ips(raw_text: str) -> List[str]:
    """Поддерживает одиночные IP (192.168.1.10) и диапазоны (192.168.1.101-130)."""
    ips: List[str] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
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


def parse_whitelist_file(path: str) -> List[str]:
    """Читает список ссылок из TXT или XML файла."""
    raw_items: List[str] = []
    if path.lower().endswith(".xml"):
        root = ET.parse(path).getroot()
        for elem in root.iter():
            if elem.text and elem.text.strip():
                raw_items.append(elem.text.strip())
            for k, v in elem.attrib.items():
                if (
                    k.lower() in ("url", "href", "link", "domain", "site", "value")
                    and v.strip()
                ):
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
        if dom and "." in dom and url not in result:
            result.append(url)
    return result


def to_punycode(domain: str) -> str:
    """Конвертирует кириллические домены (.рф) в punycode."""
    try:
        return domain.encode("idna").decode("ascii")
    except Exception:
        return domain


def load_config() -> dict:
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            cfg = {**DEFAULT_CONFIG, **data}

            if "computers" not in data and "ips_text" in data:
                old_ips = parse_ips(str(data.get("ips_text", "")))
                cfg["computers"] = [
                    {"name": f"ПК-{idx}", "ip": ip}
                    for idx, ip in enumerate(old_ips, start=1)
                ]

            cfg["whitelist"] = [
                normalize_url(item)
                for item in cfg.get("whitelist", [])
                if str(item).strip()
            ]
            return cfg
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_CONFIG))


def save_config(cfg: dict) -> None:
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


def build_remote_script(
    whitelist_entries: List[str],
    enabled: bool,
    open_urls: Optional[List[str]] = None,
) -> str:
    unique_domains: List[str] = []
    for entry in whitelist_entries:
        dom = to_punycode(extract_domain(entry))
        if dom and dom not in unique_domains:
            unique_domains.append(dom)

    if enabled:
        chromium_policy = {
            "URLBlocklist": ["*"],
            "URLAllowlist": ["localhost", "127.0.0.1"] + unique_domains,
        }
    else:
        chromium_policy = {"URLBlocklist": [], "URLAllowlist": []}

    chr_b64 = base64.b64encode(
        json.dumps(chromium_policy, indent=2).encode("utf-8")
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
    ]

    if open_urls:
        urls_payload = "\n".join(open_urls)
        urls_b64 = base64.b64encode(urls_payload.encode("utf-8")).decode("ascii")
        lines.extend(
            [
                "sleep 6",
                "URLS=()",
                f'while IFS= read -r u; do [ -n "$u" ] && URLS+=("$u"); done < <(echo "{urls_b64}" | base64 -d)',
                'BROWSER=""',
                "for b in yandex-browser yandex-browser-stable yandex-browser-corporate yandex-browser-beta chromium-browser-stable chromium-browser chromium chromium-gost google-chrome google-chrome-stable firefox xdg-open; do",
                '  if command -v "$b" >/dev/null 2>&1; then',
                '    BROWSER=$(command -v "$b")',
                "    break",
                "  fi",
                "done",
                'if [ -z "$BROWSER" ]; then',
                '  echo "Браузер не найден" >&2',
                "  exit 1",
                "fi",
                'if [ "$(basename "$BROWSER")" = "xdg-open" ]; then',
                '  URLS=("${URLS[0]}")',
                "fi",
                'TARGET_USER=""',
                'TARGET_UID=""',
                'TARGET_DISP=""',
                "if command -v loginctl >/dev/null 2>&1; then",
                "  for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do",
                '    props=$(loginctl show-session "$sid" -p State -p Type -p Name -p User -p Display 2>/dev/null || true)',
                "    state=$(printf '%s\\n' \"$props\" | sed -n 's/^State=//p' | head -n1)",
                "    stype=$(printf '%s\\n' \"$props\" | sed -n 's/^Type=//p' | head -n1)",
                '    if [ "$state" = "active" ] && { [ "$stype" = "x11" ] || [ "$stype" = "wayland" ]; }; then',
                "      TARGET_USER=$(printf '%s\\n' \"$props\" | sed -n 's/^Name=//p' | head -n1)",
                "      TARGET_UID=$(printf '%s\\n' \"$props\" | sed -n 's/^User=//p' | head -n1)",
                "      TARGET_DISP=$(printf '%s\\n' \"$props\" | sed -n 's/^Display=//p' | head -n1)",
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
                'CANDIDATE_PIDS=""',
                "for proc in plasmashell kwin_x11 kwin_wayland startplasma-x11 startplasma-wayland gnome-shell xfce4-session yandex_browser chromium chromium-browser; do",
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
                '  [ -z "$ENV_DISP" ] && [ -n "$d" ] && ENV_DISP="$d"',
                '  [ -z "$ENV_WAYLAND" ] && [ -n "$w" ] && ENV_WAYLAND="$w"',
                '  [ -z "$ENV_XAUTH" ] && [ -n "$xa" ] && [ -r "$xa" ] && ENV_XAUTH="$xa"',
                '  [ -z "$ENV_DBUS" ] && [ -n "$db" ] && ENV_DBUS="$db"',
                '  if { [ -n "$ENV_DISP" ] && [ -n "$ENV_XAUTH" ]; } || [ -n "$ENV_WAYLAND" ]; then',
                '    [ -n "$ENV_DBUS" ] && break',
                "  fi",
                "done",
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
                '  [ -n "$ENV_WAYLAND" ] && SR_ARGS+=("--setenv=WAYLAND_DISPLAY=$ENV_WAYLAND")',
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
                '  [ -n "$ENV_WAYLAND" ] && ENV_CMD+=("WAYLAND_DISPLAY=$ENV_WAYLAND")',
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


def push_to_host(
    comp: Dict[str, str], user: str, password: str, port: int, script: str
) -> Tuple[str, bool, str]:
    ip = comp["ip"]
    label = f"{comp['name']} ({ip})" if comp.get("name") else ip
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
            timeout=5,
            banner_timeout=5,
            auth_timeout=5,
        )
        script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        inner_cmd = f"echo {script_b64} | base64 -d | bash"

        if user == "root":
            cmd = f"bash -c '{inner_cmd}'"
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=20)
        elif password:
            cmd = f"sudo -S -p '' bash -c '{inner_cmd}'"
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=20)
            stdin.write(password + "\n")
            stdin.flush()
            stdin.channel.shutdown_write()
        else:
            cmd = f"sudo -n bash -c '{inner_cmd}'"
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=20)

        exit_code = stdout.channel.recv_exit_status()
        err_msg = stderr.read().decode("utf-8", errors="ignore").strip()
        if exit_code != 0:
            return label, False, err_msg or f"Код ошибки {exit_code}"
        return label, True, "OK"
    except Exception as e:
        return label, False, str(e)
    finally:
        ssh.close()


class ClassFilterApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Контроль интернета в классе")
        self.geometry("640x550")
        self.minsize(580, 480)

        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        self.cfg = load_config()
        self.is_busy = False
        self.last_failed: List[str] = []

        self._build_ui()
        self._refresh_ui_state()

    def _build_ui(self):
        self.mode_banner = tk.Label(
            self, text="", font=("Sans", 11, "bold"), fg="white", pady=9
        )
        self.mode_banner.pack(fill="x")

        main = ttk.Frame(self, padding=14)
        main.pack(fill="both", expand=True)

        ttk.Label(
            main,
            text="Вставьте полную ссылку (например, https://resh.edu.ru/subject/1/):",
            font=("Sans", 9, "bold"),
        ).pack(anchor="w")

        self.url_entry = ttk.Entry(main, font=("Sans", 10))
        self.url_entry.pack(fill="x", pady=(5, 6))
        self.url_entry.bind("<Return>", lambda _: self.add_and_apply())

        url_btns = ttk.Frame(main)
        url_btns.pack(fill="x", pady=(0, 12))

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
            list_btns, text="Удалить все сайты", command=self.clear_all_whitelist
        )
        self.btn_del_all.pack(side="left", padx=(6, 0))

        self.btn_import = ttk.Button(
            list_btns, text="Импорт (TXT / XML)", command=self.import_whitelist
        )
        self.btn_import.pack(side="right")

        ttk.Separator(main, orient="horizontal").pack(fill="x", pady=6)

        mode_btns = ttk.Frame(main)
        mode_btns.pack(fill="x", pady=(6, 10))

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

        bottom = ttk.Frame(main)
        bottom.pack(fill="x", pady=(4, 0))

        self.btn_settings = ttk.Button(
            bottom, text="Настройки ПК и SSH", command=self.open_settings
        )
        self.btn_settings.pack(side="left")

        self.status_label = ttk.Label(
            bottom,
            text="Готово к работе",
            foreground="#444444",
            font=("Sans", 9),
            cursor="hand2",
        )
        self.status_label.pack(side="right")
        self.status_label.bind("<Button-1>", lambda _: self.show_last_errors())

    def _refresh_ui_state(self):
        self.listbox.delete(0, tk.END)
        for site in self.cfg["whitelist"]:
            self.listbox.insert(tk.END, site)

        if self.cfg["enabled"]:
            self.mode_banner.config(
                text="РЕЖИМ: ОГРАНИЧЕН (работает только белый список)",
                bg="#c0392b",
            )
        else:
            self.mode_banner.config(
                text="РЕЖИМ: СВОБОДНЫЙ (открыт весь интернет)",
                bg="#27ae60",
            )

    def _set_controls_state(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        for btn in (
            self.btn_add,
            self.btn_open_all,
            self.btn_del,
            self.btn_del_all,
            self.btn_import,
            self.btn_lock,
            self.btn_unlock,
            self.btn_settings,
        ):
            btn.config(state=state)
        self.is_busy = not enabled

    def add_and_apply(self):
        if self.is_busy:
            return
        full_url = normalize_url(self.url_entry.get())
        domain = extract_domain(full_url)
        if not domain or "." not in domain:
            messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.")
            return

        if full_url not in self.cfg["whitelist"]:
            self.cfg["whitelist"].append(full_url)
        self.cfg["enabled"] = True
        save_config(self.cfg)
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
            if not domain or "." not in domain:
                messagebox.showwarning("Неверная ссылка", "Введите корректный адрес сайта.")
                return
            urls.append(full_url)
        else:
            sel = self.listbox.curselection()
            for idx in sel:
                u = normalize_url(self.listbox.get(idx))
                dom = extract_domain(u)
                if dom and "." in dom and u not in urls:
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
        self.cfg["whitelist"] = []
        save_config(self.cfg)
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
        self._refresh_ui_state()
        self.apply_to_class()

    def set_mode(self, restrict: bool):
        if self.is_busy:
            return
        self.cfg["enabled"] = restrict
        save_config(self.cfg)
        self._refresh_ui_state()
        self.apply_to_class()

    def show_last_errors(self):
        if not self.last_failed:
            return
        details = "\n".join(self.last_failed[:15])
        if len(self.last_failed) > 15:
            details += f"\n... и еще {len(self.last_failed) - 15}"
        messagebox.showinfo("Ошибки на компьютерах", details)

    def apply_to_class(self, open_urls: Optional[List[str]] = None):
        computers = [
            c for c in self.cfg.get("computers", []) if str(c.get("ip", "")).strip()
        ]
        if not computers:
            messagebox.showwarning(
                "Нет компьютеров", "Добавьте компьютеры в таблице в настройках."
            )
            return

        self._set_controls_state(False)
        self.last_failed = []
        if open_urls:
            if len(open_urls) == 1:
                action_text = f"Открываем сайт на {len(computers)} ПК..."
            else:
                action_text = (
                    f"Открываем сайты ({len(open_urls)}) на {len(computers)} ПК..."
                )
        else:
            action_text = f"Применяем к {len(computers)} ПК..."
        self.status_label.config(text=action_text, foreground="#444444")

        script = build_remote_script(
            self.cfg["whitelist"], self.cfg["enabled"], open_urls=open_urls
        )

        def worker():
            ok_count = 0
            failed: List[str] = []
            with ThreadPoolExecutor(max_workers=40) as pool:
                futures = [
                    pool.submit(
                        push_to_host,
                        comp,
                        self.cfg["ssh_user"],
                        self.cfg["ssh_password"],
                        int(self.cfg["ssh_port"]),
                        script,
                    )
                    for comp in computers
                ]
                for fut in as_completed(futures):
                    label, ok, msg = fut.result()
                    if ok:
                        ok_count += 1
                    else:
                        failed.append(f"{label}: {msg}")

            self.after(
                0,
                lambda: self._on_apply_done(
                    ok_count, len(computers), failed, bool(open_urls)
                ),
            )

        threading.Thread(target=worker, daemon=True).start()

    def _on_apply_done(
        self, ok_count: int, total: int, failed: List[str], was_open: bool
    ):
        self._set_controls_state(True)
        self.last_failed = failed
        prefix = "Открыто на ПК" if was_open else "Обновлено ПК"
        if failed:
            self.status_label.config(
                text=f"{prefix}: {ok_count} из {total} (ошибки — нажмите)",
                foreground="#c0392b",
            )
        else:
            self.status_label.config(
                text=f"{prefix}: {ok_count} из {total}", foreground="#27ae60"
            )

        if ok_count == 0 and failed:
            sample = "\n".join(failed[:6])
            messagebox.showerror(
                "Ошибка выполнения",
                f"Ни один компьютер не выполнил команду.\nПримеры ошибок:\n{sample}",
            )

    def open_settings(self):
        win = tk.Toplevel(self)
        win.title("Настройки сети и SSH")
        win.geometry("560x540")
        win.minsize(520, 480)
        win.grab_set()

        frame = ttk.Frame(win, padding=14)
        frame.pack(fill="both", expand=True)

        ssh_box = ttk.LabelFrame(frame, text="Подключение SSH", padding=8)
        ssh_box.pack(fill="x", pady=(0, 10))
        ssh_box.columnconfigure(1, weight=1)

        ttk.Label(ssh_box, text="Логин SSH:").grid(
            row=0, column=0, sticky="w", padx=(0, 8), pady=3
        )
        user_var = tk.StringVar(value=self.cfg["ssh_user"])
        ttk.Entry(ssh_box, textvariable=user_var).grid(row=0, column=1, sticky="ew", pady=3)

        ttk.Label(ssh_box, text="Порт:").grid(
            row=0, column=2, sticky="w", padx=(12, 6), pady=3
        )
        port_var = tk.StringVar(value=str(self.cfg["ssh_port"]))
        ttk.Entry(ssh_box, textvariable=port_var, width=7).grid(
            row=0, column=3, sticky="ew", pady=3
        )

        ttk.Label(ssh_box, text="Пароль SSH / sudo:").grid(
            row=1, column=0, sticky="w", padx=(0, 8), pady=3
        )
        pass_var = tk.StringVar(value=self.cfg["ssh_password"])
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

        def renumber_rows():
            for idx, item_id in enumerate(tree.get_children(), start=1):
                vals = tree.item(item_id, "values")
                tree.item(item_id, values=(idx, vals[1], vals[2]))

        for idx, comp in enumerate(self.cfg.get("computers", []), start=1):
            tree.insert(
                "",
                tk.END,
                values=(idx, comp.get("name", f"ПК-{idx}"), comp.get("ip", "")),
            )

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
            dlg.geometry("360x185")
            dlg.resizable(False, False)
            dlg.grab_set()

            df = ttk.Frame(dlg, padding=12)
            df.pack(fill="both", expand=True)

            ttk.Label(df, text="Префикс имени (например, ПК-):").pack(anchor="w")
            pref_var = tk.StringVar(value="ПК-")
            ttk.Entry(df, textvariable=pref_var).pack(fill="x", pady=(2, 8))

            ttk.Label(
                df, text="Диапазон IP (например, 192.168.1.101-130):"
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
            try:
                port = int(port_var.get().strip())
            except ValueError:
                messagebox.showwarning("Ошибка", "Порт должен быть числом.", parent=win)
                return

            computers: List[Dict[str, str]] = []
            for item_id in tree.get_children():
                _, name, ip = tree.item(item_id, "values")
                ip_clean = str(ip).strip()
                if ip_clean:
                    computers.append({"name": str(name).strip(), "ip": ip_clean})

            self.cfg["ssh_user"] = user_var.get().strip()
            self.cfg["ssh_password"] = pass_var.get()
            self.cfg["ssh_port"] = port
            self.cfg["computers"] = computers
            save_config(self.cfg)
            win.destroy()

        ttk.Button(frame, text="Сохранить настройки", command=save_and_close).pack(fill="x")


if __name__ == "__main__":
    app = ClassFilterApp()
    app.mainloop()