#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME="class-filter"
VER="2.0.4"
SRC=""
TOP="$HOME/rpmbuild"
EMBED_KEY=0
DO_INSTALL=0
CUSTOM_KEY=""

for arg in "$@"; do
  case "$arg" in
    --no-key) EMBED_KEY=0 ;;
    --embed-key) EMBED_KEY=1 ;;
    --install) DO_INSTALL=1 ;;
    -*) echo "Неизвестный флаг: $arg" >&2; exit 1 ;;
    *) EMBED_KEY=1; CUSTOM_KEY="$arg" ;;
  esac
done

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    su -c "$(printf '%q ' "$@")" root
  fi
}

install_first_dnf() {
  local check_cmd="$1"
  shift
  if eval "$check_cmd" >/dev/null 2>&1; then
    return 0
  fi
  if ! command -v dnf >/dev/null 2>&1; then
    return 1
  fi
  for pkg in "$@"; do
    echo "Автоустановка зависимости: $pkg ..."
    if run_root dnf install -y "$pkg"; then
      if eval "$check_cmd" >/dev/null 2>&1; then
        return 0
      fi
    fi
  done
  return 1
}

# 1. Ищем исходник рядом со скриптом
SRC="$SCRIPT_DIR/class_filter.py"
if [ ! -f "$SRC" ]; then
  echo "Ошибка: положите class_filter.py рядом со скриптом в $SCRIPT_DIR"
  exit 1
fi

SRC_VER=$(sed -n 's/^APP_VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$SRC" | head -n1)
echo "Используется исходник: $SRC (APP_VERSION=${SRC_VER:-не определена})"
if [ -n "$SRC_VER" ] && [ "$SRC_VER" != "$VER" ]; then
  echo "Ошибка: версия исходника ($SRC_VER) не совпадает с версией скрипта сборки ($VER)!"
  echo "Положите рядом со скриптом class_filter.py версии $VER."
  exit 1
fi

ICON_SRC=""
for ext in png jpg jpeg webp PNG JPG JPEG WEBP; do
  if [ -f "$SCRIPT_DIR/icon.$ext" ]; then
    ICON_SRC="$SCRIPT_DIR/icon.$ext"
    break
  fi
done

if [ -z "$ICON_SRC" ]; then
  echo "Ошибка: положите файл иконки icon.png или icon.jpg рядом со скриптом в $SCRIPT_DIR"
  exit 1
fi

# 2. Проверяем и доустанавливаем минимальные системные зависимости (БЕЗ paramiko и pip!)
echo "Проверка зависимостей (rpm-build, tkinter, openssh-clients, pillow)..."

if ! command -v rpmbuild >/dev/null 2>&1; then
  install_first_dnf "command -v rpmbuild" rpm-build || {
    echo "Ошибка: не удалось установить rpm-build."
    exit 1
  }
fi

if ! /usr/bin/python3 -c "import tkinter" >/dev/null 2>&1; then
  install_first_dnf '/usr/bin/python3 -c "import tkinter"' tkinter3 python3-tkinter python3-tk || {
    echo "Ошибка: не удалось установить tkinter."
    exit 1
  }
fi

if ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
  install_first_dnf "command -v ssh && command -v ssh-keygen" openssh-clients || {
    echo "Ошибка: не удалось установить openssh-clients."
    exit 1
  }
fi

if ! /usr/bin/python3 -c "from PIL import Image" >/dev/null 2>&1; then
  install_first_dnf '/usr/bin/python3 -c "from PIL import Image"' python3-pillow python3-PIL || true
fi

rm -rf "$TOP/BUILD/$NAME-$VER" "$TOP/BUILDROOT/$NAME-$VER-"* "$TOP/SPECS/$NAME.spec" \
       "$TOP/SOURCES/$NAME-"* "$TOP/RPMS/noarch/$NAME-$VER-"*
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

tr -d '\r' < "$SRC" | sed '1{/^#!/d}' > "$TOP/SOURCES/class_filter.py"
if [ ! -f "$SCRIPT_DIR/class_filter_core.py" ]; then
  echo "Ошибка: не найден модуль $SCRIPT_DIR/class_filter_core.py"
  exit 1
fi
cp "$SCRIPT_DIR/class_filter_core.py" "$TOP/SOURCES/class_filter_core.py"

if /usr/bin/python3 -c "from PIL import Image" 2>/dev/null; then
  /usr/bin/python3 - "$ICON_SRC" "$TOP/SOURCES/class-filter.png" << 'PY'
import sys
from PIL import Image

src, dst = sys.argv[1], sys.argv[2]
res = getattr(Image, "Resampling", Image).LANCZOS
img = Image.open(src).convert("RGBA").resize((256, 256), res)
img.save(dst, "PNG")
PY
elif command -v convert >/dev/null 2>&1; then
  convert "$ICON_SRC" -resize 256x256! "$TOP/SOURCES/class-filter.png"
else
  cp "$ICON_SRC" "$TOP/SOURCES/class-filter.png"
fi

# 3. Публичный ключ учителя встраивается ТОЛЬКО по явному запросу
#    (--embed-key или явный путь к .pub). По умолчанию собирается универсальный пакет.
: > "$TOP/SOURCES/default_teacher_key.pub"
if [ "$EMBED_KEY" -eq 1 ]; then
  KEY_SRC=""
  if [ -n "$CUSTOM_KEY" ]; then
    if [ -f "$CUSTOM_KEY" ]; then
      KEY_SRC="$CUSTOM_KEY"
    else
      echo "Ошибка: файл ключа $CUSTOM_KEY не найден"
      exit 1
    fi
  elif [ -f "$SCRIPT_DIR/teacher_key.pub" ]; then
    KEY_SRC="$SCRIPT_DIR/teacher_key.pub"
  elif [ -f "$HOME/.config/class-filter/id_ed25519.pub" ]; then
    KEY_SRC="$HOME/.config/class-filter/id_ed25519.pub"
  fi

  if [ -n "$KEY_SRC" ] && grep -Eq '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-)' "$KEY_SRC"; then
    tr -d '\r' < "$KEY_SRC" | grep -E '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-)' > "$TOP/SOURCES/default_teacher_key.pub"
    echo "В пакет встроен публичный ключ учителя: $KEY_SRC"
  else
    echo "Внимание: --embed-key задан, но подходящий публичный ключ не найден; пакет собран без ключа."
  fi
else
  echo "Универсальный пакет без встроенного ключа учителя (по умолчанию)."
fi

# 4. Зависимости RPM: только python3, openssh-clients, openssh-server, sudo и tkinter
REQS="python3, openssh-clients, openssh-server, sudo"
TK_FILE=$(/usr/bin/python3 -c "import tkinter; print(tkinter.__file__)" 2>/dev/null || true)
if [ -n "$TK_FILE" ]; then
  TK_PKG=$(rpm -qf --qf '%{NAME}\n' "$TK_FILE" 2>/dev/null || true)
  if [ -n "$TK_PKG" ] && [[ "$REQS" != *"$TK_PKG"* ]]; then
    REQS="$REQS, $TK_PKG"
  fi
fi
echo "Зависимости в RPM (Requires): $REQS"

cat << 'LINT' > "$TOP/SOURCES/$NAME.rpmlintrc"
addFilter("non-standard-group")
addFilter("no-manual-page-for-binary")
addFilter("no-documentation")
addFilter("no-packager-tag")
addFilter("spelling-error")
addFilter("dangerous-command-in-")
addFilter("invalid-url")
addFilter("non-executable-script")
addFilter("script-without-shebang")
addFilter("zero-length")
LINT

cat << EOF > "$TOP/SPECS/$NAME.spec"
Name:           $NAME
Version:        $VER
Release:        1
Summary:        Контроль интернета в компьютерном классе (Учитель и Ученик, нативный OpenSSH)
Group:          Networking/Other
License:        MIT
URL:            https://github.com/W3rtok/class-filter
BuildArch:      noarch
AutoReq:        no
Requires:       $REQS
Source0:        class_filter.py
Source1:        class-filter.png
Source2:        default_teacher_key.pub
Source3:        class_filter_core.py
EOF

cat << 'EOF' >> "$TOP/SPECS/$NAME.spec"

%description
Единая программа контроля интернета в компьютерном классе для М ОС (ROSA Linux).
Использует нативный OpenSSH без сторонних Python-библиотек, автоматически отключает
UseDNS и GSSAPI на компьютерах учеников и поддерживает автоподхват адресов .local.

%install
mkdir -p %{buildroot}/usr/share/class-filter
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/sbin
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/apps
mkdir -p %{buildroot}/usr/share/pixmaps

install -m 644 %{SOURCE0} %{buildroot}/usr/share/class-filter/class_filter.py
install -m 644 %{SOURCE3} %{buildroot}/usr/share/class-filter/class_filter_core.py
install -m 644 %{SOURCE2} %{buildroot}/usr/share/class-filter/default_teacher_key.pub
install -m 644 %{SOURCE1} %{buildroot}/usr/share/icons/hicolor/256x256/apps/class-filter.png
install -m 644 %{SOURCE1} %{buildroot}/usr/share/pixmaps/class-filter.png

cat << 'WRAP' > %{buildroot}/usr/bin/class-filter
#!/bin/sh
exec /usr/bin/python3 /usr/share/class-filter/class_filter.py "$@"
WRAP
chmod 755 %{buildroot}/usr/bin/class-filter

cat << 'AGENT' > %{buildroot}/usr/sbin/class-filter-apply
#!/bin/sh
exec /usr/bin/python3 /usr/share/class-filter/class_filter.py --agent "$@"
AGENT
chmod 755 %{buildroot}/usr/sbin/class-filter-apply

/usr/bin/python3 %{SOURCE0} --print-ssh-wrapper > %{buildroot}/usr/sbin/class-filter-ssh-wrap
chmod 755 %{buildroot}/usr/sbin/class-filter-ssh-wrap

cat << 'DESK' > %{buildroot}/usr/share/applications/class-filter.desktop
[Desktop Entry]
Type=Application
Name=Контроль интернета
Comment=Управление интернетом в классе (Учитель / Ученик)
Exec=/usr/bin/class-filter
Icon=/usr/share/icons/hicolor/256x256/apps/class-filter.png
Terminal=false
Categories=Education;Network;Utility;
DESK

%post
touch -c /usr/share/icons/hicolor >/dev/null 2>&1 || true
gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true

for dir in /home/*; do
  [ -d "$dir" ] || continue
  user=$(basename "$dir")
  id "$user" >/dev/null 2>&1 || continue
  desk=""
  if command -v xdg-user-dir >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    desk=$(runuser -u "$user" -- xdg-user-dir DESKTOP 2>/dev/null || true)
  fi
  if [ -z "$desk" ] || [ "$desk" = "$dir" ] || [ ! -d "$desk" ]; then
    if [ -f "$dir/.config/user-dirs.dirs" ]; then
      rel=$(sed -n 's/^XDG_DESKTOP_DIR="\$HOME\/\([^"]*\)"/\1/p' "$dir/.config/user-dirs.dirs" | head -n1)
      [ -n "$rel" ] && [ -d "$dir/$rel" ] && desk="$dir/$rel"
    fi
  fi
  if [ -z "$desk" ] || [ ! -d "$desk" ]; then
    for cand in "$dir/Рабочий стол" "$dir/Desktop"; do
      if [ -d "$cand" ] && [ ! -L "$cand" ]; then
        desk="$cand"
        break
      fi
    done
  fi
  if [ -n "$desk" ] && [ -d "$desk" ] && [ ! -L "$desk" ]; then
    cp -f /usr/share/applications/class-filter.desktop "$desk/Контроль_интернета.desktop"
    chown --reference="$dir" "$desk/Контроль_интернета.desktop"
    chmod 755 "$desk/Контроль_интернета.desktop"
  fi
  rm -f "$dir/.cache/icon-cache.kcache" >/dev/null 2>&1 || true
  if command -v kbuildsycoca5 >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    runuser -u "$user" -- kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
  fi
  if command -v kbuildsycoca6 >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    runuser -u "$user" -- kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
  fi
done

%postun
if [ "$1" -eq 0 ]; then
  touch -c /usr/share/icons/hicolor >/dev/null 2>&1 || true
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  for dir in /home/*; do
    [ -d "$dir" ] || continue
    user=$(basename "$dir")
    id "$user" >/dev/null 2>&1 || continue
    if command -v xdg-user-dir >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      desk=$(runuser -u "$user" -- xdg-user-dir DESKTOP 2>/dev/null || true)
      [ -n "$desk" ] && [ "$desk" != "$dir" ] && rm -f "$desk/Контроль_интернета.desktop"
    fi
    if [ -f "$dir/.config/user-dirs.dirs" ]; then
      rel=$(sed -n 's/^XDG_DESKTOP_DIR="\$HOME\/\([^"]*\)"/\1/p' "$dir/.config/user-dirs.dirs" | head -n1)
      [ -n "$rel" ] && rm -f "$dir/$rel/Контроль_интернета.desktop"
    fi
    rm -f "$dir/Desktop/Контроль_интернета.desktop" "$dir/Рабочий стол/Контроль_интернета.desktop"
    rm -f "$dir/.cache/icon-cache.kcache" >/dev/null 2>&1 || true
    if command -v kbuildsycoca5 >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      runuser -u "$user" -- kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
    fi
    if command -v kbuildsycoca6 >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      runuser -u "$user" -- kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
    fi
  done

  rm -f /etc/sudoers.d/class-filter-student
  rm -f /usr/sbin/class-filter-ssh-wrap
  rm -f /etc/ssh/sshd_config.d/89-class-filter-fast.conf /etc/ssh/sshd_config.d/90-class-filter.conf
  rm -f /var/lib/class-filter-student/.ssh/authorized_keys
  rm -f /etc/class-filter/role.json
  if id classfilter >/dev/null 2>&1; then
    userdel -r classfilter >/dev/null 2>&1 || true
  fi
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
fi

%files
/usr/share/class-filter
/usr/bin/class-filter
/usr/sbin/class-filter-apply
/usr/sbin/class-filter-ssh-wrap
/usr/share/applications/class-filter.desktop
/usr/share/icons/hicolor/256x256/apps/class-filter.png
/usr/share/pixmaps/class-filter.png
EOF

rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/$NAME.spec"

RPM_FILE=$(find "$TOP/RPMS/noarch" -maxdepth 1 -name "${NAME}-${VER}-*.rpm" | head -n1)
if [ -z "$RPM_FILE" ]; then
  echo "Ошибка: собранный RPM-файл не найден в $TOP/RPMS/noarch"
  exit 1
fi

OUT_RPM="$HOME/$(basename "$RPM_FILE")"
cp -f "$RPM_FILE" "$OUT_RPM"
echo "Готово: $OUT_RPM"

if [ "$DO_INSTALL" -eq 1 ]; then
  echo "Устанавливаю собранный пакет $OUT_RPM..."
  if rpm -q "$NAME" >/dev/null 2>&1 && [ "$(rpm -q --qf '%{VERSION}' "$NAME" 2>/dev/null || true)" = "$VER" ]; then
    run_root dnf reinstall -y "$OUT_RPM"
  else
    run_root dnf install -y "$OUT_RPM"
  fi
  echo "Программа установлена и готова к запуску."
fi
