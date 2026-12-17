#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/class_filter.py"
NAME="class-filter"
VER="1.2"
TOP="$HOME/rpmbuild"

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "Ошибка: не установлен rpmbuild. Выполните: sudo dnf install -y rpm-build"
  exit 1
fi

if [ ! -f "$SRC" ]; then
  echo "Ошибка: файл $SRC не найден"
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
  echo "Ошибка: положите файл иконки icon.png или icon.jpg в папку $SCRIPT_DIR"
  exit 1
fi

rm -rf "$TOP/BUILD/$NAME-$VER" "$TOP/BUILDROOT" "$TOP/RPMS" "$TOP/SPECS/$NAME.spec"
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

# Убираем возможные Windows-переносы строк и первую строку shebang,
# чтобы файл с правами 644 не вызывал замечаний rpmlint
tr -d '\r' < "$SRC" | sed '1{/^#!/d}' > "$TOP/SOURCES/class_filter.py"

# Конвертируем иконку в PNG 256x256 с сохранением прозрачности и пропорций
if python3 -c "from PIL import Image" 2>/dev/null; then
  python3 - "$ICON_SRC" "$TOP/SOURCES/class-filter.png" << 'PY'
import sys
from PIL import Image

src, dst = sys.argv[1], sys.argv[2]
res = getattr(Image, "Resampling", Image).LANCZOS
img = Image.open(src).convert("RGBA")
img.thumbnail((256, 256), res)
canvas = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
canvas.paste(img, ((256 - img.width) // 2, (256 - img.height) // 2))
canvas.save(dst, "PNG")
PY
elif command -v convert >/dev/null 2>&1; then
  convert "$ICON_SRC" -resize 256x256 -background none -gravity center -extent 256x256 "$TOP/SOURCES/class-filter.png"
else
  cp "$ICON_SRC" "$TOP/SOURCES/class-filter.png"
fi

# Автоматически подбираем точные имена пакетов зависимостей в МОС
REQS="python3"
for mod in paramiko tkinter; do
  f=$(python3 -c "import $mod; print($mod.__file__)" 2>/dev/null || true)
  pkg=""
  if [ -n "$f" ]; then
    pkg=$(rpm -qf --qf '%{NAME}\n' "$f" 2>/dev/null || true)
  fi
  if [ -n "$pkg" ] && [[ "$REQS" != *"$pkg"* ]]; then
    REQS="$REQS, $pkg"
  fi
done

# Явно добавляем стандартные имена, если они установлены, но не попали в REQS
for fallback in python3-paramiko python3-tkinter; do
  if [[ "$REQS" != *"$fallback"* ]] && rpm -q "$fallback" >/dev/null 2>&1; then
    REQS="$REQS, $fallback"
  fi
done

echo "Зависимости пакета: $REQS"

# Конфиг rpmlint для локального пакета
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
LINT

cat << EOF > "$TOP/SPECS/$NAME.spec"
Name:           $NAME
Version:        $VER
Release:        1
Summary:        Контроль интернета в компьютерном классе
Group:          Networking/Other
License:        MIT
URL:            https://github.com/W3rtok/class-filter
BuildArch:      noarch
AutoReq:        no
Requires:       $REQS
Source0:        class_filter.py
Source1:        class-filter.png

%description
Программа для управления белым списком сайтов и запуска ссылок на ПК учеников по SSH.

%install
mkdir -p %{buildroot}/usr/share/class-filter
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/apps
mkdir -p %{buildroot}/usr/share/pixmaps

install -m 644 %{SOURCE0} %{buildroot}/usr/share/class-filter/class_filter.py
install -m 644 %{SOURCE1} %{buildroot}/usr/share/icons/hicolor/256x256/apps/class-filter.png
install -m 644 %{SOURCE1} %{buildroot}/usr/share/pixmaps/class-filter.png

cat << 'WRAP' > %{buildroot}/usr/bin/class-filter
#!/bin/sh
exec /usr/bin/python3 /usr/share/class-filter/class_filter.py "\$@"
WRAP
chmod 755 %{buildroot}/usr/bin/class-filter

cat << 'DESK' > %{buildroot}/usr/share/applications/class-filter.desktop
[Desktop Entry]
Type=Application
Name=Контроль интернета
Comment=Управление доступом в интернет в классе
Exec=/usr/bin/class-filter
Icon=/usr/share/icons/hicolor/256x256/apps/class-filter.png
Terminal=false
Categories=Education;Network;Utility;
DESK

%post
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications >/dev/null 2>&1 || true

for dir in /home/*; do
  [ -d "\$dir" ] || continue
  user=\$(basename "\$dir")
  id "\$user" >/dev/null 2>&1 || continue
  for desk in "\$dir/Рабочий стол" "\$dir/Desktop"; do
    if [ -d "\$desk" ] && [ ! -L "\$desk" ]; then
      cp -f /usr/share/applications/class-filter.desktop "\$desk/Контроль_интернета.desktop"
      sed -i 's|^Icon=.*|Icon=/usr/share/icons/hicolor/256x256/apps/class-filter.png|' "\$desk/Контроль_интернета.desktop" 2>/dev/null || true
      chown --reference="\$dir" "\$desk/Контроль_интернета.desktop"
      chmod 755 "\$desk/Контроль_интернета.desktop"
      if command -v kbuildsycoca5 >/dev/null 2>&1; then
        runuser -u "\$user" -- kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
      fi
      if command -v kbuildsycoca6 >/dev/null 2>&1; then
        runuser -u "\$user" -- kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
      fi
      break
    fi
  done
done

%postun
if [ "\$1" -eq 0 ]; then
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  for dir in /home/*; do
    rm -f "\$dir/Desktop/Контроль_интернета.desktop" "\$dir/Рабочий стол/Контроль_интернета.desktop"
    user=\$(basename "\$dir")
    id "\$user" >/dev/null 2>&1 || continue
    if command -v kbuildsycoca5 >/dev/null 2>&1; then
      runuser -u "\$user" -- kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
    fi
    if command -v kbuildsycoca6 >/dev/null 2>&1; then
      runuser -u "\$user" -- kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
    fi
  done
fi

%files
/usr/share/class-filter
/usr/bin/class-filter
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

cp -f "$RPM_FILE" "$HOME/"
echo "Готово: $HOME/$(basename "$RPM_FILE")"