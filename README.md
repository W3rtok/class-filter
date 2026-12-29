# class-filter

Единое приложение для контроля интернета в компьютерном классе на базе **МОС 12 (ROSA Linux)**.

Версия **2.0.2** работает на **нативном OpenSSH** (без `paramiko`, `pynacl` и `pip`), поддерживает роли **«Учитель»** и **«Ученик»**, автоматически настраивает быстрый `sshd` (`UseDNS no`), скрытую учётную запись агента и автоподхват ПК по `<hostname>.local`.

## Возможности

- Белый список сайтов (URL), импорт TXT/XML, экспорт TXT.
- Политики Chromium (`URLBlocklist`/`URLAllowlist`) и Firefox (`WebsiteFilter`) для браузеров: Chromium, Chromium-Gost, Yandex Browser, Google Chrome, Firefox.
- Единый бинарник для ролей **«Компьютер учителя»** и **«Компьютер ученика»**.
- Автонастройка `sshd` на ученике: `UseDNS no`, `GSSAPIAuthentication no`, `Match User classfilter`, отключение пароля после привязки ключа.
- Автопоиск ПК в подсети и опрос по SSH.
- Автоподхват динамического IP: `<hostname>.local` через `avahi-daemon`.
- Профили кабинетов, таймер урока, проверка связи, журнал действий.
- Поддержка кириллических доменов (`.рф`) через punycode.

## Ограничения

- Фильтрация работает на уровне браузера. `curl`, `wget`, мессенджеры, торренты и т.п. не ограничиваются.
- Нужен SSH-доступ: ключ учителя или временный пароль привязки.
- Политики применяются к новым вкладкам или после перезапуска браузера.
- Целевая ОС — МОС 12 (ROSA Linux).

## Роли ПК

### Компьютер учителя

- Хранит конфиг, белый список, профили и ключ `~/.config/class-filter/id_ed25519`.
- Управляет ПК учеников по SSH.

### Компьютер ученика

- Создаёт скрытого пользователя `classfilter`.
- Настраивает `sshd_config`: `UseDNS no`, `GSSAPIAuthentication no`, `Match User classfilter`.
- Строгий `sudoers`: `classfilter ALL=(root) NOPASSWD: /usr/sbin/class-filter-apply --apply`.
- Устанавливает ключ учителя в `/var/lib/class-filter-student/.ssh/authorized_keys` с опциями `command="/usr/sbin/class-filter-ssh-wrap",no-pty,...` — через ключ доступны только опрос статуса, применение политик и установка ключа, без shell.
- Включает `avahi-daemon`, открывает `ssh` и `mdns` в брандмауэре.
- Роль хранится в `/etc/class-filter/role.json`.

Переключение роли на лету — кнопка **«Сменить роль»** в главном окне.

## Установка

### Вариант 1. Собрать и установить RPM (рекомендуется)

```bash
git clone https://github.com/W3rtok/class-filter.git
cd class-filter
chmod +x build-rpm.sh
./build-rpm.sh --install
```

Флаги:

- по умолчанию собирается **универсальный пакет без вшитого ключа учителя**;
- `--embed-key` — вшить публичный ключ из `teacher_key.pub` рядом со скриптом или `~/.config/class-filter/id_ed25519.pub`;
- `<путь_к_teacher_key.pub>` — вшить конкретный ключ;
- `--no-key` — оставить без ключа (флаг сохранён для совместимости);
- `--install` — сразу установить собранный RPM.

Если `dnf` ругается на неподписанный пакет:

```bash
sudo dnf install --nogpgcheck ~/class-filter-2.0.2-1.noarch.rpm
```

### Вариант 2. Установить готовый RPM без сборки

```bash
sudo dnf install ~/class-filter-2.0.2-1.noarch.rpm
```

или:

```bash
sudo rpm -Uvh ~/class-filter-2.0.2-1.noarch.rpm
```

### Вариант 3. Установка через графический менеджер пакетов МОС

1. Откройте Dolphin и найдите `.rpm`.
2. Двойной клик — откроется установщик.
3. Нажмите «Установить».

Либо «Пакеты» (rpmdrake) → «Файл → Установить из файла».

### Вариант 4. Запуск без установки

```bash
git clone https://github.com/W3rtok/class-filter.git
cd class-filter
python3 class_filter.py
```

Требования:

```bash
sudo dnf install -y python3 tkinter3 openssh-clients openssh-server sudo
```

### Вариант 5. Скачать архивом (без git)

```bash
curl -L https://github.com/W3rtok/class-filter/archive/refs/heads/main.tar.gz | tar xz
cd class-filter-main
python3 class_filter.py
```

### Вариант 6. Клонировать конкретную версию (тег)

```bash
git clone --branch v2.0.2 https://github.com/W3rtok/class-filter.git
cd class-filter
```

## Подготовка класса

### 1. ПК учителя

1. Установите пакет.
2. Запустите «Контроль интернета».
3. Введите пароль администратора.
4. Выберите роль «Компьютер учителя».
5. «Настройки ПК и SSH» → «Ключ SSH...» → «Создать / пересоздать ключ».
6. При необходимости сохраните `teacher_key.pub` на флешку.
7. «Найти ПК в классе...» → выберите подсеть → «Найти ПК» → добавьте ПК.
8. «Проверить связь» → все ПК должны быть в статусе ОНЛАЙН.

### 2. ПК учеников

**Способ A (флешка):**

1. Установите пакет.
2. Запустите «Контроль интернета».
3. Выберите роль «Компьютер ученика».
4. «Загрузить ключ учителя (.pub)...» → укажите файл.

**Способ B (без флешки):**

1. Роль «Компьютер ученика».
2. «Пароль привязки SSH...» → задайте временный пароль.
3. На ПК учителя: «Ключ SSH...» → «Развернуть ключ на ПК этого кабинета».
4. На ученике: «Пароль привязки SSH...» → «Отключить вход по паролю».

### 3. Проверка на ученике

```bash
systemctl is-active sshd || systemctl is-active ssh
sudo sshd -T | grep -E 'usedns|gssapiauthentication'
id classfilter
cat /etc/sudoers.d/class-filter-student
sudo cat /var/lib/class-filter-student/.ssh/authorized_keys
```

### 4. Проверка с ПК учителя

```bash
ssh -o BatchMode=yes classfilter@<ip-ученика> \
  sudo -n /usr/sbin/class-filter-apply --status
```

Ожидаемый вывод:

```json
{"agent": "class-filter-student", "version": "2.0.2", "hostname": "mos-xxxx", "active_user": "student"}
```

## Настройка программы

1. Запустите «Контроль интернета».
2. Введите пароль администратора.
3. Выберите роль «Компьютер учителя».
4. Вставьте ссылку и нажмите «Добавить в белый список».
5. Переключайте режим кнопками «Включить белый список» / «Открыть весь интернет».
6. «Открыть сайт на всех ПК» — браузер откроется в сессии ученика.
7. «Журнал» — последние 300 записей лога.
8. «Проверить связь» — диагностика всех ПК активного профиля.

Конфиг: `~/.config/class_filter_config.json` (права `0600`, резервная копия `.bak`).
Журнал: `~/.local/share/class-filter/class-filter.log`.
Доверенные ключи ПК: `~/.config/class-filter/known_hosts` (права `0600`).

### Защита от подмены ПК (хостовые ключи SSH)

При первом подключении к ПК ученика отпечаток его SSH-ключа сохраняется в `~/.config/class-filter/known_hosts`. Если ключ уже известного ПК изменится (например, подмена IP или переустановка системы), подключение будет **отклонено**, а в списке появится статус «КЛЮЧ ПК ИЗМЕНИЛСЯ».

Просмотреть отпечатки и сбросить доверие для конкретного ПК можно кнопкой **«Ключи ПК»** в главном окне режима учителя. Сбрасывайте доверие только после того, как убедились, что это действительно новый/переустановленный ПК, а не другой компьютер в сети.

Имя `<hostname>` и адрес `<hostname>.local` сохраняются в профиль **только после проверки**, что mDNS-имя отдаёт тот же отпечаток ключа, что и доверенный IP. При автопоиске пароль по умолчанию **не** отправляется найденным SSH-портам; для первичной привязки по паролю предусмотрен отдельный флажок с подтверждением.

## Сборка RPM

```bash
./build-rpm.sh [--embed-key|--no-key] [--install] [путь_к_teacher_key.pub]
```

Скрипт:

- проверяет/доустанавливает `rpm-build`, `tkinter`, `openssh-clients`, `python3-pillow`;
- ищет `class_filter.py` рядом с собой;
- сверяет `APP_VERSION` с версией скрипта (`2.0.2`);
- создаёт врапперы `/usr/bin/class-filter`, `/usr/sbin/class-filter-apply` и `/usr/sbin/class-filter-ssh-wrap`;
- обновляет кэш иконок/меню KDE (`kbuildsycoca5`/`6`), кладёт ярлык на рабочий стол;
- при полном удалении (`$1 -eq 0`) убирает блоки `class-filter-*` из `sshd_config`, `sudoers`, `authorized_keys`, `role.json`, обёртку и пользователя `classfilter`.

Имя файла: `class-filter-2.0.2-1.noarch.rpm`.

## Структура репозитория

```
.
├── class_filter.py
├── build-rpm.sh
├── icon.png
├── README.md
└── LICENSE
```

## Частые проблемы

**`ModuleNotFoundError: No module named 'tkinter'`**  
```bash
sudo dnf install -y tkinter3
```

**`bash: ./build-rpm.sh: Отказано в доступе`**  
```bash
chmod +x build-rpm.sh
```

**`bad interpreter: /bin/bash^M`**  
```bash
sed -i 's/\r$//' build-rpm.sh
```

**ПК ученика не находится при сканировании**  
Проверьте роль «Ученик», `systemctl status sshd`, `sudo sshd -T | grep -E 'usedns|gssapi'`, правильность подсети.

**`Permission denied (publickey)`**  
Не установлен ключ учителя — «Загрузить ключ учителя (.pub)...» или «Развернуть ключ...».

**«КЛЮЧ ПК ИЗМЕНИЛСЯ» / `REMOTE HOST IDENTIFICATION HAS CHANGED`**  
Отпечаток SSH-ключа ПК не совпадает с сохранённым (защита от подмены). Убедитесь, что IP не достался другому ПК и система не переустанавливалась, затем нажмите «Ключи ПК» → «Забыть выбранный» (или удалите `~/.config/class-filter/known_hosts`).

**На ученике не запускается браузер**  
Ученик должен быть в активной графической сессии; браузер установлен; см. «Журнал».

**Иконка на рабочем столе не та**  
```bash
kbuildsycoca5 --noincremental   # или kbuildsycoca6
```

**После удаления пакета остаётся пользователь `classfilter` (при обновлении с прежних версий)**  
При полном удалении пакет сам вызывает `userdel -r classfilter`. Если учётка осталась от старой версии:
```bash
sudo userdel -r classfilter
```

## Лицензия

MIT — см. файл [LICENSE](LICENSE).