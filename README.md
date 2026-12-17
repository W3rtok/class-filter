# class-filter

Управление доступом в интернет в компьютерном классе на МОС 12 (ROSA Linux).

## Что делает

- Ведёт белый список сайтов (URL).
- Применяет политики `URLBlocklist`/`URLAllowlist` к Chromium-подобным браузерам
  (Chromium, Chromium-Gost, Yandex Browser, Google Chrome) на ПК учеников по SSH.
- Может открыть указанный сайт на всех ПК класса одной кнопкой.
- Режимы: «ограничен» (только белый список) и «свободный» (весь интернет).

## Ограничения

- Фильтрация работает только на уровне браузера (политики Chromium).
  Firefox, `curl`, `wget`, мессенджеры и т.п. не ограничиваются.
- Требуется SSH-доступ к ПК учеников (логин/пароль или ключ).
- Требуется `sudo` без пароля или пароль sudo, совпадающий с SSH-паролем.

## Варианты установки

Требования: python3, python3-tkinter, python3-paramiko, rpm-build.
```bash
sudo dnf install -y python3 python3-tkinter python3-paramiko rpm-build
```

### 1. Собрать и установить RPM из репозитория (рекомендуется)

```bash
git clone https://github.com/W3rtok/class-filter.git
cd class-filter
chmod +x build-rpm.sh
./build-rpm.sh
sudo dnf install ~/class-filter-1.2-1.noarch.rpm
```

Если dnf ругается на неподписанный пакет:
```bash
sudo dnf install --nogpgcheck ~/class-filter-1.2-1.noarch.rpm
```

### 2. Установить готовый RPM без сборки

```bash
sudo dnf install ~/class-filter-1.2-1.noarch.rpm
```

или:

```bash
sudo rpm -Uvh ~/class-filter-1.2-1.noarch.rpm
```

### 3. Установка через графический менеджер пакетов МОС

-Откройте файловый менеджер (Dolphin) и найдите скачанный .rpm.
-Двойной клик — откроется штатный установщик пакетов.
-Нажмите «Установить» и введите пароль администратора.
-Либо откройте «Пакеты» (rpmdrake / «Установка и удаление программ») →
«Файл → Установить из файла» и укажите путь к .rpm.

### 4. Запуск без установки (из исходников)

```bash
git clone https://github.com/W3rtok/class-filter.git
cd class-filter
python3 class_filter.py
```

### 5. Скачать архивом (без git)

```bash
curl -L https://github.com/W3rtok/class-filter/archive/refs/heads/main.tar.gz | tar xz
cd class-filter-main
python3 class_filter.py
```

## Подготовка ПК учеников

Учительская машина управляет ученическими по SSH, поэтому лучше всего использовать в компьютерном классе, в котором настроена программа "Управление компьютерным классом". 