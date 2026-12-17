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

## Установка

### Вариант 1: собрать RPM из исходников

```bash
git clone https://github.com/W3rtok/class-filter.git
cd class-filter
chmod +x build-rpm.sh
./build-rpm.sh
sudo dnf install ~/class-filter-1.1-1.noarch.rpm