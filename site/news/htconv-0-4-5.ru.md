---
title: "htconv 0.4.5 и hp-migrate: теперь переезжают и сайты целиком"
description: "Открыта наша программа для переноса сайтов между панелями хостинга, hp-migrate. На страницах и в README htconv есть ссылки на неё; переводчик правил прежний."
date: 2027-01-02T10:00:00+02:00
---
Сегодня мы открыли [hp-migrate](https://hearthpanel.ru/migrate/) — бесплатную консольную программу, которая переносит сайты целиком
между панелями хостинга: Plesk, HestiaCP, FASTPANEL, CloudPanel, ISPmanager, cPanel, Virtualmin и HearthPanel. Она забирает файлы, базы
данных, задания cron, сертификаты и почтовые ящики, а `.htaccess` переводит в nginx тем же ядром, что и htconv.

Если нужно перевести правила одного сайта, достаточно htconv. Если сайт переезжает на другой сервер вместе с файлами и базами, берите
hp-migrate.

В htconv 0.4.5 добавлены ссылки на другие наши проекты: на страницах и в README. Переводчик правил не менялся, заново ничего
преобразовывать не нужно.

[hp-migrate на GitHub](https://github.com/HearthPanel/hp-migrate) · [Журнал изменений](/changelog.html) · [Выпуск 0.4.5 на GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.5)
