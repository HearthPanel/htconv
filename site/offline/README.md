# htconv offline

The .htaccess ⇄ nginx converter from https://htconv.dev, for use without a network. The page makes no requests
outside this folder. The “report a wrong conversion” form is not included: there is nowhere to send it.

## Run

Browsers do not run this page from `file://` (module scripts and WebAssembly are blocked for local files), so serve
the folder with any static web server and open the address it prints. For example, from this folder:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

then open http://127.0.0.1:8000/ (Russian: http://127.0.0.1:8000/ru/). Other options: `npx serve .`,
`php -S 127.0.0.1:8000`, `busybox httpd -f -p 8000`. Any server works: no special settings are needed.

License: Apache License 2.0 — `LICENSE` and `NOTICE` next to this file.

---

# htconv офлайн

Конвертер .htaccess ⇄ nginx с https://htconv.dev для работы без сети. Страница не обращается никуда, кроме этой
папки. Формы «Перевод неверный?» нет: отправлять отчёт некуда.

## Запуск

Из `file://` браузеры такую страницу не запускают (модульные скрипты и WebAssembly для локальных файлов запрещены),
поэтому папку нужно отдать любым статическим веб-сервером и открыть адрес, который он покажет. Например, из этой
папки:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

и откройте http://127.0.0.1:8000/ru/ (английская версия — http://127.0.0.1:8000/). Подойдут и `npx serve .`,
`php -S 127.0.0.1:8000`, `busybox httpd -f -p 8000` — особых настроек сервер не требует.

Лицензия: Apache License 2.0 — файлы `LICENSE` и `NOTICE` рядом.
