---
title: "htconv 0.3.2: the command line help in your language, a quieter second round"
description: "The usage line and flag defaults of htconv convert in Russian; converting the converter's own .htaccess back to nginx without extra notes."
date: 2026-12-20T17:16:14+02:00
---
htconv 0.3.2 is a small bugfix release for the command line tool and for converting `.htaccess` back to nginx.

**Fixed:**

- `htconv convert -h` and a wrong flag print the usage line in the language of the output —
  `Usage: htconv convert [flags] PATH|-` or `Использование: htconv convert [ключи] ПУТЬ|-` — instead of Go's English
  `Usage of convert:`; the Russian help also shows flag defaults in Russian, `(по умолчанию …)`;
- converting the converter's own `.htaccess` back to nginx is quiet: its subrequest rules are dropped without a note,
  as nginx has no subrequests, and there is no note on `%2F` in the path. Only the converter's exact forms are
  recognized: a rule of your site on `IS_SUBREQ` still gets its note.

[Changelog](/changelog.html) · [The 0.3.2 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.3.2)
