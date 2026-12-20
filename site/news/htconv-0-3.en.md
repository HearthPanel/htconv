---
title: "htconv 0.3: what's new since the first release"
description: "Localized notes, a faster site, more rules converted automatically, and round trips that no longer grow."
date: 2026-12-19T12:05:44+02:00
---
htconv converts `.htaccess` rules to nginx configuration and back — on the website or from the command line. Since
the first release we have shipped 0.2 and 0.3; here are the highlights.

**Notes in your language.** Converter notes and comments in the output are now in English or Russian. On the website
the language follows the page; on the command line use `--lang` or your system locale.

**A faster website.** The converter core now runs in the background, so the page is ready and responsive while the
core is still loading. The mobile Lighthouse score went from 91 to 100.

**More converted automatically:**

- common CMS rules are shorter: the "file does not exist" front controller of WordPress, Laravel and CodeIgniter is a
  single `if (!-e …)`, and the redirect to `https://www.` needs no helper variables;
- header sets like h5bp's (content types, cache lifetimes) convert from nginx back to `.htaccess`;
- `return 204` converts from nginx to `.htaccess` (`[R=204]`), and for 200, 202 and similar responses a note explains
  how Apache answers differently;
- `SSLRequireSSL` converts: a plain-HTTP request gets 403 before any other rules, as in Apache.

**Notes with a line to paste.** Where a rule cannot be moved one-to-one, the note tells you what to add:
`SetEnv` → `fastcgi_param` for PHP, `php_value` → the site's PHP settings.

**Stable round trips.** `.htaccess` → nginx → `.htaccess` used to grow on every round: Contao went from 27 to 45 to
53 nginx variables. Now it is 27 → 25 → 25, and SilverStripe 5 → 6 → 6.

**Fixes.** A redirect to `%{REQUEST_URI}` no longer decodes part of the path, a `%{ENV:BASE}/$1` target no longer
gets an extra `/`, and the note about the query string of a directory redirect appears once per file instead of on
every rule.

The full list is in the [CHANGELOG on GitHub](https://github.com/HearthPanel/htconv/blob/main/CHANGELOG.md). htconv
is free and open source (Apache-2.0); if it saved you time, you can support the project on
[Ko-fi](https://ko-fi.com/coderanton).

[Open the converter](/) · [The 0.3 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.3.0)
