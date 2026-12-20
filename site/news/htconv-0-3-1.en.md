---
title: "htconv 0.3.1: fixes for converting back to .htaccess"
description: "Password-protected sites, error pages and cache lifetimes convert back correctly; the README and the changelog in Russian."
date: 2026-12-19T13:21:56+02:00
---
htconv 0.3.1 is a bugfix release. It changes what you get when you convert nginx back to `.htaccess`, most of all the
converter's own nginx output (a second round).

**Fixed:**

- a location without a password inside a password-protected site no longer turns a directory listing into 401: Apache
  looks up a missing `index.php` with a subrequest, and the subrequest now skips the password, as in the first round;
- an error page or an index file with a location of its own no longer gets the headers of the location the request
  came from (for example `Cache-Control: no-store` of `/api/` on `/404.html`);
- `expires` of a location comes back as `Header always set Cache-Control max-age=…` instead of a note.

**In Russian.** The README and the changelog now have Russian versions, kept in step with the English ones by tests;
release archives include both. The changelog is also on the site.

[Changelog](/changelog.html) · [The 0.3.1 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.3.1)
