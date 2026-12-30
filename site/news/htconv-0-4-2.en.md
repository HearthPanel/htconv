---
title: "htconv 0.4.2: scripts with unusual names no longer show their source"
description: "Files that SetHandler or ForceType ran as PHP or passed to an application are closed in nginx with a note; escaped signs in the target of RewriteRule are read as in Apache."
date: 2026-12-30T12:24:08+02:00
---
htconv 0.4.2 fixes one important thing. **If your `.htaccess` has `SetHandler` or `ForceType` inside `<Files>` or
`<FilesMatch>`, convert it again.**

**Fixed:**

- Files that these directives ran as PHP, for example `.inc` or a script named just `api`. nginx does not run such files:
  it sent them as text, together with everything written in them. They are now closed (403), as the files of `AddHandler`
  already were, and a note names them. If visitors need such a script, add a `location` that passes it to PHP-FPM.
- Files whose requests `SetHandler "proxy:http://…"` passed to an application are closed in the same way. The note asks for
  a `location` with `proxy_pass` for them.
- The target of a `RewriteRule` with escaped signs, such as `https\:\/\/example\.com\/a\?b\=1`. cPanel writes
  redirects this way. They now lead to the same address as in Apache.

If the old rules are already in use, check the passwords and keys kept in such files: visitors could have read them.

[Changelog](/changelog.html) · [The 0.4.2 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.2)
