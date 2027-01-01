---
title: "htconv 0.4.4: denials inside LiteSpeed blocks are not lost"
description: "Denials inside IfModule LiteSpeed are converted to nginx, a note tells about a denial in a block of an unknown module, huge expressions are quick."
date: 2027-01-01T15:17:03+02:00
---
htconv 0.4.4 fixes how denials are converted from Apache to nginx. If your `.htaccess` has an `<IfModule LiteSpeed>` block
with denials, convert it again: the LiteSpeed Cache plugin, for example, closes its log files in such a block.

**Fixed:**

- Denials inside `<IfModule LiteSpeed>`: rules and redirects that answer 403, 404 or 410 and access restrictions are now
  converted. They used to be left out without a warning. The other lines of the block, such as the cache settings, are
  not converted, and a note says so.
- The same denial in a block of another unknown module is not converted, but now a note tells about it.
- The blocks `<IfModule mod_access.c>` and `<IfModule mod_auth.c>` are left from Apache 1.3 and 2.0 and do nothing in the
  Apache of today. The converter no longer closes the folder because of them and writes a note about a denial inside.
- Rules with a huge regular expression are converted quickly and without extra memory.

[Changelog](/changelog.html) · [The 0.4.4 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.4)
