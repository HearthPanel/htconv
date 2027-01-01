---
title: "htconv 0.4.3: nginx directives are read the way nginx reads them"
description: "A curly brace inside a word no longer stops a conversion from nginx to Apache, and deeply nested IfModule blocks are converted at once."
date: 2027-01-01T13:12:37+02:00
---
htconv 0.4.3 fixes how rules are read in both directions. If your earlier rules were converted and work, there is no need
to convert them again.

**Fixed:**

- From nginx to Apache: a word with `}` inside, such as `rewrite ^/a}b$ /c;`. nginx accepts such a line, but the
  converter answered with an error. It now reads directives the way nginx itself does.
- What nginx would not accept, such as `{2}` in an unquoted regular expression, is still forgiven and converted as
  before.
- The line number in the notes: after a line that ends with a backslash inside a word it was one too small.
- From Apache to nginx: an `.htaccess` with deeply nested `<IfModule>` blocks of an unknown module could take very long
  to convert. It is now ready at once.

[Changelog](/changelog.html) · [The 0.4.3 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.3)
