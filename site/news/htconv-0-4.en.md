---
title: "htconv 0.4: denials and passwords are converted more strictly"
description: "A rule that closes something and cannot be converted now closes its place instead of leaving it open; passwords for files, more access rules, size limits."
date: 2026-12-26T20:11:47+02:00
---
htconv 0.4.0 is about access. If a rule in `.htaccess` or in the nginx config closes something, the converted rules must
close it too. **If you converted rules with an earlier version, convert them again** and read the notes: the result may
be stricter than before.

**What works differently:**

- a restriction that cannot be converted exactly (`Require group`, `AuthType Digest` and the like) now closes its place,
  and a note says so. Before, there was only a note, and the place stayed open;
- a denial with a condition that cannot be converted works without the condition. If it would close the whole site, the
  rule is left out, with a note;
- where PHP was turned off, scripts are closed: nginx does not show their source code;
- there are size limits: a line up to 8 KB, up to 64 nested blocks, up to 8 MB of result.

**What is converted now:** passwords for separate files, `<RequireAll>` and its relatives, `Require not ip`, networks with
any mask, IPv6 networks from nginx, `<If>` with `||`.

**What is fixed:**

- `RewriteEngine Off` inside `<Files>` for images no longer turns off the pretty URLs of the whole site;
- denials and passwords also apply to the address after an internal rewrite, and headers and cache lifetimes follow it;
- on the way from nginx to `.htaccess`, denials are not lost next to `break` or in `return 403` with a text;
- files not in UTF-8 are named instead of being read with errors;
- the short configs on the CMS pages close the same files as the original rules.

Some things still cannot be converted, for example `Deny from env=…`. The notes name each such line, so read them before
you put the rules on a live site.

[Open the converter](/) · [Changelog](/changelog.html) · [The 0.4.0 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.0)
