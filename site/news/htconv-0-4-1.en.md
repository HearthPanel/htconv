---
title: "htconv 0.4.1: long MIME types no longer break the nginx config"
description: "Types longer than 46 characters in AddOutputFilterByType and AddCharset are left out with a note, because nginx refuses them; an Atom feed of releases; closed places in --json."
date: 2026-12-30T11:11:02+02:00
---
htconv 0.4.1 is a small release with one important fix. **If nginx refused your converted rules with `could not build
test_types_hash`, convert them again.**

**Fixed:**

- `AddOutputFilterByType DEFLATE` and `AddCharset` with a MIME type longer than 46 characters, for example the types of
  Word or OpenDocument files. nginx does not accept such types in `gzip_types` and `charset_types`, and one of them was
  enough for it to refuse the whole configuration. They are now left out, and a note names them: these files are simply
  sent uncompressed or without a charset.

**New:**

- the [changelog](/changelog.html) has an Atom feed of its own, with every release;
- command line: `htconv convert --json` lists in `denied` the places that the rules close to everyone or to all but some
  addresses, so a script can check that they are still closed on the new server.

[Changelog](/changelog.html) · [The 0.4.1 release on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.1)
