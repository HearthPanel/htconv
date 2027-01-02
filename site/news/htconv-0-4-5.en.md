---
title: "htconv 0.4.5 and hp-migrate: now whole websites can move too"
description: "Our tool for moving websites between hosting panels, hp-migrate, is open. The htconv pages and README now link to it; the rule translator is the same."
date: 2027-01-02T10:00:00+02:00
---
Today we opened [hp-migrate](https://hearthpanel.com/migrate/), a free command-line tool that moves whole websites between hosting
panels: Plesk, HestiaCP, FASTPANEL, CloudPanel, ISPmanager, cPanel, Virtualmin and HearthPanel. It takes the files, databases,
cron jobs, certificates and mailboxes, and translates `.htaccess` into nginx with the same core as htconv.

If you need to translate the rules of one site, htconv is enough. If the site moves to another server together with its files and
databases, use hp-migrate.

htconv 0.4.5 adds links to our other projects to the pages and the README. The rule translator has not changed, so there is no need to convert
anything again.

[hp-migrate on GitHub](https://github.com/HearthPanel/hp-migrate) · [Changelog](/changelog.html) · [Release 0.4.5 on GitHub](https://github.com/HearthPanel/htconv/releases/tag/v0.4.5)
