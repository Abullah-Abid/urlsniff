# UrlSniff Engineering Guide

## Scope

UrlSniff is a namespaced WordPress plugin for PHP 8.0+ and WordPress 6.2+. Keep all plugin hooks, options, tables, AJAX actions, and UI styles prefixed with `urlsniff`.

## Conventions

- Guard PHP entry points with `ABSPATH` (except WordPress's required uninstall guard).
- Check capabilities and verify nonces before privileged operations. Sanitize request values and escape rendered values.
- Use `$wpdb->prepare()` for values in SQL; table identifiers must come only from plugin-owned fixed names.
- Send outbound requests only through WordPress HTTP APIs. Disable automatic redirects and validate each destination.
- Keep cron work bounded in both memory and request duration.
- Avoid dependencies and global JavaScript state. Scope CSS to `.urlsniff-*`.

## Quality checks

Run the WordPress PHPUnit suite and `vendor/bin/phpcs --standard=phpcs.xml.dist` before committing. Keep changes focused and use conventional commit messages.
