# UrlSniff

UrlSniff is a lightweight, privacy-first WordPress plugin for auditing broken links, redirects, and image URLs in your site's content.

**Author:** Muhammad Abdullah

## Support

- Email: [hello.codedbyabdullah@gmail.com](mailto:hello.codedbyabdullah@gmail.com)

## Features

- Daily, weekly, or 30-day automatic scans in bounded batches.
- Internal and external links, image URLs, redirect destinations, and HTTP status reporting.
- SSRF-aware URL validation, private and reserved external-destination blocking, same-origin local-site checks, request timeouts, and response-size limits.
- Search, status filters, pagination, rechecks, inline URL editing, unlinking, result dismissal, and CSV export.
- Unlimited scan-summary history with broken-link trends and configurable scan exclusions; browse history in bounded pages and clear it without deleting current results.
- Reviewed bulk link replacements with proposed URLs, preview, and explicit confirmation.
- Scan-aware dashboard controls, clearable scan-history summaries, and direct email support.
- Admin settings and uninstall cleanup.

## Installation

Upload the plugin directory or its release ZIP in **Plugins → Add New → Upload Plugin**, activate UrlSniff, then open the UrlSniff dashboard and select **Start scan**. Background progress depends on WP-Cron; low-traffic sites should configure a system cron.

## Development

Requirements: PHP 8.0+, WordPress 6.2+, Composer, and a configured WordPress PHPUnit test environment.

```sh
composer install
vendor/bin/phpcs --standard=phpcs.xml.dist
vendor/bin/phpunit
```

See [readme.txt](readme.txt) and [changelog.md](changelog.md). The plugin uses WordPress HTTP APIs and makes requests only when a scan or recheck is run. The host of each checked URL receives a normal HTTP request, including the WordPress server's IP address and standard request metadata; UrlSniff does not upload scan reports to a third-party service.

Bulk replacements are not guessed automatically: enter the proposed URL, review the preview, and explicitly apply the changes.

## License

UrlSniff is licensed under the GNU General Public License, version 2 or (at your option) any later version (`GPL-2.0-or-later`). See [LICENSE](LICENSE) for the complete license text.
