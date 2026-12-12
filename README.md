# UrlSniff

UrlSniff is a lightweight, privacy-first WordPress plugin for auditing broken links, redirects, and image URLs in your site's content.

Every URL is checked directly from your own WordPress server. No paid external checking service, API subscription or SaaS account is needed. See [readme.txt](readme.txt) for the buyer overview: what it does, who it is for, how a scan and a repair work, what history and CSV export contain, scheduling, what is in the ZIP and how to install it and run the first scan.

**Author:** Muhammad Abdullah

## Support

- Email: [hello.codedbyabdullah@gmail.com](mailto:hello.codedbyabdullah@gmail.com)

## Features

- Daily, weekly, or 30-day automatic scans in bounded batches.
- Internal and external links, image URLs, redirect destinations, and HTTP status reporting.
- SSRF-aware URL validation with bounded UDP DNS lookups, IPv4/IPv6 private-range blocking, DNS pinning confirmed before any connection (first request and every redirect), same-origin local-site checks, a per-check time budget, and response-size limits.
- Search, status filters, pagination, rechecks, inline URL editing, unlinking, result dismissal, and a consistent CSV export of the current audit (the most recent scan's detailed results).
- Unlimited scan-summary history (counts only; earlier scans' detailed results are not kept) with broken-link trends and configurable scan exclusions; browse history in bounded pages and clear it without deleting current results.
- Reviewed bulk link replacements with proposed URLs, preview, and explicit confirmation.
- Scan-aware dashboard controls, clearable scan-history summaries, and direct email support.
- Admin settings and uninstall cleanup.

## Hosting requirements

- PHP DOM extension (`ext-dom`) to read links and images from content.
- PHP cURL extension with SSL support and libcurl 7.59.0 or newer, used to pin each connection to the validated addresses.
- PHP `max_execution_time` of at least 10 seconds, or unlimited (30 seconds or more recommended). A scan whose batches repeatedly have no time to check any URL is stopped with a clear error and its saved results are kept.
- A direct outbound HTTP/HTTPS connection. If WordPress uses an HTTP proxy (`WP_PROXY_HOST`), checks that would go through it are shown as Blocked and are not sent, because a proxy chooses the destination address itself.
- Working DNS resolution and outbound HTTP/HTTPS access that firewalls, security plugins or proxies do not block (UrlSniff cannot bypass them).
- WP-Cron for background batches and scheduled scans.

See the Requirements section of [readme.txt](readme.txt) and [USER-GUIDE.md](USER-GUIDE.md) for the exact dashboard messages.

## Installation

Upload the plugin directory or its release ZIP in **Plugins → Add New → Upload Plugin**, activate UrlSniff, then open the UrlSniff dashboard and select **Start scan**. Background progress depends on WP-Cron; low-traffic sites should configure a system cron.

## Development

Requirements: PHP 8.0+, WordPress 6.2+, Composer, and a configured WordPress PHPUnit test environment.

```sh
composer install
vendor/bin/phpcs --standard=phpcs.xml.dist
vendor/bin/phpunit
```

See [readme.txt](readme.txt) and [changelog.md](changelog.md). The release ZIP includes the changelog as `CHANGELOG.md`. The plugin makes requests only when a scan or recheck is run. The host of each checked URL receives a normal HTTP request, including the WordPress server's IP address and standard request metadata; UrlSniff does not upload scan reports to a third-party service.

Bulk replacements are not guessed automatically: enter the proposed URL, review the preview, and explicitly apply the changes.

## License

UrlSniff is licensed under the GNU General Public License, version 2 or (at your option) any later version (`GPL-2.0-or-later`). See [LICENSE](LICENSE) for the complete license text.

## Code quality notes

`phpcs.xml.dist` excludes `WordPress.DB.DirectDatabaseQuery` (direct query / no caching / schema change) for the files
that own the plugin's custom tables. UrlSniff stores results in `{prefix}urlsniff_results` and
`{prefix}urlsniff_scan_history`, for which WordPress has no API, every query uses `$wpdb->prepare()` with `%i`
identifiers (the `PreparedSQL` sniffs stay active), and results change on every scan so caching them would show
stale data. Likewise `curl_setopt()` (DNS pinning through the `requests-curl.before_send` hook) and the UDP DNS
resolver are the only way to guarantee that the validated IP is the one that is connected to.

## Running the tests

* `composer test:standalone` - dependency-free SSRF/DNS tests (no WordPress, no database).
* `composer test:js` - Node behaviour test of the translated live results in `assets/admin.js` (no dependencies).
* `composer test` - WordPress PHPUnit suite. Needs the WordPress test library and a **dedicated, disposable** MySQL database.

### Windows with XAMPP

1. Start MySQL in XAMPP. Install Git for Windows (provides Git Bash) and put `C:\xampp\mysql\bin` and `C:\xampp\php` on `PATH`.
2. In the plugin folder run `composer install`.
3. In Git Bash download and run the installer (database `wordpress_test` is created and **wiped on every run**; XAMPP root has an empty password):

```bash
curl -fsSL https://raw.githubusercontent.com/wp-cli/scaffold-command/main/templates/install-wp-tests.sh -o install-wp-tests.sh
bash install-wp-tests.sh wordpress_test root '' 127.0.0.1 latest
```

4. In PowerShell (use the folder printed by the script, normally `%TEMP%\wordpress-tests-lib`):

```powershell
$env:WP_TESTS_DIR = "$env:TEMP\wordpress-tests-lib"
composer test
```

Enable `extension=curl` and `extension=intl` in `C:\xampp\php\php.ini` if they are not already enabled.
