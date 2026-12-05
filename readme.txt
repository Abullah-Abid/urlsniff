=== UrlSniff – Broken Link Auditor ===
Contributors: urlsniff
Tags: broken links, link checker, site health, audit
Requires at least: 6.2
Requires PHP: 8.0
Stable tag: 1.1.1
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Privacy-first background auditing for broken links and images.

== Description ==

UrlSniff audits links and image sources in public post types and stores results in a site-specific database table. Checks are performed by your WordPress server using the WordPress HTTP API. No audit results are sent to a third-party service.

Features include:

* Internal and external link checks, image URL checks, and manually followed redirects.
* Daily, weekly, or 30-day automatic scans using bounded background batches.
* Searchable, status-filterable, paginated results and CSV export.
* Individual rechecks, link URL editing, unlinking, and result dismissal.
* Unlimited scan history with broken-link trend summaries; clear history without deleting current results. Historical URLs are not retained.
* Exact URL, domain, URL-prefix, and post-ID scan exclusions.
* Reviewed bulk link replacements: enter proposed URLs, preview the selected edits, then explicitly apply them.
* Scan-aware controls, clearable scan-history summaries, and dashboard email support.
* Dashboard with Total Results, Broken and Healthy cards for the latest scan, plus a separate Scan History page.
* SSRF protection: hostname validation, bounded UDP DNS lookups, IPv4/IPv6 public-address validation, and requests pinned to the validated addresses (cURL required). If UDP DNS is unavailable, the native resolver uses the host operating system's timeout behavior.
* Request timeouts, limited response reads, and redirect caps.

== Installation ==

1. Upload the `urlsniff` directory to `/wp-content/plugins/` or install the ZIP from Plugins > Add New > Upload Plugin.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard and start a scan. WP-Cron must run for background batches and automatic schedules to continue.

== Frequently Asked Questions ==

= Why do some checks show as blocked? =

UrlSniff blocks private or reserved external destinations to reduce server-side request forgery risk. It can check a local WordPress site's own same-origin URLs, including localhost, when that origin matches the configured site URL. This exception does not allow other private hosts or redirects to private destinations.

= How do background scans run? =

UrlSniff processes a limited number of content records per WP-Cron request. Sites with low traffic may need a system cron configured to call WordPress cron regularly.

= What does scan history retain? =

Scan summaries are retained until you clear history and include status, post/result counts, broken-link counts, and errors. Clearing history does not remove current results. Historical URLs and result rows are not retained.

= Does UrlSniff change content automatically? =

No. UrlSniff does not guess replacement URLs. Bulk repairs require you to enter a proposed URL, review the selected changes, and explicitly confirm before UrlSniff updates post content.

= How can I contact support? =

Email hello.codedbyabdullah@gmail.com.

= How do ignore rules work? =

Settings can exclude exact URLs, a domain and its subdomains, full-URL prefixes, or selected post IDs from future scans.

= What data is collected? =

Current results store the URL, post ID, link text, type, HTTP result, and timestamps in the site's database. Scan history stores summary counts only, not historical URLs, and is retained until cleared. History is displayed in pages so older summaries remain accessible without loading the complete history at once. Scan preferences and ignore rules are also stored locally. UrlSniff does not upload scan reports to a third-party service. Each checked URL's host receives a normal HTTP request, including the WordPress server's IP address and standard request metadata.

= How are results and history cleared? =

Starting a new manual scan replaces current results after confirmation when results exist; cancelling leaves them untouched. Scheduled scans also replace the current result set when they start. Clear History deletes scan summaries only and does not delete current results. Deactivation retains UrlSniff data, marks an active scan as interrupted, and clears scheduled events; automatic schedules are restored when the plugin runs again. Uninstall deletes UrlSniff's tables, settings, scan state, and scheduled tasks.

= What support is included? =

Contact hello.codedbyabdullah@gmail.com for support by email. Support covers installation and configuration questions, clarification of documented features, and investigation of reproducible UrlSniff bugs. Custom development and issues caused by hosting or unrelated third-party products are outside the plugin's support scope.

== Changelog ==

= 1.1.1 =
* WPBay resubmission: bound built-in UDP DNS queries, cache successful DNS answers briefly, validate every resolved address consistently, and reject overlong hostnames.
* Keep DNS-pinned requests fail-closed when the required transport is unavailable; revalidate redirect destinations before requesting them.

= 1.1.0 =
* Security: use bounded UDP DNS lookups with a 60-second cache, validate every IPv4/IPv6 answer, and pin the HTTP request to the validated addresses so DNS rebinding cannot reach private networks. If UDP DNS is unavailable, the native resolver uses the host operating system's timeout behavior. Requests are not sent if pinning is unavailable (no cURL, or an HTTP proxy).
* Security: add hostname length and syntax validation; block numeric-shorthand hosts (for example 2130706433), IPv4-mapped/NAT64/6to4 IPv6 forms, carrier-grade NAT and other reserved ranges.
* Fix: percent-encoded characters in replacement URLs were stripped by edit and bulk-fix; CSV export now also neutralises cells starting with a tab or carriage return.
* Fix: dashboard page numbers beyond the last page no longer show an empty table.
* Change: a domain that does not exist (NXDOMAIN) is now reported as Broken instead of Blocked.
* UI: new Total Results / Broken / Healthy cards driven by stored results, plugin icon in the header, page navigation, and a dedicated Scan History page. Existing history data is unchanged.
* Tests: SSRF, DNS, statistics, history, AJAX permission and nonce tests; PHPUnit now discovers the test files.

= 1.0.0 =
* Add selectable daily, weekly, and 30-day automatic scans.
* Store unlimited scan summaries, display broken-link trends, and clear history independently of current results.
* Add URL, domain, path-prefix, and post-ID scan exclusions.
* Add reviewed bulk link replacement with explicit confirmation.
* Add scan-safe controls, clearable scan history, and seller email support.
* Refresh scan progress and results automatically and reset old results only after scan confirmation.
* Safely check same-origin internal URLs while preserving protections against private external destinations.
* Record active scans as interrupted when the plugin is deactivated.
* Include searchable results, CSV export, scan settings, and uninstall cleanup.
