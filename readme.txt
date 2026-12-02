=== UrlSniff – Broken Link Auditor ===
Contributors: urlsniff
Tags: broken links, link checker, site health, audit
Requires at least: 6.2
Requires PHP: 8.0
Stable tag: 1.0.0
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
* Scan-aware controls, one-click results clearing, and dashboard email support.
* Request timeouts, limited response reads, redirect caps, and checks against private or reserved IP addresses.

== Installation ==

1. Upload the `urlsniff` directory to `/wp-content/plugins/` or install the ZIP from Plugins > Add New > Upload Plugin.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard and start a scan. WP-Cron must run for background batches and automatic schedules to continue.

== Frequently Asked Questions ==

= Why do some checks show as blocked? =

UrlSniff blocks hosts that resolve to private or reserved IP ranges to reduce server-side request forgery risk. This includes development, intranet, and some staging URLs.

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

Current results store the URL, post ID, link text, type, HTTP result, and timestamps in the site's database. Scan history stores summary counts only, not historical URLs, and is retained until cleared. Scan preferences and ignore rules are also stored locally. UrlSniff does not send audit results to a third-party service. Outbound requests disclose ordinary server request metadata (including its IP address) to each checked URL's host.

== Changelog ==

= 1.0.0 =
* Add selectable daily, weekly, and 30-day automatic scans.
* Store unlimited scan summaries, display broken-link trends, and clear history independently of current results.
* Add URL, domain, path-prefix, and post-ID scan exclusions.
* Add reviewed bulk link replacement with explicit confirmation.
* Add scan-safe controls, protected result clearing, and seller email support.
* Refresh scan progress and results automatically and reset old results only after scan confirmation.
* Safely check same-origin internal URLs while preserving protections against private external destinations.
* Include searchable results, CSV export, scan settings, and uninstall cleanup.
