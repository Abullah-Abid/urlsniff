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
* Scheduled, bounded background batches with scan progress.
* Searchable, status-filterable, paginated results and CSV export.
* Individual rechecks, link URL editing, unlinking, and result dismissal.
* Request timeouts, limited response reads, redirect caps, and checks against private or reserved IP addresses.

== Installation ==

1. Upload the `urlsniff` directory to `/wp-content/plugins/` or install the ZIP from Plugins > Add New > Upload Plugin.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard and start a scan. WP-Cron must run for background batches to continue.

== Frequently Asked Questions ==

= Why do some checks show as blocked? =

UrlSniff blocks hosts that resolve to private or reserved IP ranges to reduce server-side request forgery risk. This includes development, intranet, and some staging URLs.

= How do background scans run? =

UrlSniff processes a limited number of content records per WP-Cron request. Sites with low traffic may need a system cron configured to call WordPress cron regularly.

= What data is collected? =

Only URL, post ID, link text, type, HTTP result, and timestamps are stored in the site's database. Outbound requests to the target URL disclose the normal server request metadata (including its IP address) to that URL's host.

== Changelog ==

= 1.0.0 =
* Initial release.
