=== UrlSniff – Broken Link Auditor ===
Contributors: urlsniff
Tags: broken links, link checker, site health, audit
Requires at least: 6.2
Requires PHP: 8.0
Stable tag: 1.2.1
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Privacy-first background auditing for broken links and images.

== Description ==

UrlSniff audits links and image sources in public post types and stores results in a site-specific database table. Checks are performed by your WordPress server using the WordPress HTTP API. No audit results are sent to a third-party service.

Features include:

* Internal and external link checks, image URL checks, and manually followed redirects.
* Daily, weekly, or 30-day automatic scans using bounded background batches.
* Searchable, status-filterable, paginated results and a consistent CSV export of the current audit (the results of the most recent scan).
* Individual rechecks, link URL editing, unlinking, and result dismissal.
* Unlimited scan history of summary counts with broken-link trends; clear history without deleting current results. History is a summary only: earlier scans' detailed results and URLs are not retained, and detailed results, row actions and CSV export apply to the current audit.
* Exact URL, domain, URL-prefix, and post-ID scan exclusions.
* Reviewed bulk link replacements: enter proposed URLs, preview the selected edits, then explicitly apply them. Applicable replacements for a post are matched against its original content and written in one update; overlapping selections are reported as conflicts.
* Scan-aware controls, clearable scan-history summaries, and dashboard email support.
* Dashboard with Total Results, Broken and Healthy cards for the latest scan, plus a separate Scan History page.
* SSRF protection: hostname validation, bounded UDP DNS lookups, IPv4/IPv6 public-address validation, and requests pinned to the validated addresses before any connection is made (cURL and a direct connection required). If UDP DNS is unavailable, background scans record an Error rather than use the operating-system resolver, whose lookups cannot be time-limited.
* Request timeouts, limited response reads, and redirect caps.

== Requirements ==

UrlSniff needs the following on the web server. Most hosts provide them by default; UrlSniff shows a "Hosting requirement" notice on its dashboard and settings pages for any that is missing.

* WordPress 6.2 or newer and PHP 8.0 or newer.
* PHP DOM extension (ext-dom). If it is missing, the notice reads: "UrlSniff needs the PHP DOM extension (ext-dom, usually provided by the php-xml package) to read links and images from your content. Ask your host to enable it." Scans do not start and existing results are kept.
* PHP cURL extension with SSL support. If it is missing, the notice reads: "UrlSniff needs the PHP cURL extension (with SSL support for HTTPS links) to check links safely. Until it is available, every check is shown as Blocked and no request is sent. Ask your host to enable PHP cURL."
* libcurl 7.59.0 or newer (older versions can silently ignore address pinning). If it is older, the notice reads: "UrlSniff needs libcurl (the library behind PHP cURL) version 7.59.0 or newer. Older versions can silently ignore the address pinning that keeps checks away from private networks, so until cURL is updated every check is shown as Blocked and no request is sent. Ask your host to update cURL."
* A direct outbound HTTP/HTTPS connection from the server (no HTTP proxy configured through WP_PROXY_HOST). If a proxy is configured, the notice reads: "WordPress is configured to send requests through an HTTP proxy (WP_PROXY_HOST). UrlSniff needs a direct outbound connection so each check connects only to the addresses it validated. Checks that would use the proxy are shown as Blocked and are not sent. Ask your host for direct outbound HTTP/HTTPS access."
* If the server environment defines a proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY) but WordPress does not, UrlSniff ignores it and connects directly; on hosts that only allow outbound traffic through that proxy, checks end as Error. The notice reads: "The server environment defines an HTTP proxy (HTTP_PROXY, HTTPS_PROXY or ALL_PROXY). UrlSniff does not use it and connects directly, so each check connects only to the addresses it validated. If your host allows outbound connections only through that proxy, checks fail with a connection Error. Ask your host for direct outbound HTTP/HTTPS access."
* If the server's DNS settings cannot be read, background scans record hostname checks as Error. The notice reads: "UrlSniff could not read this server's DNS settings (/etc/resolv.conf). Background scans only use DNS lookups that UrlSniff can time-limit, so they record hostname checks as Error. Use Recheck to check a URL manually, or ask your host to make /etc/resolv.conf readable."
* PHP max_execution_time of at least 10 seconds, or unlimited (30 seconds or more is recommended). Background checks need time left after WordPress and cron have started; if three batches in a row have no time to check any URL, UrlSniff stops the scan, keeps the saved results and tells you to raise the limit.
* WP-Cron (or a system cron calling WordPress cron) so background batches and automatic scans keep running.

Why a proxy blocks checks: with a proxy, the proxy chooses which address to connect to, so UrlSniff cannot guarantee that the connection goes only to the public address it validated. To protect your server and network from server-side request forgery, UrlSniff does not send such requests. Hosts listed in WP_PROXY_BYPASS_HOSTS are checked normally.

== Installation ==

The ZIP file (`urlsniff-1.2.1.zip`) contains one `urlsniff` folder with the plugin files only: `urlsniff.php`, `uninstall.php`, `includes`, `assets`, `readme.txt`, `USER-GUIDE.md`, `CHANGELOG.md` and `LICENSE`. There are no development files or third-party libraries.

1. Upload the ZIP in Plugins > Add New > Upload Plugin, or upload the `urlsniff` directory to `/wp-content/plugins/`.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard, select Start scan and wait for the status to show Completed. WP-Cron must run for background batches and automatic schedules to continue. If the server cannot run the scan (for example PHP max_execution_time is below 10 seconds), UrlSniff explains why and keeps your previous results.

== Frequently Asked Questions ==

= Why do some checks show as blocked? =

UrlSniff blocks private or reserved external destinations to reduce server-side request forgery risk. It can check a local WordPress site's own same-origin URLs, including localhost, when that origin matches the configured site URL. This exception does not allow other private hosts or redirects to private destinations.

Checks are also shown as Blocked, without any request being sent, when PHP cURL is missing or WordPress is configured to use an HTTP proxy. Blocked does not mean the URL is broken. See Requirements, fix the reported requirement, then start a new scan.

= How are relative links resolved? =

Relative links and images are resolved against the address of the post or page that contains them, as a browser would. Each result remembers that address; if the post's permalink changes later, editing from that result is refused until you run a new scan.

Results saved by UrlSniff 1.1.1 or earlier (legacy results) were resolved against the site home address and did not store the post address. From a legacy result, Edit URL, Unlink and bulk fixes can repair absolute references and scheme-relative or root-relative references only when the old and current resolutions match the saved URL. Since the site home address and a post permalink can use different schemes, hosts or ports, those relative forms are not always eligible. Path-relative and query-only references are never repaired from a legacy result, even when the old and new resolutions happen to agree: UrlSniff leaves the content unchanged and asks you to run a new scan, whose results can then be repaired normally.

= How do background scans run? =

UrlSniff processes a limited number of content records per WP-Cron request. Sites with low traffic may need a system cron configured to call WordPress cron regularly.

= What does scan history retain? =

Scan history retains a summary of each completed or interrupted scan until you clear it: status, dates, post and result counts, broken-link counts and errors. It does not retain earlier scans' detailed results or URLs, so only the current audit (the results of the most recent scan) has detailed rows, row actions and CSV export. Clearing history does not remove current results.

= Does UrlSniff change content automatically? =

No. UrlSniff does not guess replacement URLs. Bulk repairs require you to enter a proposed URL, review the selected changes, and explicitly confirm before UrlSniff updates post content.

= How can I contact support? =

Email hello.codedbyabdullah@gmail.com.

= How do ignore rules work? =

Settings can exclude exact URLs, a domain and its subdomains, full-URL prefixes, or selected post IDs from future scans.

= What data is collected? =

Current results store the URL, post ID, link text, type, HTTP result, and timestamps in the site's database. Scan history stores summary counts only, not historical URLs, and is retained until cleared. History is displayed in pages so older summaries remain accessible without loading the complete history at once. Scan preferences and ignore rules are also stored locally. UrlSniff does not upload scan reports to a third-party service. Each checked URL's host receives a normal HTTP request, including the WordPress server's IP address and standard request metadata.

= How are results and history cleared? =

Starting a new manual scan replaces the detailed results of the current audit after confirmation when results exist; cancelling leaves them untouched. Scheduled scans also replace the current result set when they start, and earlier detailed results are not kept. A scan that cannot start (for example PHP max_execution_time below 10 seconds, no PHP DOM, or no way to schedule the background task) leaves the previous results and CSV export untouched. CSV export is one consistent snapshot of the current audit; a new scan cannot start while an export is running. Clear History deletes scan summaries only and does not delete current results. Deactivation retains UrlSniff data, marks an active scan as interrupted, and clears scheduled events; automatic schedules are restored when the plugin runs again. Uninstall deletes UrlSniff's tables, settings, scan state, and scheduled tasks.

= What support is included? =

Contact hello.codedbyabdullah@gmail.com for support by email. Support covers installation and configuration questions, clarification of documented features, and investigation of reproducible UrlSniff bugs. Custom development and issues caused by hosting or unrelated third-party products are outside the plugin's support scope.

== Changelog ==

= 1.2.1 =
* Fix: bulk link replacements are matched against each post's original content and written in one update per post. A to B together with B to C turns the original A into B and the original B into C, in either selection order. Content that changed while the replacements were prepared, and selections that target the same link, are detected before anything is written, and only the results whose replacement was applied are cleared.
* Fix: reading scan progress no longer writes anything. Marking an overdue scan interrupted and saving a finished scan's history summary now take the scan lock, read the scan state again under it and change nothing if a newer scan has started, so a delayed progress request cannot affect a newer scan. Each summary counts only its own scan's results; results saved without a scan ID (by earlier versions) are attributed only to the stored scan that owns them.
* Fix: with a PHP max_execution_time below 10 seconds, a manual or scheduled scan is refused before the previous results are replaced. The explanation is shown, the previous results and CSV export stay available, and a scan started after the limit is raised works normally.
* Fix: CSV export is a consistent snapshot of the current audit. It holds the scan lock while it reads the rows in bounded 500-row chunks up to a fixed highest result ID, renewing the lock before every chunk and confirming it still owns it after the last one, so a replacement scan cannot start in the middle of an export or mix its rows into it (it reports that UrlSniff is busy until the export ends). The file is built first and sent only when complete; if the lock is lost or a database read fails (including a failed query that wpdb reports as an empty result), the export is refused with an error instead of a truncated file.
* Fix: Bulk replacements renew and re-verify the scan lock immediately before writing a post, and write nothing if this request no longer owns it.
* Fix: A redirect response with repeated Location headers is followed (first value) instead of causing a PHP warning; an empty Location is reported as a redirect error.
* Docs: the readme, user guide and listing text now say that scan history keeps summary counts only, that detailed results and CSV export cover the current audit, what the ZIP contains, how to install it and how to start the first scan, and which legacy results can still be repaired and which need a fresh scan.
* Tests: regression tests for every fix above (chained replacements in both selection orders, stale content, conflicts, a paused progress request with a new scan, short execution limits, a 620-row CSV export with a replacement scan between chunks and the legacy repair rules).

= 1.2.0 =
* Security: DNS pinning is installed and confirmed on the cURL handle before any connection is made, for the first request and for every redirect, including IP-literal URLs and same-site local URLs. The request is forced onto the cURL transport; if the pin cannot be installed or confirmed, or another transport would be used, nothing is sent. Verifying the connected address after the request remains as a secondary check.
* Security: libcurl older than 7.59.0 is refused before any request is made, because it can silently ignore multi-address and IPv6 CURLOPT_RESOLVE pins.
* Security: requests are never sent through an HTTP proxy, because a proxy chooses the destination address itself. Checks that would use a proxy are shown as Blocked, and the `urlsniff_allow_proxied_requests` filter has been removed.
* Fix: each check works within one elapsed-time budget covering UDP DNS lookups, redirects and requests. Background batches never use the operating-system DNS resolver, whose lookups cannot be time-limited (when UDP DNS is unusable they record an Error, and a manual Recheck may still use it), checkpoint their progress before every check and schedule their continuation before the worker's time runs out; an interrupted worker resumes from the last checkpoint. New filters: `urlsniff_check_time_budget`, `urlsniff_batch_time_budget`, `urlsniff_native_dns_min_time`, `urlsniff_dom_available`.
* Fix: a scan worker whose lock expired can no longer write results or scan state into a newer scan or schedule work. Every result and state write is conditional on the worker still holding the scan lock, and results record the scan that produced them (database version 4 adds `base_url` and `scan_id` columns).
* Fix: a new scan is created in a safe order. Its first batch is scheduled, its state is saved and read back, and only then are the previous results deleted. If scheduling or saving fails, or the results cannot be cleared, the previous audit is kept and the failure is reported.
* Fix: manual and scheduled scans check for PHP DOM before replacing results and show an actionable message. If DOM disappears mid-scan, the scan is marked interrupted and the results saved so far are kept.
* Fix: with a PHP max_execution_time below 10 seconds, or when slow startup leaves three batches in a row with no time to check any URL, a running scan stops with an explanation and keeps its saved results instead of rescheduling empty batches. The minimum is 10 seconds because WordPress and cron startup, the 5-second safety margin and one 2-second check all come out of the limit.
* Fix: the database version is recorded only after the upgrade has really added every column, so a failed upgrade is retried.
* Fix: relative links and images are resolved against the address (permalink) of the post that contains them, as a browser does (RFC 3986), instead of the site home address. Each result stores that address (database version 3 adds `url_resolution`). Edit URL, Unlink and bulk fixes use the same base and refuse to change content, asking for a new scan, when the post's address has changed since the scan.
* Fix: results saved by 1.1.1 or earlier (no stored address) are kept and marked as legacy. They can only drive edits of base-independent references when the old and new resolutions agree; this can include absolute, scheme-relative and root-relative references, but the latter two may need a fresh scan when the site home and post permalink differ. Path-relative and query-only references in legacy results need a fresh scan, even when both resolutions happen to agree.
* Docs: hosting requirements (PHP DOM, PHP cURL with SSL and libcurl 7.59.0+, a direct outbound connection, PHP max_execution_time, proxies defined only through environment variables and unreadable DNS settings) are listed in the readme and user guide with the exact dashboard messages.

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
