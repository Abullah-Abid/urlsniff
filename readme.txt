=== UrlSniff – Broken Link Auditor ===
Contributors: urlsniff
Tags: broken links, link checker, site health, audit
Requires at least: 6.2
Requires PHP: 8.0
Tested up to: 7.1
Stable tag: 1.2.4
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Find and fix broken links and images from your own WordPress server. No external service, API subscription or SaaS account needed.

== Description ==

**UrlSniff finds broken links and broken images in your WordPress content and helps you fix them, using nothing but your own website.** It is built for site owners, editors, agencies and freelancers who look after sites with many posts and pages and do not want visitors to land on dead links.

**No outside service is needed.** Every URL is checked directly from your WordPress server using the WordPress HTTP API. There is no paid link-checking service, no API subscription and no SaaS account to sign up for, and no audit results are sent to a third party. (The website behind each link you check simply receives an ordinary web request from your server.)

= How a scan works =

1. Open **UrlSniff** in the WordPress dashboard and select **Start scan**. If results from an earlier scan exist, you are asked to confirm that they will be replaced.
2. UrlSniff reads your published and private content in all public post types and collects the links (`<a href>`) and images (`<img src>`) it finds. Relative links are resolved against the address of the page that contains them, as a browser would.
3. The checks run in small background batches through WP-Cron, so you can leave the page. The dashboard shows Preparing, then Scanning with the number of content items done, then Completed.

= How broken links and images are identified =

Each URL is requested from your server and redirects are followed up to a fixed limit. The result is shown as:

* **OK** - the final answer was a normal success or redirect response.
* **Broken** - the final answer was HTTP 404 (not found) or 410 (gone).
* **Error** - UrlSniff could not tell whether the URL works, for example a timeout, a blocked-by-the-site response such as 403, a rate limit or a server error. These are not counted as broken links.
* **Blocked** - UrlSniff did not send the request because the destination is a private or reserved address, or because a hosting requirement is missing.
* **Redirect error** - a redirect had no destination or went on for too long.

= Review and fix =

* Search results, filter them by status and page through them.
* **Recheck** a single URL after you fixed something.
* **Edit URL** replaces a link URL (or an image address) in the post that contains it. **Unlink** removes the link but keeps its text (links only). **Dismiss** hides a result in UrlSniff without changing your content.
* **Bulk repairs**: type a replacement URL for several broken links, preview the changes, then apply them in one reviewed step. UrlSniff never guesses replacements and never changes content on its own.
* If someone saves the same post in the WordPress editor while a repair is being applied, UrlSniff does not overwrite their newer version. The repair is reported as a conflict, the result stays in the list, and you can recheck it and try again.

These actions are unavailable while a scan is running and require permission to edit the post.

= Scan history and the current audit =

UrlSniff keeps one detailed audit: the results of the most recent scan. Row actions, bulk repairs and CSV export all work on that current audit. Earlier scans are not kept in detail: UrlSniff does not offer historical detailed-result snapshots. What stays available from earlier scans is a summary of counts on the Scan History page (status, dates, number of content items and results, broken links, errors and the change from the previous scan). You can clear the history summaries at any time without deleting current results.

A replacement scan changes the current detailed results when it commits. Starting a scan only stages it; the previous audit, its dashboard rows and its CSV export stay in place until the first background worker has checked that it can run and commits the replacement. From that moment the current results are the new scan's, and the previous detailed results are gone (only their summary remains in history).

= CSV export =

**Export CSV** downloads the whole current audit (not only the visible page) as `urlsniff-results-YYYY-MM-DD.csv`, with the URL, final URL, content title, post ID, type, HTTP status, result, error and check time. The file is produced as one consistent snapshot of one audit, after a scan has finished or while a replacement scan is waiting for its first background worker (the file then contains the previous audit, which still owns the current results). Export is unavailable from the moment the replacement commits until that scan finishes. If the export cannot be completed, you get an error message instead of a partly written file.

= Reading the results: inconclusive is not broken =

Only an HTTP 404 (not found) or 410 (gone) answer is shown as **Broken**. Other unsuccessful answers are shown as **Error** because they do not prove that a link is dead: HTTP 403 (the site refuses automated requests) and 429 (too many requests) are generally inconclusive, and so are server failures (5xx), timeouts and other temporary network problems. Open such URLs in a browser, try **Recheck** later and investigate before you change or remove a link. Hosting firewalls, security plugins, DNS restrictions, proxies and outbound request policies can also change what your server is able to check. UrlSniff does not try to bypass them and cannot guarantee that every URL can be checked.

= Scheduled scans =

In **UrlSniff > Settings** choose Disabled, Daily, Weekly or Every 30 days. A scheduled scan is skipped if another scan is still running, and it keeps your previous results if it cannot start. Scheduled scans rely on WP-Cron; quiet sites may need a system cron that calls WordPress cron regularly. Settings also let you turn external-link or image checks off and exclude exact URLs, domains, URL prefixes or post IDs.

= What is in the downloadable plugin package =

The ZIP file contains a single `urlsniff` folder with `urlsniff.php`, `uninstall.php`, the `includes` and `assets` folders, `readme.txt`, `USER-GUIDE.md`, `CHANGELOG.md` and `LICENSE`. There are no test or development files and no third-party libraries.

= Installation and first scan =

1. Upload the ZIP in **Plugins > Add New > Upload Plugin** and select **Install Now**, then **Activate Plugin**.
2. Open **UrlSniff** in the dashboard and select **Start scan**.
3. Wait until the status shows **Completed**. Review the results, fix or export them, and check the Requirements section below if the scan reports a hosting problem.

= Safety =

* URL checks are protected against server-side request forgery: hostname validation, bounded UDP DNS lookups, validation of IPv4 and IPv6 addresses, and requests pinned to the validated addresses before any connection is made (cURL and a direct connection are required). If UDP DNS is unavailable, background scans record an Error rather than use the operating-system resolver, whose lookups cannot be time-limited.
* Request timeouts, limited response reads and redirect caps keep each check bounded.
* Previous results are replaced only after the background worker has confirmed that it can run; if it cannot (for example PHP max_execution_time is below 10 seconds for background requests, or the PHP DOM extension is missing), the previous results and CSV export stay available and the reason is shown.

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
* Working DNS resolution from the server. UrlSniff resolves each hostname itself and only connects to public addresses it has validated.
* WP-Cron (or a system cron calling WordPress cron) so background batches and automatic scans keep running; scheduled scans need it too.
* Hosting firewalls, security plugins, DNS restrictions and outbound request policies can block or change checks. UrlSniff cannot bypass them; ask your host to allow outbound HTTP/HTTPS requests from the server.

Why a proxy blocks checks: with a proxy, the proxy chooses which address to connect to, so UrlSniff cannot guarantee that the connection goes only to the public address it validated. To protect your server and network from server-side request forgery, UrlSniff does not send such requests. Hosts listed in WP_PROXY_BYPASS_HOSTS are checked normally.

== Installation ==

The ZIP file (`urlsniff-1.2.4.zip`) contains one `urlsniff` folder with the plugin files only: `urlsniff.php`, `uninstall.php`, `includes`, `assets`, `readme.txt`, `USER-GUIDE.md`, `CHANGELOG.md` and `LICENSE`. There are no development files or third-party libraries.

1. Upload the ZIP in Plugins > Add New > Upload Plugin, or upload the `urlsniff` directory to `/wp-content/plugins/`.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard, select Start scan and wait for the status to show Completed. WP-Cron must run for background batches and automatic schedules to continue. If the server cannot run the scan (for example PHP max_execution_time is below 10 seconds for background requests), UrlSniff explains why and keeps your previous results.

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

Starting a new manual scan replaces the detailed results of the current audit after confirmation when results exist; cancelling leaves them untouched. Scheduled scans also replace the current result set, and earlier detailed results are not kept. The previous results are removed only when the first background batch of the new scan has passed its own checks (for example the PHP time limit that applies to background requests); until then the dashboard and CSV export keep showing the previous audit. A scan that cannot start (for example PHP max_execution_time below 10 seconds, no PHP DOM, or no way to schedule the background task) leaves the previous results and CSV export untouched. CSV export is one consistent snapshot of one audit; a new scan cannot start while an export is running. If the first background worker finds that the PHP DOM extension is missing, the replacement is cancelled before anything is replaced, the previous results stay and the dashboard asks you to enable the extension. Clear History deletes scan summaries only and does not delete current results. Deactivation retains UrlSniff data (settings, results and history), marks an active scan as interrupted, and clears UrlSniff's scheduled events; on a multisite network, deactivating the plugin for the whole network does this on every site, while deactivating it on one site only affects that site. Automatic schedules are restored when the plugin runs again. Uninstall deletes UrlSniff's tables, settings, scan state, and scheduled tasks.

= What support is included? =

Contact hello.codedbyabdullah@gmail.com for support by email. Support covers installation and configuration questions, clarification of documented features, and investigation of reproducible UrlSniff bugs. Custom development and issues caused by hosting or unrelated third-party products are outside the plugin's support scope.

== Changelog ==

= 1.2.4 =
* Fix: the conflict check of Edit URL, Unlink and bulk repairs now compares the stored post content byte for byte inside the final SQL UPDATE (both sides are cast to binary strings in the column's character set). Before, the UPDATE used the column's collation, which on a default WordPress database ignores case and trailing spaces, so a concurrent editor save that changed only those could be overwritten. Such a change is now reported as a conflict, nothing is written, the editor's exact content survives and the affected results stay in the list. The normal wp_update_post() save, its hooks, revisions and cache handling are unchanged.
* Fix: the first background worker checks that the PHP DOM extension is available before it commits a staged replacement scan. Without DOM the replacement is aborted through the existing rollback path: the previous audit (dashboard rows, state and CSV export) is restored unchanged, no scan stays running or half committed, and the dashboard shows an actionable message asking you to enable the PHP DOM extension. A later scan works once DOM is available.
* Fix: a staged replacement is never committed when the first worker has too little execution time left to check even one URL (for example WordPress/PHP startup used most of max_execution_time, leaving a zero or near-zero budget). The worker checks the remaining budget before it commits; if it is below the time one check needs, the replacement is aborted through the existing rollback path, the previous audit, CSV export and history stay unchanged, and the dashboard explains how much time was left and asks the host to raise max_execution_time.
* Fix: CSV export is available for the previous audit while a replacement scan is staged and has not yet committed. The export holds the same scan lock the first worker needs, so the worker cannot switch audits while the file is being built, and the export is checked at the end to still belong to the same audit. Once the worker has committed the replacement and starts changing the current results, export is refused until that scan finishes.
* Fix: network deactivation on multisite now interrupts the active scan and clears UrlSniff's scheduled events on every site (the site context is always restored, and one failing site does not stop the others). Settings, completed results and scan history are kept. Deactivating on a single site affects only that site, and other plugins' events are not touched.
* Fix: the live results use translated strings. Row labels, statuses, types, row actions, the replacement-URL placeholder and accessible names, the empty state, progress labels, retry and fix-summary messages come from the localized `urlsniff` strings instead of English text in assets/admin.js, and they stay translated after every refresh. Status and type labels shown by PHP are translatable as well.
* Docs: the readme, user guide and README state that scan history keeps summary counts only, that detailed results and CSV export cover the current audit, and that a replacement scan changes the current detailed results when it commits. They describe the package contents, installation, the first scan, hosting and technical requirements (PHP DOM, cURL/libcurl, outbound HTTP/HTTPS, DNS, execution time limits, WP-Cron, firewalls and proxies) and explain that HTTP 403, 429, server failures and timeouts are inconclusive rather than proof of a broken link.
* Tests: regression tests for a zero and a near-zero worker budget, a case-only and a trailing-space concurrent edit between the comparison and the UPDATE, a first worker without DOM followed by a successful scan, export of 620 previous rows while the replacement is staged and while the worker is released mid-export, export after the commit, single-site and network deactivation on multisite, and a Node behaviour test that loads the real admin.js with a test translation.

= 1.2.3 =
* Fix: the scan lock is created with a single atomic INSERT IGNORE and read back from the database, never from the option cache. Previously a request whose cached "option does not exist" marker was stale could silently overwrite a lock that another request held (add_option() falls back to ON DUPLICATE KEY UPDATE), so two workers could believe they owned the scan. Every state and result write was already conditional on the lock token, so the displaced worker stopped at its next write; the lock itself is now exclusive.
* Fix: uninstalling UrlSniff from a multisite network now removes its tables, options and scheduled events from every site, not only from the site the uninstall ran on.
* Fix: the build script falls back to Python's zipfile module when `zip` is not installed (for example Git Bash on Windows), so the release package can be built on any system.
* Tests: regression tests for the atomic scan lock, multisite uninstall (tables, options, transients and scheduled events of every site, with unrelated data kept), RFC 3986 relative-URL resolution and filtered multisite repairs. The suite no longer makes network requests to WordPress.org and no longer depends on test order.

= 1.2.2 =
* Fix: a replacement scan no longer deletes the previous audit before the background worker is ready. The new scan is staged first; the previous results, dashboard and CSV export stay in place until the first worker has passed its own prerequisites (including its own PHP execution limit, which can differ from the admin request limit) and only then commits the replacement under the scan lock. If the worker cannot run, the previous audit is restored, the reason is shown and a later scan works normally.
* Fix: CSV export validates temporary storage, checks every header and row write, verifies the finished buffer and only then sends the download. A failed write, unavailable storage or an incomplete buffer returns a clear error instead of a truncated file that looks successful. The exact length is announced so an interrupted transfer is reported by the browser.
* Fix: a failed grouped history query is a read error. No zero-count summary is saved, the results remain and the operation is retried later with the correct totals.
* Fix: Edit URL, Unlink and bulk repairs share one conflict-safe save. The content update is conditional on the exact stored content the repair was prepared from, checked inside the same SQL UPDATE that WordPress's normal wp_update_post() runs, so a concurrent editor save is never overwritten. Hooks, revisions and caches behave as for any WordPress save. On a conflict nothing is written, the affected results stay and the conflict is reported.
* Docs: the readme, user guide and README now describe the plugin for buyers: what it does and for whom, the scan workflow, how broken links and images are identified, review and repair actions, history versus the current audit, CSV export, scheduling, package contents, installation, first scan and hosting limits.
* Tests: regression tests for each fix (cron worker limit below 10 with an admin limit of 10 or more, CSV stream and header and row write failures, a failed history query with a later successful retry, and concurrent editor saves for Edit URL, Unlink and bulk repairs including one that lands between the comparison and the UPDATE).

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
