# Changelog

## 1.2.4

- Fix: the conflict check of Edit URL, Unlink and bulk repairs now compares the stored post content byte for byte inside the final SQL UPDATE (both sides are cast to binary strings in the column's character set). Before, the UPDATE used the column's collation, which on a default WordPress database ignores case and trailing spaces, so a concurrent editor save that changed only those could be overwritten. Such a change is now reported as a conflict, nothing is written, the editor's exact content survives and the affected results stay in the list. The normal wp_update_post() save, its hooks, revisions and cache handling are unchanged.
- Fix: the first background worker checks that the PHP DOM extension is available before it commits a staged replacement scan. Without DOM the replacement is aborted through the existing rollback path: the previous audit (dashboard rows, state and CSV export) is restored unchanged, no scan stays running or half committed, and the dashboard shows an actionable message asking you to enable the PHP DOM extension. A later scan works once DOM is available.
- Fix: a staged replacement is never committed when the first worker has too little execution time left to check even one URL (for example WordPress/PHP startup used most of max_execution_time, leaving a zero or near-zero budget). The worker checks the remaining budget before it commits; if it is below the time one check needs, the replacement is aborted through the existing rollback path, the previous audit, CSV export and history stay unchanged, and the dashboard explains how much time was left and asks the host to raise max_execution_time.
- Fix: CSV export is available for the previous audit while a replacement scan is staged and has not yet committed. The export holds the same scan lock the first worker needs, so the worker cannot switch audits while the file is being built, and the export is checked at the end to still belong to the same audit. Once the worker has committed the replacement and starts changing the current results, export is refused until that scan finishes.
- Fix: network deactivation on multisite now interrupts the active scan and clears UrlSniff's scheduled events on every site (the site context is always restored, and one failing site does not stop the others). Settings, completed results and scan history are kept. Deactivating on a single site affects only that site, and other plugins' events are not touched.
- Fix: the live results use translated strings. Row labels, statuses, types, row actions, the replacement-URL placeholder and accessible names, the empty state, progress labels, retry and fix-summary messages come from the localized `urlsniff` strings instead of English text in assets/admin.js, and they stay translated after every refresh. Status and type labels shown by PHP are translatable as well.
- Docs: the readme, user guide and README state that scan history keeps summary counts only, that detailed results and CSV export cover the current audit, and that a replacement scan changes the current detailed results when it commits. They describe the package contents, installation, the first scan, hosting and technical requirements (PHP DOM, cURL/libcurl, outbound HTTP/HTTPS, DNS, execution time limits, WP-Cron, firewalls and proxies) and explain that HTTP 403, 429, server failures and timeouts are inconclusive rather than proof of a broken link.
- Tests: regression tests for a zero and a near-zero worker budget, a case-only and a trailing-space concurrent edit between the comparison and the UPDATE, a first worker without DOM followed by a successful scan, export of 620 previous rows while the replacement is staged and while the worker is released mid-export, export after the commit, single-site and network deactivation on multisite, and a Node behaviour test that loads the real admin.js with a test translation.

## 1.2.3

- Fix: the scan lock is created with a single atomic INSERT IGNORE and read back from the database, never from the option cache. Previously a request whose cached "option does not exist" marker was stale could silently overwrite a lock that another request held (add_option() falls back to ON DUPLICATE KEY UPDATE), so two workers could believe they owned the scan. Every state and result write was already conditional on the lock token, so the displaced worker stopped at its next write; the lock itself is now exclusive.
- Fix: uninstalling UrlSniff from a multisite network now removes its tables, options and scheduled events from every site, not only from the site the uninstall ran on.
- Fix: the build script falls back to Python's zipfile module when `zip` is not installed (for example Git Bash on Windows), so the release package can be built on any system.
- Tests: regression tests for the atomic scan lock, multisite uninstall (tables, options, transients and scheduled events of every site, with unrelated data kept), RFC 3986 relative-URL resolution and filtered multisite repairs. The suite no longer makes network requests to WordPress.org and no longer depends on test order.

## 1.2.2

- Fix: a replacement scan no longer deletes the previous audit before the background worker is ready. The new scan is staged first; the previous results, dashboard and CSV export stay in place until the first worker has passed its own prerequisites (including its own PHP execution limit, which can differ from the admin request limit) and only then commits the replacement under the scan lock. If the worker cannot run, the previous audit is restored, the reason is shown and a later scan works normally.
- Fix: CSV export validates temporary storage, checks every header and row write, verifies the finished buffer and only then sends the download. A failed write, unavailable storage or an incomplete buffer returns a clear error instead of a truncated file that looks successful. The exact length is announced so an interrupted transfer is reported by the browser.
- Fix: a failed grouped history query is a read error. No zero-count summary is saved, the results remain and the operation is retried later with the correct totals.
- Fix: Edit URL, Unlink and bulk repairs share one conflict-safe save. The content update is conditional on the exact stored content the repair was prepared from, checked inside the same SQL UPDATE that WordPress's normal wp_update_post() runs, so a concurrent editor save is never overwritten. Hooks, revisions and caches behave as for any WordPress save. On a conflict nothing is written, the affected results stay and the conflict is reported.
- Docs: the readme, user guide and README now describe the plugin for buyers: what it does and for whom, the scan workflow, how broken links and images are identified, review and repair actions, history versus the current audit, CSV export, scheduling, package contents, installation, first scan and hosting limits.
- Tests: regression tests for each fix (cron worker limit below 10 with an admin limit of 10 or more, CSV stream and header and row write failures, a failed history query with a later successful retry, and concurrent editor saves for Edit URL, Unlink and bulk repairs including one that lands between the comparison and the UPDATE).

## 1.2.1

- Fix: bulk link replacements are matched against each post's original content and written in one update per post. A to B together with B to C turns the original A into B and the original B into C, in either selection order. Content that changed while the replacements were prepared, and selections that target the same link, are detected before anything is written, and only the results whose replacement was applied are cleared.
- Fix: reading scan progress no longer writes anything. Marking an overdue scan interrupted and saving a finished scan's history summary now take the scan lock, read the scan state again under it and change nothing if a newer scan has started, so a delayed progress request cannot affect a newer scan. Each summary counts only its own scan's results; results saved without a scan ID (by earlier versions) are attributed only to the stored scan that owns them.
- Fix: with a PHP max_execution_time below 10 seconds, a manual or scheduled scan is refused before the previous results are replaced. The explanation is shown, the previous results and CSV export stay available, and a scan started after the limit is raised works normally.
- Fix: CSV export is a consistent snapshot of the current audit. It holds the scan lock while it reads the rows in bounded 500-row chunks up to a fixed highest result ID, renewing the lock before every chunk and confirming it still owns it after the last one, so a replacement scan cannot start in the middle of an export or mix its rows into it (it reports that UrlSniff is busy until the export ends). The file is built first and sent only when complete; if the lock is lost or a database read fails (including a failed query that wpdb reports as an empty result), the export is refused with an error instead of a truncated file.
- Fix: Bulk replacements renew and re-verify the scan lock immediately before writing a post, and write nothing if this request no longer owns it.
- Fix: A redirect response with repeated Location headers is followed (first value) instead of causing a PHP warning; an empty Location is reported as a redirect error.
- Docs: the readme, user guide and listing text now say that scan history keeps summary counts only, that detailed results and CSV export cover the current audit, what the ZIP contains, how to install it and how to start the first scan, and which legacy results can still be repaired and which need a fresh scan.
- Tests: regression tests for every fix above (chained replacements in both selection orders, stale content, conflicts, a paused progress request with a new scan, short execution limits, a 620-row CSV export with a replacement scan between chunks and the legacy repair rules).

## 1.2.0

- Security: DNS pinning is installed and confirmed on the cURL handle before any connection is made, for the first request and for every redirect, including IP-literal URLs and same-site local URLs. The request is forced onto the cURL transport; if the pin cannot be installed or confirmed, or another transport would be used, nothing is sent. Verifying the connected address after the request remains as a secondary check.
- Security: libcurl older than 7.59.0 is refused before any request is made, because it can silently ignore multi-address and IPv6 CURLOPT_RESOLVE pins.
- Security: requests are never sent through an HTTP proxy, because a proxy chooses the destination address itself. Checks that would use a proxy are shown as Blocked, and the `urlsniff_allow_proxied_requests` filter has been removed.
- Fix: each check works within one elapsed-time budget covering UDP DNS lookups, redirects and requests. Background batches never use the operating-system DNS resolver, whose lookups cannot be time-limited (when UDP DNS is unusable they record an Error, and a manual Recheck may still use it), checkpoint their progress before every check and schedule their continuation before the worker's time runs out; an interrupted worker resumes from the last checkpoint. New filters: `urlsniff_check_time_budget`, `urlsniff_batch_time_budget`, `urlsniff_native_dns_min_time`, `urlsniff_dom_available`.
- Fix: a scan worker whose lock expired can no longer write results or scan state into a newer scan or schedule work. Every result and state write is conditional on the worker still holding the scan lock, and results record the scan that produced them (database version 4 adds `base_url` and `scan_id` columns).
- Fix: a new scan is created in a safe order. Its first batch is scheduled, its state is saved and read back, and only then are the previous results deleted. If scheduling or saving fails, or the results cannot be cleared, the previous audit is kept and the failure is reported.
- Fix: manual and scheduled scans check for PHP DOM before replacing results and show an actionable message. If DOM disappears mid-scan, the scan is marked interrupted and the results saved so far are kept.
- Fix: with a PHP max_execution_time below 10 seconds, or when slow startup leaves three batches in a row with no time to check any URL, a running scan stops with an explanation and keeps its saved results instead of rescheduling empty batches. The minimum is 10 seconds because WordPress and cron startup, the 5-second safety margin and one 2-second check all come out of the limit.
- Fix: the database version is recorded only after the upgrade has really added every column, so a failed upgrade is retried.
- Fix: relative links and images are resolved against the address (permalink) of the post that contains them, as a browser does (RFC 3986), instead of the site home address. Each result stores that address (database version 3 adds `url_resolution`). Edit URL, Unlink and bulk fixes use the same base and refuse to change content, asking for a new scan, when the post's address has changed since the scan.
- Fix: results saved by 1.1.1 or earlier (no stored address) are kept and marked as legacy. They can only drive edits of base-independent references when the old and new resolutions agree; this can include absolute, scheme-relative and root-relative references, but the latter two may need a fresh scan when the site home and post permalink differ. Path-relative and query-only references in legacy results need a fresh scan, even when both resolutions happen to agree.
- Docs: hosting requirements (PHP DOM, PHP cURL with SSL and libcurl 7.59.0+, a direct outbound connection, PHP max_execution_time, proxies defined only through environment variables and unreadable DNS settings) are listed in the readme and user guide with the exact dashboard messages.

## 1.1.1

- WPBay resubmission: bound built-in UDP DNS queries, cache successful DNS answers briefly, validate every resolved address consistently, and reject overlong hostnames.
- Keep DNS-pinned requests fail-closed when the required transport is unavailable; revalidate redirect destinations before requesting them.

## 1.1.0

- Security: use bounded UDP DNS lookups with a 60-second cache, validate every IPv4/IPv6 answer, and pin the HTTP request to the validated addresses so DNS rebinding cannot reach private networks. If UDP DNS is unavailable, the native resolver uses the host operating system's timeout behavior. Requests are not sent if pinning is unavailable (no cURL, or an HTTP proxy).
- Security: add hostname length and syntax validation; block numeric-shorthand hosts (for example 2130706433), IPv4-mapped/NAT64/6to4 IPv6 forms, carrier-grade NAT and other reserved ranges.
- Fix: percent-encoded characters in replacement URLs were stripped by edit and bulk-fix; CSV export now also neutralises cells starting with a tab or carriage return.
- Fix: dashboard page numbers beyond the last page no longer show an empty table.
- Change: a domain that does not exist (NXDOMAIN) is now reported as Broken instead of Blocked.
- UI: new Total Results / Broken / Healthy cards driven by stored results, plugin icon in the header, page navigation, and a dedicated Scan History page. Existing history data is unchanged.
- Tests: SSRF, DNS, statistics, history, AJAX permission and nonce tests; PHPUnit now discovers the test files.

## 1.0.0

- Initial release with daily, weekly, and 30-day automatic scans.
- Store unlimited scan summaries, display broken-link trends, and clear history independently of current results.
- Make result and history tables responsive on small screens; show live scan status while a scan is active.
- Add URL, domain, path-prefix, and post-ID scan exclusions.
- Add reviewed bulk link replacements with explicit confirmation.
- Add scan-aware controls, clearable scan history, and email support.
- Refresh scan progress and results automatically; reset old results only after scan confirmation.
- Record active scans as interrupted when the plugin is deactivated.
- Safely check same-origin internal URLs while preserving protections against private external destinations.
- Include searchable results, CSV export, scan settings, and uninstall cleanup.
