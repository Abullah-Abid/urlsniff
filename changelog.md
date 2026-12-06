# Changelog

## 1.2.0

- Security: libcurl older than 7.59.0 is refused before any request is made, because it can silently ignore multi-address and IPv6 CURLOPT_RESOLVE pins. The hosting requirements and dashboard notices list the version.
- Fix: each result stores the post address (permalink) its relative links were resolved against. Edit URL, Unlink and bulk fixes refuse to change content, and ask for a new scan, when the post's address has changed since the scan. Results saved by 1.1.1 or earlier (no stored address) can only drive edits of references that do not depend on the post address (absolute, scheme-relative and root-relative).
- Fix: background scan batches never use the operating-system DNS resolver, whose lookups cannot be time-limited; when UDP DNS is unusable they record an Error and a manual Recheck may still use it. The elapsed-time budget applies to UDP lookups, requests and redirects. (The 1.2.0 wording that the fallback was included in the budget only described a start condition.)
- Fix: a scan worker whose lock expired can no longer write results or scan state into a newer scan or schedule work: every result and state write is conditional on the worker still holding the scan lock, and results record the scan that produced them (database version 4 adds `base_url` and `scan_id` columns).
- Fix: a new scan is created in a safe order. The new state is saved and read back before previous results are deleted; if saving fails the previous audit is kept and the failure is reported; if clearing results fails the previous state is restored.
- Fix: the database version is recorded only after the upgrade really added every column, so a failed upgrade is retried. With a PHP max_execution_time below 10 seconds, or when slow startup leaves three batches in a row with no time to check any URL (no check started and no post finished), the scan now stops with an explanation and keeps its saved results instead of rescheduling empty batches. The minimum is 10 seconds because WordPress and cron startup, the 5-second safety margin and one 2-second check all come out of the limit.
- Docs: hosting requirements now also list libcurl 7.59.0+, proxies defined only through environment variables (checks end as Error) and unreadable DNS settings.
- Security: DNS pinning is installed and confirmed on the cURL handle before any connection is made, for the first request and for every redirect. The request is forced onto the cURL transport; if the pin cannot be installed or confirmed, or another transport would be used, the handle is disabled and nothing is sent. IP-literal URLs and same-site local URLs are pinned too. Peer-address verification after the request remains as a secondary check.
- Security: requests are never sent through an HTTP proxy. The `urlsniff_allow_proxied_requests` filter has been removed; checks that would use a proxy are shown as Blocked.
- Fix: relative links and images are resolved against the address of the post that contains them (RFC 3986), instead of the site home address. Edit URL, Unlink and bulk fixes use the same base, so they change only the intended references. Results saved by earlier versions are kept and marked; edits to their relative links are refused unless the old and new resolutions agree (database version 3 adds a `url_resolution` column).
- Fix: manual and scheduled scans check for PHP DOM before replacing results and show an actionable message. If DOM disappears mid-scan, the scan is marked interrupted and the results saved so far are kept.
- Fix: previous results are kept until the new scan's first background batch has been scheduled. The first schedule and the state change happen under the scan lock; if scheduling fails, the previous results remain on the dashboard and in CSV export.
- Fix: each check works within one elapsed-time budget covering UDP DNS lookups, redirects and requests (background batches never start the operating-system resolver, which cannot be time-limited). Background batches checkpoint progress before every check and schedule their continuation before the worker's time runs out; an interrupted worker resumes from the last checkpoint. New filters: `urlsniff_check_time_budget`, `urlsniff_batch_time_budget`, `urlsniff_native_dns_min_time`, `urlsniff_dom_available`.
- Docs: hosting requirements (PHP DOM, PHP cURL with SSL, direct outbound connection) are listed in the readme and user guide, with the impact of a proxy and the exact dashboard messages.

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
