# Changelog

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
