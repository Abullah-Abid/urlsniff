=== UrlSniff – Broken Link Auditor ===
Contributors: urlsniff
Tags: broken links, link checker, site health, audit
Requires at least: 6.2
Requires PHP: 8.0
Stable tag: 1.2.0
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

1. Upload the `urlsniff` directory to `/wp-content/plugins/` or install the ZIP from Plugins > Add New > Upload Plugin.
2. Activate UrlSniff.
3. Open UrlSniff in the dashboard and start a scan. WP-Cron must run for background batches and automatic schedules to continue.

== Frequently Asked Questions ==

= Why do some checks show as blocked? =

UrlSniff blocks private or reserved external destinations to reduce server-side request forgery risk. It can check a local WordPress site's own same-origin URLs, including localhost, when that origin matches the configured site URL. This exception does not allow other private hosts or redirects to private destinations.

Checks are also shown as Blocked, without any request being sent, when PHP cURL is missing or WordPress is configured to use an HTTP proxy. Blocked does not mean the URL is broken. See Requirements, fix the reported requirement, then start a new scan.

= How are relative links resolved? =

Relative links and images are resolved against the address of the post or page that contains them, as a browser would. Each result remembers that address; if the post's permalink changes later, editing from that result is refused until you run a new scan. Results saved by UrlSniff 1.1.1 or earlier were resolved against the site home address; run a new scan to refresh them before editing their relative links.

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

= 1.2.0 =
* Security: libcurl older than 7.59.0 is refused before any request is made, because it can silently ignore multi-address and IPv6 CURLOPT_RESOLVE pins. The hosting requirements and dashboard notices list the version.
* Fix: each result stores the post address (permalink) its relative links were resolved against. Edit URL, Unlink and bulk fixes refuse to change content, and ask for a new scan, when the post's address has changed since the scan. Results saved by 1.1.1 or earlier (no stored address) can only drive edits of references that do not depend on the post address (absolute, scheme-relative and root-relative).
* Fix: background scan batches never use the operating-system DNS resolver, whose lookups cannot be time-limited; when UDP DNS is unusable they record an Error and a manual Recheck may still use it. The elapsed-time budget applies to UDP lookups, requests and redirects. (The 1.2.0 wording that the fallback was included in the budget only described a start condition.)
* Fix: a scan worker whose lock expired can no longer write results or scan state into a newer scan or schedule work: every result and state write is conditional on the worker still holding the scan lock, and results record the scan that produced them (database version 4 adds `base_url` and `scan_id` columns).
* Fix: a new scan is created in a safe order. The new state is saved and read back before previous results are deleted; if saving fails the previous audit is kept and the failure is reported; if clearing results fails the previous state is restored.
* Fix: the database version is recorded only after the upgrade really added every column, so a failed upgrade is retried. With a PHP max_execution_time below 10 seconds, or when slow startup leaves three batches in a row with no time to check any URL, the scan now stops with an explanation and keeps its saved results instead of rescheduling empty batches.
* Docs: hosting requirements now also list libcurl 7.59.0+, proxies defined only through environment variables (checks end as Error) and unreadable DNS settings.
* Security: DNS pinning is installed and confirmed on the cURL handle before any connection is made, for the first request and for every redirect. The request is forced onto the cURL transport; if the pin cannot be installed or confirmed, or another transport would be used, the handle is disabled and nothing is sent. IP-literal URLs and same-site local URLs are pinned too. Peer-address verification after the request remains as a secondary check.
* Security: requests are never sent through an HTTP proxy. The `urlsniff_allow_proxied_requests` filter has been removed; checks that would use a proxy are shown as Blocked.
* Fix: relative links and images are resolved against the address of the post that contains them (RFC 3986), instead of the site home address. Edit URL, Unlink and bulk fixes use the same base, so they change only the intended references. Results saved by earlier versions are kept and marked; edits to their relative links are refused unless the old and new resolutions agree (database version 3 adds a `url_resolution` column).
* Fix: manual and scheduled scans check for PHP DOM before replacing results and show an actionable message. If DOM disappears mid-scan, the scan is marked interrupted and the results saved so far are kept.
* Fix: previous results are kept until the new scan's first background batch has been scheduled. The first schedule and the state change happen under the scan lock; if scheduling fails, the previous results remain on the dashboard and in CSV export.
* Fix: each check works within one elapsed-time budget covering UDP DNS lookups, redirects and requests (background batches never start the operating-system resolver, which cannot be time-limited). Background batches checkpoint progress before every check and schedule their continuation before the worker's time runs out; an interrupted worker resumes from the last checkpoint. New filters: `urlsniff_check_time_budget`, `urlsniff_batch_time_budget`, `urlsniff_native_dns_min_time`, `urlsniff_dom_available`.
* Docs: hosting requirements (PHP DOM, PHP cURL with SSL, direct outbound connection) are listed in the readme and user guide, with the impact of a proxy and the exact dashboard messages.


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
