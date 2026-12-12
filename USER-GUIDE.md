# UrlSniff User Guide

UrlSniff 1.2.4 helps WordPress site administrators find and review links and image URLs in site content. This guide describes the features included in version 1.2.4.

**What UrlSniff keeps.** UrlSniff keeps one detailed audit, the current audit: the results of the most recent scan, with their row actions, bulk fixes and CSV export. It does not keep earlier detailed results and does not offer historical detailed-result snapshots; a replacement scan changes the current detailed results when it commits (see **Run your first scan**). What it keeps from earlier scans is a summary of counts (status, dates, post and result counts, broken and error counts) on the Scan History page.

## Requirements

- WordPress 6.2 or newer.
- PHP 8.0 or newer.
- An account with permission to manage WordPress settings (normally an Administrator account).
- **PHP DOM extension** (`ext-dom`), which UrlSniff uses to read links and image URLs from content.
- **PHP cURL extension** with SSL support, which UrlSniff uses to connect only to addresses it has validated.
- **A direct outbound connection** from the WordPress server to the URLs being checked (no HTTP proxy configured in WordPress through `WP_PROXY_HOST`).
- **PHP `max_execution_time` of at least 10 seconds** (or unlimited; 30 seconds or more is recommended). If a background scan has no time left to check any URL for three batches in a row, UrlSniff stops it, keeps the saved results and shows an error asking you to raise the limit.
- **Working DNS resolution** from the server. UrlSniff resolves each hostname itself and connects only to public addresses it has validated.
- WordPress scheduled tasks (WP-Cron) for background scans and automatic scans. WP-Cron must be able to run for a scan to keep progressing, and scheduled scans need it too.
- Outbound HTTP/HTTPS requests that your host allows. Hosting firewalls, security plugins, DNS restrictions, proxies and outbound request policies can block or change checks. UrlSniff does not bypass them and cannot guarantee that every URL can be checked.

### Hosting requirements and what happens when one is missing

Most hosts provide PHP DOM and PHP cURL by default. UrlSniff checks these requirements on its dashboard and settings pages and shows a **Hosting requirement** notice for each one that is not met. The notices use the exact wording below.

**PHP DOM missing.** The notice reads:

> UrlSniff needs the PHP DOM extension (ext-dom, usually provided by the php-xml package) to read links and images from your content. Ask your host to enable it.

Without DOM, UrlSniff cannot read your content, so it does not start a manual or scheduled scan and keeps your existing results. If DOM is only found to be missing when the first background worker of a new scan runs, the new scan is cancelled before anything is replaced: your previous results and CSV export stay exactly as they were and the dashboard shows this message. Enable the extension, then start the scan again. If DOM becomes unavailable while a scan is running, the scan is marked **Interrupted** and the results saved so far are kept.

**PHP cURL missing.** The notice reads:

> UrlSniff needs the PHP cURL extension (with SSL support for HTTPS links) to check links safely. Until it is available, every check is shown as Blocked and no request is sent. Ask your host to enable PHP cURL.

**libcurl too old.** UrlSniff needs libcurl 7.59.0 or newer, because older versions can silently ignore the address pinning. The notice reads:

> UrlSniff needs libcurl (the library behind PHP cURL) version 7.59.0 or newer. Older versions can silently ignore the address pinning that keeps checks away from private networks, so until cURL is updated every check is shown as Blocked and no request is sent. Ask your host to update cURL.

**HTTP proxy configured.** The notice reads:

> WordPress is configured to send requests through an HTTP proxy (WP_PROXY_HOST). UrlSniff needs a direct outbound connection so each check connects only to the addresses it validated. Checks that would use the proxy are shown as Blocked and are not sent. Ask your host for direct outbound HTTP/HTTPS access.

Why a proxy matters: when WordPress sends a request through a proxy, the proxy (not your server) decides which address to connect to. UrlSniff then cannot guarantee that the connection goes to the public address it validated, which is the protection against requests to private networks (server-side request forgery and DNS rebinding). Rather than send a request it cannot confine, UrlSniff records the check as **Blocked**. Hosts listed in `WP_PROXY_BYPASS_HOSTS` do not use the proxy and are checked normally. To check all URLs, remove the proxy setting or ask your host for direct outbound HTTP/HTTPS access.

**Proxy set only through the server environment.** If the environment variables HTTP_PROXY, HTTPS_PROXY or ALL_PROXY define a proxy but WordPress itself does not (no `WP_PROXY_HOST`), UrlSniff ignores the proxy and connects directly. On a host that only allows outbound traffic through that proxy, checks then end as **Error** (connection failed), not Blocked. The notice reads:

> The server environment defines an HTTP proxy (HTTP_PROXY, HTTPS_PROXY or ALL_PROXY). UrlSniff does not use it and connects directly, so each check connects only to the addresses it validated. If your host allows outbound connections only through that proxy, checks fail with a connection Error. Ask your host for direct outbound HTTP/HTTPS access.

**DNS settings unreadable.** UrlSniff resolves hostnames itself with a time limit. If it cannot read the server's DNS settings, background scans record hostname checks as **Error**, because the operating system's resolver cannot be time-limited and could stall the scan; **Recheck** may still use it. The notice reads:

> UrlSniff could not read this server's DNS settings (/etc/resolv.conf). Background scans only use DNS lookups that UrlSniff can time-limit, so they record hostname checks as Error. Use Recheck to check a URL manually, or ask your host to make /etc/resolv.conf readable.

A **Blocked** result caused by a missing requirement means no request was sent to that URL. It does not mean the URL is broken. Once the requirement is met, run a new scan or recheck the URL.

Editing after a post moves: each result remembers the post address its relative links were resolved against. If the post's permalink has changed since the scan (for example it was moved under another parent or its slug changed), **Edit URL**, **Unlink** and bulk fixes refuse to change anything and ask you to run a new scan, so no other link is edited by mistake.

## What is in the ZIP file

The release ZIP (`urlsniff-1.2.4.zip`) contains a single `urlsniff` folder with the plugin: `urlsniff.php`, `uninstall.php`, the `includes` and `assets` folders, `readme.txt`, this `USER-GUIDE.md`, `CHANGELOG.md` and the `LICENSE`. It contains no development files, test files or third-party libraries, so it can be uploaded to WordPress as it is.

## Install and activate UrlSniff

1. Sign in to your WordPress dashboard with an Administrator account.
2. Open **Plugins → Add New Plugin** (the menu may be labelled **Add New**).
3. Select **Upload Plugin**, choose the UrlSniff ZIP file, and select **Install Now**.
4. When installation finishes, select **Activate Plugin**.
5. Open **UrlSniff** in the dashboard menu, then follow **Run your first scan** below: select **Start scan** and wait for the status to show **Completed**.

Activation creates UrlSniff's database tables and default settings. Deactivating the plugin keeps its saved results, settings and history, but stops UrlSniff's scheduled tasks. If a scan is in progress when you deactivate it, that scan is recorded as interrupted. On a multisite network, deactivating the plugin for the whole network does this on every site; deactivating it on a single site affects only that site. When the plugin is active again, its configured automatic schedule can be restored.

## Run your first scan

1. Open **UrlSniff** from the WordPress dashboard.
2. Select **Start scan**.
3. If current scan results exist, review the confirmation and choose **Start new scan** to replace them. Choose **Cancel** to keep the current results and leave the scan unchanged.
4. The dashboard shows **Preparing** and then **Scanning**, with completed and total content items. Results and counts update while work proceeds.
5. Wait for the status to show **Completed**. You can leave the page; the scan continues through WordPress scheduled tasks.

If there are no existing result rows, UrlSniff starts without asking for confirmation. A new scan replaces the detailed results of the previous audit; scan-history summaries are kept separately.

A replacement scan changes the current detailed results when it commits, and only then. Your previous results are replaced only once the new scan can actually run. UrlSniff first checks the requirements for background work (PHP DOM and a PHP `max_execution_time` of at least 10 seconds, or unlimited) and then schedules the first background batch. The previous results are then removed only when that first background batch starts and passes its own checks, including the time limit that applies to background requests, which can differ from the limit of the dashboard request. Until then the dashboard and CSV export keep showing the previous audit (you can still export it while the new scan waits for its first background batch), and if the background batch cannot run, the previous audit is restored with the reason shown above the results. If the scan cannot start (for example because PHP DOM is missing, the execution limit is too short or WordPress startup leaves the background worker less than a few seconds of it, or WordPress cannot schedule the background task), UrlSniff shows the reason and keeps the previous results on the dashboard and in CSV export. This applies to manual scans and to automatic scans alike (an automatic scan shows its reason as a notice on the dashboard). After the host raises the limit, start the scan again and it runs normally.

### What a scan checks

UrlSniff reads content in public post types whose status is **Published** or **Private**. It checks URLs found in standard link (`<a href>`) and image (`<img src>`) elements. It does not crawl every page of your public site or inspect every possible URL-bearing element.

Each scan processes a limited number of items per background request. The **URLs per background batch** setting can be set from 1 to 5; the plugin caps each request to five URL checks. Progress counts content items processed, not the number of links discovered.

Relative links and images (for example `image.jpg`, `../guide/`, `?page=2` or `/about/`) are resolved against the address of the post or page that contains them, the same way a browser resolves them.

Each background request also works within a time limit that covers DNS lookups, redirects and requests together. The server's PHP `max_execution_time` must be at least 10 seconds (or unlimited), and 30 seconds or more is recommended, because WordPress and cron startup use part of it. With a lower limit, or if three background batches in a row have no time left to check any URL, UrlSniff stops the scan, keeps the results saved so far and tells you to raise the limit; start a new scan afterwards. If two scan workers ever overlap (for example after a worker was stopped and its lock expired), only the worker that still holds the scan lock may save results or progress, so an old worker can never write into a newer scan. UrlSniff saves its progress and schedules the next batch before that limit is reached, so a slow site or slow DNS server does not stop the scan. A URL that cannot be finished within the limit is retried once in the next batch and, if it still cannot finish, is recorded as **Error** with the message "UrlSniff could not finish checking this URL within its time limit."

## Understand scan results

The **Latest scan results** table shows the URL, associated content, link or image type, result, and (where applicable) a replacement URL field. The content title opens its WordPress edit screen.

Use the search field to search URLs, link text, and content titles. Use the status menu to filter results, then select **Filter**. The result count reflects the current filters. Results are paginated.

Common result statuses:

- **OK**: The checked URL returned a 2xx or 3xx HTTP response after UrlSniff followed any supported redirects.
- **Broken**: The final response was HTTP 404 or 410.
- **Error**: The check could not establish that the URL works or is broken, for example because of a request failure or another HTTP status.
- **Blocked**: UrlSniff did not send the request, either because the destination is private or reserved, or because a hosting requirement (PHP cURL, a direct connection) is not met. See **Hosting requirements**.
- **Redirect error**: A redirect destination was missing or the redirect limit was reached.

A non-404/410 response, such as a 403, rate limit, or server error, is not automatically classified as a broken link. Open the URL separately if you need to investigate further.

### Inconclusive results

HTTP **403** (the site refuses automated requests) and **429** (too many requests) are generally inconclusive, not proof that a URL is broken. So are server failures (HTTP 5xx), timeouts and other temporary network failures: they are shown as **Error**. Do not assume that every unsuccessful response is a permanently broken link. Open the URL in a browser, use **Recheck** later, and investigate before you edit or remove a link. Only HTTP 404 and 410 are shown as **Broken**.

### Row actions

On a desktop, right-click a result row to open its actions. You can also focus a row with the keyboard and press **Shift+F10**. On a mobile screen, use the action buttons shown in each result card.

- **Recheck** checks that URL again and refreshes the result. The row is temporarily disabled while the check runs. Rechecking does not change the URL in your post.
- **Edit URL** lets you replace a matching link URL in the associated post or page. Only references in that post that resolve to the result's URL are changed. The old result is removed; run another scan to check the replacement.
- **Unlink** removes the link's `href` attribute while keeping its text. This action is available for links, not images.
- **Dismiss** removes the result from UrlSniff only. It does not change the link in your content, so a later scan can find it again.

These actions are unavailable while a scan is active. Editing actions also require permission to edit the associated post.

Edit URL, Unlink and bulk fixes only write to a post whose stored content is still exactly the content the change was prepared from. If someone saved the post in the WordPress editor in the meantime, UrlSniff does not overwrite that newer version: nothing is changed, the affected results stay in the list, and the message says the content changed while the repair was being prepared. Recheck the link or start a new scan, then repeat the repair.

#### Results saved by UrlSniff 1.1.1 or earlier

Those results resolved relative links against the site's home address instead of the post's address, and they did not store the post address. UrlSniff keeps them and marks them as legacy results. For a legacy result, **Edit URL**, **Unlink** and bulk fixes change only a reference whose meaning does not depend on the post's address, and only when the old and the new resolution agree:

| Reference in the content | Example | Repair from a legacy result |
| --- | --- | --- |
| Absolute | `https://example.com/page` | Allowed. |
| Scheme-relative | `//example.com/page` | Allowed only when it resolves to the saved URL against the current post permalink; a different scheme requires a fresh scan. |
| Root-relative | `/page` | Allowed only when it resolves to the saved URL against the current post permalink; a different scheme, host or port requires a fresh scan. |
| Path-relative | `page`, `../page` | Not allowed. It needs a fresh scan, even when the old and new resolutions happen to agree (for example a post whose address is at the site root). |
| Query-only | `?page=2` | Not allowed. It needs a fresh scan. |

The site home address and a post's permalink can use different schemes, hosts or ports, so scheme-relative and root-relative references are not always eligible.

When a legacy result has no eligible reference, UrlSniff leaves the content unchanged, keeps the result and asks you to run a new scan; the new result stores the post address and can then be repaired like any other. Results from a scan run with UrlSniff 1.2.0 or newer are not legacy results.

### Review several replacements

For eligible broken links, you can enter a replacement URL in the table and select the link's checkbox.

1. Select one or more broken link results and enter a different HTTP or HTTPS replacement URL for each.
2. Select **Preview selected fixes**.
3. Review the proposed changes in the dialog.
4. Select **Apply reviewed fixes** to update the matching links in their content.

UrlSniff does not guess replacement URLs or apply them without confirmation. Bulk fixes apply to links, not image results. The new URLs are not checked until a later scan.

All replacements selected for one post are matched against the post's original content and written in a single update. If you replace A with B and B with C, the original A becomes B and the original B becomes C, whatever order you selected them in. If the post was edited while the replacements were being prepared, no selected replacement for that post is applied. If two selected replacements target the same link, those conflicting replacements fail, but other non-conflicting replacements for that post can still apply. A result is removed only when its replacement was applied; the other results stay, and the dialog lists each outcome.

## Recheck a URL

1. Find the result in **Latest scan results**. Use search or the status filter if needed.
2. Open the row actions (right-click or **Shift+F10** on desktop; use the card buttons on mobile).
3. Select **Recheck**.
4. Wait for the row to become available again and review its updated status.

Rechecks use the WordPress server to request the URL and do not change the post content.

## Export results to CSV

1. Wait until the scan is no longer active. (While a replacement scan is waiting for its first background batch, the export contains the previous audit.)
2. Select **Export CSV** above the results.
3. Open the downloaded `urlsniff-results-YYYY-MM-DD.csv` file in a spreadsheet application.

The export contains the current audit (the whole current result set), not just the visible page or filtered rows, and it does not include earlier scans: UrlSniff keeps no earlier detailed results. Its columns are URL, final URL, content title, post ID, type, HTTP status, result, error, and checked-at time in UTC. Export is unavailable while a scan is changing the current results, which starts when a replacement scan commits and ends when it finishes; results from an interrupted scan may still be available to export.

The file is built completely and checked before the download starts. If temporary storage is unavailable, a write fails or the file cannot be completed, UrlSniff shows an error and no file is sent, so a downloaded CSV is never silently incomplete.

The export is one consistent snapshot of that audit. Rows are read in bounded chunks of 500 while UrlSniff holds its scan lock, so a new scan cannot start (it reports that UrlSniff is busy) and cannot mix its rows into a download that is in progress. Start the new scan after the download has finished.

## Dashboard statistics

The dashboard shows three cards for the latest scan: **Total Results**, **Broken** and **Healthy**. They count stored results regardless of search and filter. Results that are neither broken nor healthy (errors, blocked, redirect problems) are counted in the total and noted as inconclusive.

## Scan history

Open **UrlSniff → Scan History** (its own page) to see scan history. It stores a summary for each completed or interrupted scan, with counts only. It includes the finish time, status, completed/total content items, result count, broken count, change from the next older summary when available, and error count. Historical URLs and detailed result rows are not stored in history, so the details of an earlier scan cannot be shown or exported later; only the current audit has them. Each summary counts only the results of its own scan.

1. The newest summaries appear first.
2. Select **Load older scans** to view more summaries. History is kept without a fixed retention limit and loaded in pages.
3. Select **Clear History** and confirm to remove all scan summaries.

Clearing history does not remove current scan results. The button is disabled when there is no history or while a scan is active.

## Configure settings

Open **UrlSniff → Settings** to change scan options. Select **Save settings** when finished.

- **URLs per background batch**: Choose 1 to 5. Each background request is capped at five URL checks.
- **Request timeout**: Choose 3 to 15 seconds. Background scans cap the timeout at 8 seconds per check; manual rechecks can use the configured timeout.
- **Automatic scans**: Choose Disabled, Daily, Weekly, or Every 30 days.
- **Check external links**: Turn off to skip external URLs in future scans. Internal URLs on the configured WordPress site can still be checked.
- **Check image URLs**: Turn off to skip image sources in future scans.
- **Ignore exact URLs**: Enter one HTTP or HTTPS URL per line.
- **Ignore domains**: Enter one domain per line. A domain rule also applies to its subdomains.
- **Ignore URL prefixes**: Enter one full HTTP or HTTPS URL prefix per line.
- **Ignore post IDs**: Enter one numeric post ID per line.

Ignore rules apply to future scans; they do not automatically remove results already saved.

## Automatic scans and background processing

When an automatic frequency is selected and saved, UrlSniff schedules scans through WordPress. Scheduled scans replace the current result set when they start, while adding a summary to scan history. A scheduled scan is skipped if another scan is still active, and it does not replace your results if it cannot start (for example when PHP DOM is missing).

WP-Cron is triggered by WordPress activity and may not run on time on a quiet site. If scans or automatic schedules are delayed, ask your hosting provider about keeping WordPress scheduled tasks running. UrlSniff does not configure a server cron job for you.

## Privacy and URL safety

Checks run from your WordPress server using the WordPress HTTP API. The host of each checked URL receives a normal HTTP request, including the server's IP address and standard request metadata. UrlSniff does not upload scan reports to a third-party service.

Private and reserved external destinations are blocked to reduce server-side request forgery risk. UrlSniff resolves each hostname itself with a short timeout, requires every resolved IPv4/IPv6 address to be public, and connects only to those validated addresses. The connection is pinned to those addresses before any network request is made, for the first request and for every redirect; if the pin cannot be installed and confirmed, the request is not sent. This needs the PHP cURL extension and a direct connection (no HTTP proxy); otherwise checks show as Blocked and no request is sent (see **Hosting requirements**). A domain that does not exist is shown as Broken. UrlSniff can check URLs belonging to the configured WordPress site's own origin, including local development installations, but this does not allow other private destinations. Redirects are checked one destination at a time and are subject to the same safety checks.

## Troubleshooting

### The scan stays on Preparing or does not make progress

Background work depends on WP-Cron. Visit the site and dashboard again, then check whether progress resumes. On low-traffic sites, ask your hosting provider to help keep WordPress scheduled tasks running. If UrlSniff reports that a scan was interrupted, start a new scan.

### The scan reports a scheduling or request error

Read the dashboard notice for the reported error. Check that WordPress scheduled tasks and outbound HTTP requests are allowed by your hosting environment. If the problem continues, contact your hosting provider or email UrlSniff support with the error text.

### A URL is shown as Blocked

UrlSniff blocks private and reserved destinations as a security measure. A local URL is allowed only when it belongs to the configured WordPress site's origin. Do not disable this protection to test an unrelated private host.

If many or all URLs are Blocked, look for a **Hosting requirement** notice on the UrlSniff dashboard. A missing PHP cURL extension or an HTTP proxy blocks checks without sending any request. Fix the requirement, then start a new scan.

### A working URL is shown as Error

Error means UrlSniff could not confirm a successful response or a definitive missing-resource response. The destination may restrict automated requests, require authentication, rate-limit requests, or return a server error. Open the URL in a browser and investigate the reported HTTP status or error message.

### Expected links or images are missing from the results

Confirm that the content is in a public post type and has Published or Private status. Check that the URL is in a standard link `href` or image `src`, and review the external-link, image, and ignore settings. UrlSniff does not inspect every type of embedded or dynamically generated URL.

### CSV export is unavailable

Wait until the current scan completes or is interrupted, then select **Export CSV** again. The export is intentionally disabled while a scan is changing the current results (after a replacement scan has committed, until it finishes); it stays available while a replacement is only waiting for its first background batch. If the page says UrlSniff is busy with another operation, another export or a recheck is running; try again shortly.

## Data retention and uninstalling

Deactivation retains UrlSniff settings, results, and history. Starting a new scan replaces the detailed results of the current audit; earlier detailed results are not kept. **Clear History** removes summaries only.

To remove all UrlSniff data, deactivate and uninstall the plugin from **Plugins**. Uninstall deletes UrlSniff's result and history tables, settings, scan state, and scheduled tasks. Do not uninstall if you want to keep this data.

## Support

For installation, configuration, or reproducible UrlSniff issues, email [hello.codedbyabdullah@gmail.com](mailto:hello.codedbyabdullah@gmail.com). Include the WordPress and PHP versions and the exact error message, but do not send passwords or other sensitive information.
