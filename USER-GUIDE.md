# UrlSniff User Guide

UrlSniff 1.1.0 helps WordPress site administrators find and review links and image URLs in site content. This guide describes the features included in version 1.1.0.

## Requirements

- WordPress 6.2 or newer.
- PHP 8.0 or newer.
- An account with permission to manage WordPress settings (normally an Administrator account).
- PHP's DOM extension, which UrlSniff uses to read links and image URLs from content.
- WordPress scheduled tasks (WP-Cron) for background scans and automatic scans. WP-Cron must be able to run for a scan to keep progressing.
- Outbound HTTP access from the WordPress server to the URLs being checked.

## Install and activate UrlSniff

1. Sign in to your WordPress dashboard with an Administrator account.
2. Open **Plugins → Add New Plugin** (the menu may be labelled **Add New**).
3. Select **Upload Plugin**, choose the UrlSniff ZIP file, and select **Install Now**.
4. When installation finishes, select **Activate Plugin**.
5. Open **UrlSniff** in the dashboard menu.

Activation creates UrlSniff's database tables and default settings. Deactivating the plugin keeps its saved results and settings, but stops scheduled tasks. If a scan is in progress when you deactivate it, that scan is recorded as interrupted. When the plugin is active again, its configured automatic schedule can be restored.

## Run your first scan

1. Open **UrlSniff** from the WordPress dashboard.
2. Select **Start scan**.
3. If current scan results exist, review the confirmation and choose **Start new scan** to replace them. Choose **Cancel** to keep the current results and leave the scan unchanged.
4. The dashboard shows **Preparing** and then **Scanning**, with completed and total content items. Results and counts update while work proceeds.
5. Wait for the status to show **Completed**. You can leave the page; the scan continues through WordPress scheduled tasks.

If there are no existing result rows, UrlSniff starts without asking for confirmation. A new scan replaces the previous current results; scan-history summaries are kept separately.

### What a scan checks

UrlSniff reads content in public post types whose status is **Published** or **Private**. It checks URLs found in standard link (`<a href>`) and image (`<img src>`) elements. It does not crawl every page of your public site or inspect every possible URL-bearing element.

Each scan processes a limited number of items per background request. The **URLs per background batch** setting can be set from 1 to 5; the plugin caps each request to five URL checks. Progress counts content items processed, not the number of links discovered.

## Understand scan results

The **Latest scan results** table shows the URL, associated content, link or image type, result, and (where applicable) a replacement URL field. The content title opens its WordPress edit screen.

Use the search field to search URLs, link text, and content titles. Use the status menu to filter results, then select **Filter**. The result count reflects the current filters. Results are paginated.

Common result statuses:

- **OK**: The checked URL returned a 2xx or 3xx HTTP response after UrlSniff followed any supported redirects.
- **Broken**: The final response was HTTP 404 or 410.
- **Error**: The check could not establish that the URL works or is broken, for example because of a request failure or another HTTP status.
- **Blocked**: UrlSniff refused to request a private or reserved destination for safety.
- **Redirect error**: A redirect destination was missing or the redirect limit was reached.

A non-404/410 response, such as a 403, rate limit, or server error, is not automatically classified as a broken link. Open the URL separately if you need to investigate further.

### Row actions

On a desktop, right-click a result row to open its actions. You can also focus a row with the keyboard and press **Shift+F10**. On a mobile screen, use the action buttons shown in each result card.

- **Recheck** checks that URL again and refreshes the result. The row is temporarily disabled while the check runs. Rechecking does not change the URL in your post.
- **Edit URL** lets you replace a matching link URL in the associated post or page. The old result is removed; run another scan to check the replacement.
- **Unlink** removes the link's `href` attribute while keeping its text. This action is available for links, not images.
- **Dismiss** removes the result from UrlSniff only. It does not change the link in your content, so a later scan can find it again.

These actions are unavailable while a scan is active. Editing actions also require permission to edit the associated post.

### Review several replacements

For eligible broken links, you can enter a replacement URL in the table and select the link's checkbox.

1. Select one or more broken link results and enter a different HTTP or HTTPS replacement URL for each.
2. Select **Preview selected fixes**.
3. Review the proposed changes in the dialog.
4. Select **Apply reviewed fixes** to update the matching links in their content.

UrlSniff does not guess replacement URLs or apply them without confirmation. Bulk fixes apply to links, not image results. The new URLs are not checked until a later scan.

## Recheck a URL

1. Find the result in **Latest scan results**. Use search or the status filter if needed.
2. Open the row actions (right-click or **Shift+F10** on desktop; use the card buttons on mobile).
3. Select **Recheck**.
4. Wait for the row to become available again and review its updated status.

Rechecks use the WordPress server to request the URL and do not change the post content.

## Export results to CSV

1. Wait until the scan is no longer active.
2. Select **Export CSV** above the results.
3. Open the downloaded `urlsniff-results-YYYY-MM-DD.csv` file in a spreadsheet application.

The export contains the current result set, not just the visible page or filtered rows. Its columns are URL, final URL, content title, post ID, type, HTTP status, result, error, and checked-at time in UTC. Export is unavailable during an active scan; results from an interrupted scan may still be available to export.

## Dashboard statistics

The dashboard shows three cards for the latest scan: **Total Results**, **Broken** and **Healthy**. They count stored results regardless of search and filter. Results that are neither broken nor healthy (errors, blocked, redirect problems) are counted in the total and noted as inconclusive.

## Scan history

Open **UrlSniff → Scan History** (its own page) to see scan history. It stores summary counts for completed and interrupted scans. It includes the finish time, status, completed/total content items, result count, broken count, change from the next older summary when available, and error count. Historical URLs and result rows are not stored in history.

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

When an automatic frequency is selected and saved, UrlSniff schedules scans through WordPress. Scheduled scans replace the current result set when they start, while adding a summary to scan history. A scheduled scan is skipped if another scan is still active.

WP-Cron is triggered by WordPress activity and may not run on time on a quiet site. If scans or automatic schedules are delayed, ask your hosting provider about keeping WordPress scheduled tasks running. UrlSniff does not configure a server cron job for you.

## Privacy and URL safety

Checks run from your WordPress server using the WordPress HTTP API. The host of each checked URL receives a normal HTTP request, including the server's IP address and standard request metadata. UrlSniff does not upload scan reports to a third-party service.

Private and reserved external destinations are blocked to reduce server-side request forgery risk. UrlSniff resolves each hostname itself with a short timeout, requires every resolved IPv4/IPv6 address to be public, and connects only to those validated addresses. This needs the PHP cURL extension and no HTTP proxy; otherwise checks show as Blocked and no request is sent. A domain that does not exist is shown as Broken. UrlSniff can check URLs belonging to the configured WordPress site's own origin, including local development installations, but this does not allow other private destinations. Redirects are checked one destination at a time and are subject to the same safety checks.

## Troubleshooting

### The scan stays on Preparing or does not make progress

Background work depends on WP-Cron. Visit the site and dashboard again, then check whether progress resumes. On low-traffic sites, ask your hosting provider to help keep WordPress scheduled tasks running. If UrlSniff reports that a scan was interrupted, start a new scan.

### The scan reports a scheduling or request error

Read the dashboard notice for the reported error. Check that WordPress scheduled tasks and outbound HTTP requests are allowed by your hosting environment. If the problem continues, contact your hosting provider or email UrlSniff support with the error text.

### A URL is shown as Blocked

UrlSniff blocks private and reserved destinations as a security measure. A local URL is allowed only when it belongs to the configured WordPress site's origin. Do not disable this protection to test an unrelated private host.

### A working URL is shown as Error

Error means UrlSniff could not confirm a successful response or a definitive missing-resource response. The destination may restrict automated requests, require authentication, rate-limit requests, or return a server error. Open the URL in a browser and investigate the reported HTTP status or error message.

### Expected links or images are missing from the results

Confirm that the content is in a public post type and has Published or Private status. Check that the URL is in a standard link `href` or image `src`, and review the external-link, image, and ignore settings. UrlSniff does not inspect every type of embedded or dynamically generated URL.

### CSV export is unavailable

Wait until the current scan completes or is interrupted, then select **Export CSV** again. The export is intentionally disabled while a scan is active.

## Data retention and uninstalling

Deactivation retains UrlSniff settings, results, and history. Starting a new scan replaces current results. **Clear History** removes summaries only.

To remove all UrlSniff data, deactivate and uninstall the plugin from **Plugins**. Uninstall deletes UrlSniff's result and history tables, settings, scan state, and scheduled tasks. Do not uninstall if you want to keep this data.

## Support

For installation, configuration, or reproducible UrlSniff issues, email [hello.codedbyabdullah@gmail.com](mailto:hello.codedbyabdullah@gmail.com). Include the WordPress and PHP versions and the exact error message, but do not send passwords or other sensitive information.
