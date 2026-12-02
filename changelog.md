# Changelog

## 1.1.0

- Add selectable daily, weekly, and 30-day automatic scans.
- Store the latest 25 scan summaries and display broken-link trends.
- Add URL, domain, path-prefix, and post-ID scan exclusions.
- Add reviewed bulk link replacement with explicit confirmation.
- Add scan-safe controls, protected result clearing, and seller email support.

## 1.0.2

- Disable scan and results-clearing controls while a scan is active.
- Add safe results clearing and dashboard email support.

## 1.0.1

- Refresh scan progress, result rows, and counts automatically in the dashboard.
- Reset previous results and queued work when a new scan is confirmed.
- Retry confirmed scan starts when a batch temporarily holds the scan lock.
- Add same-origin checks for configured local WordPress installations while preserving private-network protections for external requests and redirects.
- Resolve root-relative links from the origin instead of incorrectly prefixing the WordPress subdirectory.

## 1.0.0

- Initial release of UrlSniff with scheduled auditing, URL safety controls, results management, CSV export, settings, and uninstall cleanup.
