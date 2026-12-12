<?php
/**
 * Dashboard, settings, exports, and authenticated actions.
 *
 * @package UrlSniff
 */

namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers the UrlSniff dashboard and its administrative actions.
 *
 * @package UrlSniff
 */
final class Admin {
	const HISTORY_PAGE_SIZE = 25;

	/**
	 * The singleton admin controller.
	 *
	 * @var self|null
	 */
	private static $instance;

	/**
	 * Get the admin controller singleton.
	 *
	 * @return self
	 */
	public static function instance() {
		if ( ! self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}
	/**
	 * Register dashboard and action hooks.
	 *
	 * @return void
	 */
	private function __construct() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_post_urlsniff_export', array( $this, 'export_csv' ) );
		foreach ( array( 'start_scan', 'progress', 'history_page', 'clear_history', 'bulk_fix', 'recheck', 'unlink', 'edit_url', 'delete_result' ) as $action ) {
			add_action( 'wp_ajax_urlsniff_' . $action, array( $this, $action ) );
		}
		add_action( 'admin_post_urlsniff_save_settings', array( $this, 'save_settings' ) );
	}
	/**
	 * Register the UrlSniff dashboard pages.
	 *
	 * @return void
	 */
	public function menu() {
		add_menu_page( __( 'UrlSniff', 'urlsniff' ), __( 'UrlSniff', 'urlsniff' ), 'manage_options', 'urlsniff', array( $this, 'render' ), 'dashicons-admin-links', 81 );
		add_submenu_page( 'urlsniff', __( 'UrlSniff Dashboard', 'urlsniff' ), __( 'Dashboard', 'urlsniff' ), 'manage_options', 'urlsniff', array( $this, 'render' ) );
		add_submenu_page( 'urlsniff', __( 'UrlSniff Scan History', 'urlsniff' ), __( 'Scan History', 'urlsniff' ), 'manage_options', 'urlsniff-history', array( $this, 'render_history' ) );
		add_submenu_page( 'urlsniff', __( 'UrlSniff Settings', 'urlsniff' ), __( 'Settings', 'urlsniff' ), 'manage_options', 'urlsniff-settings', array( $this, 'render_settings' ) );
	}
	/**
	 * Enqueue dashboard assets on UrlSniff pages.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function assets( $hook ) {
		if ( false === strpos( $hook, 'urlsniff' ) ) {
			return;
		}
		wp_enqueue_style( 'urlsniff-admin', URLSNIFF_URL . 'assets/admin.css', array(), URLSNIFF_VERSION );
		wp_enqueue_script( 'urlsniff-admin', URLSNIFF_URL . 'assets/admin.js', array(), URLSNIFF_VERSION, true );
		wp_localize_script(
			'urlsniff-admin',
			'urlsniffConfig',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'urlsniff_action' ),
				'strings' => array(
					'working'                  => __( 'Working…', 'urlsniff' ),
					'waitingForScan'           => __( 'Waiting for the current scan batch to finish before starting the new scan…', 'urlsniff' ),
					'confirmUnlink'            => __( 'The link will be removed while its text is kept.', 'urlsniff' ),
					'confirmDelete'            => __( 'This removes the result from UrlSniff; your post content will not change.', 'urlsniff' ),
					'confirmScan'              => __( 'This replaces the current scan queue.', 'urlsniff' ),
					'confirmClearHistory'      => __( 'Current scan results will be kept.', 'urlsniff' ),
					'historyCleared'           => __( 'Scan history cleared. Current results were kept.', 'urlsniff' ),
					'searchFilter'             => __( 'Search', 'urlsniff' ),
					'statusFilter'             => __( 'Status', 'urlsniff' ),
					'startScan'                => __( 'Start scan', 'urlsniff' ),
					'preparing'                => __( 'Preparing…', 'urlsniff' ),
					'scanning'                 => __( 'Scanning…', 'urlsniff' ),
					'fixesApplied'             => __( 'Selected link fixes were processed.', 'urlsniff' ),
					'fixesSelectionRequired'   => __( 'Select broken links and enter a proposed replacement URL for each one.', 'urlsniff' ),
					'rechecking'               => __( 'Rechecking URL…', 'urlsniff' ),
					'scanDialogTitle'          => __( 'Start a new scan?', 'urlsniff' ),
					'startNewScan'             => __( 'Start new scan', 'urlsniff' ),
					'clearHistoryDialogTitle'  => __( 'Clear scan history?', 'urlsniff' ),
					'clearHistoryAction'       => __( 'Clear history', 'urlsniff' ),
					'loadOlderHistory'         => __( 'Load older scans', 'urlsniff' ),
					'loadingHistory'           => __( 'Loading…', 'urlsniff' ),
					'completedScansEmpty'      => __( 'Completed scans will appear here.', 'urlsniff' ),
					'historyChangeUnavailable' => __( '—', 'urlsniff' ),
					'scanInProgress'           => __( 'Scan in progress. Numbers update as results arrive.', 'urlsniff' ),
					/* translators: %s: date and time the latest scan finished. */
					'latestFinished'           => __( 'Latest scan finished %s', 'urlsniff' ),
					/* translators: %s: number of inconclusive results. */
					'includesInconclusive'     => __( 'Includes %s inconclusive', 'urlsniff' ),
					'privacyFootnote'          => __( 'Checks run from your server. Checked hosts receive ordinary HTTP requests and standard request metadata; scan reports are not uploaded to third parties.', 'urlsniff' ),
					'unlinkDialogTitle'        => __( 'Remove this link?', 'urlsniff' ),
					'unlinkAction'             => __( 'Unlink', 'urlsniff' ),
					'dismissDialogTitle'       => __( 'Dismiss this result?', 'urlsniff' ),
					'dismissAction'            => __( 'Dismiss result', 'urlsniff' ),
					'editUrlDialogTitle'       => __( 'Edit URL', 'urlsniff' ),
					'editUrlPrompt'            => __( 'Enter a replacement HTTP or HTTPS URL:', 'urlsniff' ),
					'replacementUrlLabel'      => __( 'Replacement URL', 'urlsniff' ),
					'saveUrl'                  => __( 'Save URL', 'urlsniff' ),
					'cancelAction'             => __( 'Cancel', 'urlsniff' ),
					'invalidUrl'               => __( 'Enter a valid HTTP or HTTPS URL.', 'urlsniff' ),
					'dialogUnavailable'        => __( 'This browser cannot open the UrlSniff action dialog.', 'urlsniff' ),
					'unreadableResponse'       => __( 'The server returned an unreadable response.', 'urlsniff' ),
					'requestFailed'            => __( 'Request failed.', 'urlsniff' ),
					'readyToScan'              => __( 'Ready to scan', 'urlsniff' ),
					'preparingScan'            => __( 'Preparing scan', 'urlsniff' ),
					/* translators: 1: number of posts scanned, 2: total number of posts. */
					'scanningProgress'         => __( 'Scanning %1$s of %2$s posts', 'urlsniff' ),
					/* translators: 1: number of posts scanned, 2: total number of posts, 3: percentage. */
					'scanningProgressPercent'  => __( 'Scanning %1$s of %2$s posts (%3$s%%)', 'urlsniff' ),
					/* translators: 1: number of posts scanned, 2: total number of posts. */
					'completedProgress'        => __( 'Completed · %1$s of %2$s posts', 'urlsniff' ),
					'completedNoContent'       => __( 'Completed · no content to scan', 'urlsniff' ),
					/* translators: 1: number of posts completed, 2: total number of posts. */
					'interruptedProgress'      => __( 'Scan interrupted · %1$s of %2$s posts completed', 'urlsniff' ),
					'actionRecheck'            => __( 'Recheck', 'urlsniff' ),
					'actionEdit'               => __( 'Edit URL', 'urlsniff' ),
					'actionUnlink'             => __( 'Unlink', 'urlsniff' ),
					'actionDismiss'            => __( 'Dismiss', 'urlsniff' ),
					'resultActions'            => __( 'Result actions', 'urlsniff' ),
					'columnSelect'             => __( 'Select', 'urlsniff' ),
					'columnActions'            => __( 'Actions', 'urlsniff' ),
					/* translators: %s: URL of the broken link. */
					'selectBrokenLink'         => __( 'Select broken link %s', 'urlsniff' ),
					/* translators: %s: URL the link redirects to. */
					'redirectsTo'              => __( 'Redirects to %s', 'urlsniff' ),
					'contentRemoved'           => __( 'Content removed', 'urlsniff' ),
					'typeImage'                => __( 'Image', 'urlsniff' ),
					'typeLink'                 => __( 'Link', 'urlsniff' ),
					'statusOk'                 => self::status_label( 'ok' ),
					'statusBroken'             => self::status_label( 'broken' ),
					'statusError'              => self::status_label( 'error' ),
					'statusBlocked'            => self::status_label( 'blocked' ),
					'statusRedirectError'      => self::status_label( 'redirect_error' ),
					'statusCompleted'          => self::status_label( 'completed' ),
					'statusInterrupted'        => self::status_label( 'interrupted' ),
					'replacementPlaceholder'   => __( 'Enter a replacement URL', 'urlsniff' ),
					/* translators: %s: URL of the broken link being replaced. */
					'replacementUrlFor'        => __( 'Replacement URL for %s', 'urlsniff' ),
					'noResults'                => __( 'No results match your filters. Start a scan to audit your content.', 'urlsniff' ),
					/* translators: 1: number of results, 2: number of broken results. */
					'resultsSummary'           => __( '%1$s results · %2$s broken', 'urlsniff' ),
					/* translators: %s: search term used to filter results. */
					'searchFilterValue'        => __( 'Search: %s', 'urlsniff' ),
					/* translators: %s: result status used to filter results. */
					'statusFilterValue'        => __( 'Status: %s', 'urlsniff' ),
					/* translators: 1: number of results, 2: privacy notice. */
					'footnote'                 => __( '%1$s results · %2$s', 'urlsniff' ),
					/* translators: %s: error message. */
					'retryAutomatically'       => __( '%s UrlSniff will retry automatically.', 'urlsniff' ),
					'fixDialogUnavailable'     => __( 'Your browser cannot open the secure fix-review dialog.', 'urlsniff' ),
					/* translators: 1: old URL, 2: new URL. */
					'fixPreviewItem'           => __( '%1$s → %2$s', 'urlsniff' ),
					/* translators: 1: number of repairs applied, 2: number of repairs needing attention. */
					'fixesSummary'             => __( '%1$s applied; %2$s need attention.', 'urlsniff' ),
					/* translators: 1: URL, 2: error message. */
					'fixFailureDetail'         => __( '%1$s: %2$s', 'urlsniff' ),
				),
			)
		);
	}
	/**
	 * Translated label for a result or scan status.
	 *
	 * @param string $status Status key.
	 * @return string
	 */
	public static function status_label( $status ) {
		$labels = array(
			'ok'             => __( 'OK', 'urlsniff' ),
			'broken'         => __( 'Broken', 'urlsniff' ),
			'error'          => __( 'Error', 'urlsniff' ),
			'blocked'        => __( 'Blocked', 'urlsniff' ),
			'redirect_error' => __( 'Redirect error', 'urlsniff' ),
			'completed'      => __( 'Completed', 'urlsniff' ),
			'interrupted'    => __( 'Interrupted', 'urlsniff' ),
			'preparing'      => __( 'Preparing', 'urlsniff' ),
			'scanning'       => __( 'Scanning', 'urlsniff' ),
		);
		$status = (string) $status;
		return $labels[ $status ] ?? ucfirst( str_replace( '_', ' ', $status ) );
	}
	/**
	 * Translated label for a result type.
	 *
	 * @param string $type Result type, link or image.
	 * @return string
	 */
	public static function type_label( $type ) {
		return 'image' === $type ? __( 'Image', 'urlsniff' ) : __( 'Link', 'urlsniff' );
	}
	/**
	 * Verify the current administrator can perform an AJAX action.
	 *
	 * @return void
	 */
	private function authorize() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to do that.', 'urlsniff' ) ), 403 );
		}
	}
	/**
	 * Send a structured JSON error response.
	 *
	 * @param \WP_Error|mixed $error Error to serialize.
	 * @param int             $status HTTP response status.
	 * @return void
	 */
	private function send_action_error( $error, $status = 400 ) {
		if ( is_wp_error( $error ) ) {
			$code = $error->get_error_code();
			if ( in_array( $code, array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ) {
				$status = 409;
			} elseif ( 'urlsniff_result_not_found' === $code ) {
				$status = 404;
			} elseif ( 'urlsniff_edit_forbidden' === $code ) {
				$status = 403;
			} elseif ( in_array( $code, array( 'urlsniff_result_outdated', 'urlsniff_content_conflict' ), true ) ) {
				$status = 409;
			} elseif ( in_array( $code, array( 'urlsniff_result_cleanup_failed', 'urlsniff_result_delete_failed', 'urlsniff_recheck_save_failed' ), true ) ) {
				$status = 500;
			}
			wp_send_json_error(
				array(
					'message' => $error->get_error_message(),
					'code'    => $code,
				),
				$status
			);
		}
		wp_send_json_error( array( 'message' => __( 'The requested action could not be completed.', 'urlsniff' ) ), 500 );
	}
	/**
	 * Start a scan and return its initial state.
	 *
	 * @return void
	 */
	public function start_scan() {
		$this->authorize();
		$state = Scanner::instance()->start();
		if ( is_wp_error( $state ) ) {
			$status = in_array( $state->get_error_code(), array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ? 409 : ( in_array( $state->get_error_code(), array( 'urlsniff_dom_missing', 'urlsniff_worker_time_short' ), true ) ? 503 : 500 );
			wp_send_json_error(
				array(
					'message' => $state->get_error_message(),
					'code'    => $state->get_error_code(),
				),
				$status
			);
		}
		$state['snapshot']       = $this->get_results_snapshot();
		$state['finished_label'] = $this->finished_label( $state );
		wp_send_json_success( $state );
	}
	/**
	 * Return current scan and dashboard state.
	 *
	 * @return void
	 */
	public function progress() {
		$this->authorize();
		Scanner::instance()->reconcile();
		$state = Scanner::instance()->get_progress();
		if ( $this->is_history_view() ) {
			$history = $this->get_history_snapshot();
			if ( is_wp_error( $history ) ) {
				$this->send_action_error( $history, 500 );
			}
			$state['history'] = $history;
		} else {
			$state['snapshot'] = $this->get_results_snapshot();
		}
		$state['schedule_error'] = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
		$state['finished_label'] = $this->finished_label( $state );
		wp_send_json_success( $state );
	}
	/**
	 * Return a page of scan history.
	 *
	 * @return void
	 */
	public function history_page() {
		$this->authorize();
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		$before_id = sanitize_text_field( wp_unslash( $_POST['before'] ?? '' ) );
		if ( ! is_scalar( $before_id ) || ! preg_match( '/^[1-9][0-9]*$/D', (string) $before_id ) ) {
			wp_send_json_error( array( 'message' => __( 'The history cursor is invalid.', 'urlsniff' ) ), 400 );
		}
		$history = $this->get_history_snapshot( absint( $before_id ) );
		if ( is_wp_error( $history ) ) {
			$this->send_action_error( $history, 500 );
		}
		wp_send_json_success( array( 'history' => $history ) );
	}
	/**
	 * Clear scan history without changing current results.
	 *
	 * @return void
	 */
	public function clear_history() {
		$this->authorize();
		$deleted = Scanner::instance()->clear_history();
		if ( is_wp_error( $deleted ) ) {
			$status = in_array( $deleted->get_error_code(), array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ? 409 : 500;
			wp_send_json_error(
				array(
					'message' => $deleted->get_error_message(),
					'code'    => $deleted->get_error_code(),
				),
				$status
			);
		}
		$history = $this->get_history_snapshot();
		if ( is_wp_error( $history ) ) {
			$this->send_action_error( $history, 500 );
		}
		wp_send_json_success(
			array(
				'history' => $history,
				'message' => __( 'Scan history cleared. Current results were kept.', 'urlsniff' ),
			)
		);
	}
	/**
	 * Apply a bounded set of selected link replacements.
	 *
	 * @return void
	 */
	public function bulk_fix() {
		$this->authorize();
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		// The payload is JSON; every decoded field is validated individually below. Text-field sanitizing would corrupt percent-encoded URLs.
		$raw_fixes = isset( $_POST['fixes'] ) && is_string( $_POST['fixes'] ) ? wp_unslash( $_POST['fixes'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( '' === $raw_fixes || strlen( $raw_fixes ) > 65536 ) {
			wp_send_json_error( array( 'message' => __( 'The selected fixes could not be read.', 'urlsniff' ) ), 400 );
		}
		$fixes = is_string( $raw_fixes ) ? json_decode( $raw_fixes, true ) : null;
		if ( ! is_array( $fixes ) || empty( $fixes ) || count( $fixes ) > 20 ) {
			wp_send_json_error( array( 'message' => __( 'Select between 1 and 20 fixes to review.', 'urlsniff' ) ), 400 );
		}
		$validated = array();
		$seen      = array();
		foreach ( $fixes as $fix ) {
			$id_value = is_array( $fix ) ? ( $fix['id'] ?? null ) : null;
			if ( ! is_array( $fix ) || ! is_string( $fix['url'] ?? null ) || strlen( $fix['url'] ) > 2048 || ( ! is_int( $id_value ) && ! is_string( $id_value ) ) || ! preg_match( '/^[0-9]+$/D', (string) $id_value ) ) {
				wp_send_json_error( array( 'message' => __( 'One or more replacement URLs are invalid.', 'urlsniff' ) ), 400 );
			}
			$id    = absint( $fix['id'] ?? 0 );
			$url   = esc_url_raw( $fix['url'], array( 'http', 'https' ) );
			$parts = wp_parse_url( $url );
			if ( ! $id || ! $url || ! is_array( $parts ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || ! in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) || isset( $seen[ $id ] ) ) {
				wp_send_json_error( array( 'message' => __( 'One or more replacement URLs are invalid.', 'urlsniff' ) ), 400 );
			}
			$row = $this->get_result( $id );
			if ( ! $row || 'broken' !== $row->status || 'link' !== $row->link_type ) {
				wp_send_json_error( array( 'message' => __( 'A selected result is no longer an editable broken link.', 'urlsniff' ) ), 409 );
			}
			if ( ! current_user_can( 'edit_post', $row->post_id ) ) {
				wp_send_json_error( array( 'message' => __( 'You cannot edit one or more selected posts.', 'urlsniff' ) ), 403 );
			}
			if ( Scanner::absolute_url( $url ) === $row->url ) {
				wp_send_json_error( array( 'message' => __( 'A replacement URL must differ from the broken URL.', 'urlsniff' ) ), 400 );
			}
			$seen[ $id ] = true;
			$validated[] = array(
				'id'  => $id,
				'url' => $url,
			);
		}
		// All selected replacements are matched against the same original content of each post and applied in one update per post.
		$results = Scanner::instance()->when_idle(
			function ( $lock ) use ( $validated ) {
				return $this->apply_bulk_fixes( $validated, $lock );
			}
		);
		if ( is_wp_error( $results ) ) {
			$status = in_array( $results->get_error_code(), array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ? 409 : 500;
			wp_send_json_error(
				array(
					'message' => $results->get_error_message(),
					'code'    => $results->get_error_code(),
				),
				$status
			);
		}
		$state                = Scanner::instance()->get_progress();
		$state['snapshot']    = $this->get_results_snapshot();
		$state['fix_results'] = $results;
		$state['message']     = __( 'Selected link fixes were processed.', 'urlsniff' );
		wp_send_json_success( $state );
	}

	/**
	 * Build one entry of the bulk-fix response.
	 *
	 * @param array  $fix Validated fix (id and url).
	 * @param bool   $success Whether the replacement was applied.
	 * @param string $message Message for the administrator.
	 * @return array
	 */
	private function fix_result( $fix, $success, $message ) {
		return array(
			'id'      => $fix['id'],
			'url'     => $fix['url'],
			'success' => $success,
			'message' => $message,
		);
	}
	/**
	 * Apply reviewed link replacements, one content update per post.
	 *
	 * Every replacement of a post is matched against the same original content, so a chain such as A to B and B to C
	 * changes the original A into B and the original B into C, whatever the selection order. Caller holds the scan lock.
	 *
	 * @param array  $fixes Validated fixes in selection order (id and url).
	 * @param string $lock  Scan lock value held by this request.
	 * @return array One result per fix, in selection order.
	 */
	private function apply_bulk_fixes( $fixes, $lock ) {
		$results = array();
		$by_post = array();
		foreach ( $fixes as $index => $fix ) {
			$row = $this->get_result( $fix['id'] );
			if ( ! $row || 'broken' !== $row->status || 'link' !== $row->link_type || ! current_user_can( 'edit_post', $row->post_id ) ) {
				$results[ $index ] = $this->fix_result( $fix, false, __( 'The link changed or is no longer editable.', 'urlsniff' ) );
				continue;
			}
			$by_post[ (int) $row->post_id ][ $index ] = array(
				'fix' => $fix,
				'row' => $row,
			);
		}
		foreach ( $by_post as $post_id => $entries ) {
			foreach ( $this->apply_post_replacements( $post_id, $entries, $lock ) as $index => $outcome ) {
				$results[ $index ] = $outcome;
			}
		}
		ksort( $results );
		return array_values( $results );
	}
	/**
	 * Apply all valid replacements for one post in a single update.
	 *
	 * Nothing is written when the content changed after it was read, and a result row is removed only for a
	 * replacement that was written. A replacement that cannot be matched, is outdated, or targets a link that another
	 * selected replacement also targets is reported as failed while the others still apply.
	 *
	 * @param int    $post_id Post identifier.
	 * @param array  $entries Entries keyed by selection index: fix (id, url) and row (saved result).
	 * @param string $lock    Scan lock value held by this request.
	 * @return array Result entries keyed by selection index.
	 */
	private function apply_post_replacements( $post_id, $entries, $lock ) {
		$outcomes = array();
		$post     = get_post( $post_id );

		$fail = function ( $index, $message ) use ( &$outcomes, $entries ) {
			$outcomes[ $index ] = $this->fix_result( $entries[ $index ]['fix'], false, $message );
		};

		if ( ! $post || ! current_user_can( 'edit_post', $post->ID ) || ! class_exists( '\WP_HTML_Tag_Processor' ) ) {
			foreach ( array_keys( $entries ) as $index ) {
				$fail( $index, __( 'This WordPress version cannot safely edit this content.', 'urlsniff' ) );
			}
			return $outcomes;
		}
		// The content the replacements are prepared from is read from the database, not from a cached post object.
		$original = $this->fresh_post_content( $post_id );
		if ( null === $original ) {
			foreach ( array_keys( $entries ) as $index ) {
				$fail( $index, __( 'The content of this post could not be read, so nothing was changed.', 'urlsniff' ) );
			}
			return $outcomes;
		}
		$base    = esc_url_raw( Scanner::reference_base( $post ), array( 'http', 'https' ) );
		$pending = array();
		foreach ( $entries as $index => $entry ) {
			$stored = (string) ( $entry['row']->base_url ?? '' );
			if ( '' !== $stored && $base !== $stored ) {
				// The post moved since the scan, so its relative links may now point elsewhere.
				$fail( $index, __( 'The address of this post has changed since the scan, so its relative links may now point somewhere else. Nothing was changed. Start a new scan, then edit the link from the new result.', 'urlsniff' ) );
				continue;
			}
			// Results without a stored address (saved by UrlSniff 1.1.1 or earlier) keep the legacy safeguard.
			$pending[ $index ] = '' === $stored;
		}
		// Pass 1: find which element each replacement targets, in the original content, without changing it.
		$claims    = array();
		$matched   = array();
		$processor = new \WP_HTML_Tag_Processor( $original );
		$element   = 0;
		while ( $processor->next_tag() ) {
			$tag   = strtolower( (string) $processor->get_tag() );
			$value = $processor->get_attribute( 'href' );
			if ( 'a' === $tag && is_string( $value ) ) {
				foreach ( $pending as $index => $legacy ) {
					if ( $this->row_matches_element( $entries[ $index ]['row'], $tag, $value, $base, $legacy ) ) {
						$claims[ $element ][] = $index;
						$matched[ $index ]    = true;
					}
				}
			}
			++$element;
		}
		foreach ( $claims as $claimants ) {
			if ( count( $claimants ) > 1 ) {
				foreach ( $claimants as $index ) {
					unset( $pending[ $index ] );
					$fail( $index, __( 'Another selected replacement targets the same link, so this one was not applied.', 'urlsniff' ) );
				}
			}
		}
		foreach ( $pending as $index => $legacy ) {
			if ( empty( $matched[ $index ] ) ) {
				unset( $pending[ $index ] );
				if ( $legacy ) {
					$fail( $index, __( 'This result was saved by an earlier UrlSniff version, which resolved relative links against the site address instead of the post address. Start a new scan, then edit the link from the new result.', 'urlsniff' ) );
				} else {
					$fail( $index, __( 'The matching link could not be found in the current content.', 'urlsniff' ) );
				}
			}
		}
		if ( empty( $pending ) ) {
			return $outcomes;
		}
		// Pass 2: set every replacement on the same original content.
		$processor = new \WP_HTML_Tag_Processor( $original );
		$element   = 0;
		while ( $processor->next_tag() ) {
			$claimants = array_values( array_intersect( $claims[ $element ] ?? array(), array_keys( $pending ) ) );
			if ( 1 === count( $claimants ) ) {
				$processor->set_attribute( 'href', $entries[ $claimants[0] ]['fix']['url'] );
			}
			++$element;
		}
		/**
		 * Fires after a post's bulk replacements were prepared and before the stored content is compared with the
		 * content they were prepared from. Present so the automated tests can change the post at this exact point.
		 *
		 * @param int $post_id Post identifier.
		 */
		do_action( 'urlsniff_bulk_before_write', $post_id );
		// Renew the lease and confirm this request still owns the lock before anything is written.
		if ( ! Scanner::instance()->refresh_lock( $lock ) ) {
			foreach ( array_keys( $pending ) as $index ) {
				$fail( $index, __( 'This request no longer owns the scan lock, so nothing was changed. Start a new scan and review the links again.', 'urlsniff' ) );
			}
			return $outcomes;
		}
		// One conflict-safe write for the whole post: it is applied only if the stored content is still the content
		// every replacement was prepared from.
		$updated = $this->save_post_content_if_unchanged( $post_id, $original, $processor->get_updated_html() );
		if ( is_wp_error( $updated ) ) {
			foreach ( array_keys( $pending ) as $index ) {
				$fail( $index, $updated->get_error_message() );
			}
			return $outcomes;
		}
		foreach ( array_keys( $pending ) as $index ) {
			if ( ! $this->delete_row( $entries[ $index ]['row']->id ) ) {
				$fail( $index, __( 'The content was updated, but its old result could not be removed.', 'urlsniff' ) );
				continue;
			}
			$outcomes[ $index ] = $this->fix_result( $entries[ $index ]['fix'], true, __( 'Replacement applied. It will be checked on the next scan.', 'urlsniff' ) );
		}
		return $outcomes;
	}
	/**
	 * Whether an element is the reference a saved result came from.
	 *
	 * @param object $row Saved result row.
	 * @param string $tag Lower-case tag name.
	 * @param mixed  $value Raw href or src value.
	 * @param string $base Address of the post, against which relative references are resolved.
	 * @param bool   $legacy Whether the row was saved without a post address (UrlSniff 1.1.1 or earlier).
	 * @return bool
	 */
	private function row_matches_element( $row, $tag, $value, $base, $legacy ) {
		if ( ( 'image' === $row->link_type && 'img' !== $tag ) || ( 'link' === $row->link_type && 'a' !== $tag ) ) {
			return false;
		}
		if ( ! is_string( $value ) || ! Scanner::is_checkable_reference( $value ) || Scanner::resolve_url( trim( $value ), $base ) !== $row->url ) {
			return false;
		}
		// A legacy row may only match a reference whose resolution does not depend on the post's address, and only when
		// the old and the new resolution agree.
		return ! $legacy || ( Scanner::is_base_independent_reference( $value ) && Scanner::absolute_url( trim( $value ) ) === $row->url );
	}
	/**
	 * Format the finish time of the latest scan in the site's date format.
	 *
	 * @param array $state Scan progress.
	 * @return string
	 */
	private function finished_label( $state ) {
		$finished = absint( $state['finished'] ?? 0 );
		return $finished ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $finished ) : '';
	}
	/**
	 * Whether the AJAX request comes from the Scan History page (history rows instead of result rows).
	 *
	 * @return bool
	 */
	private function is_history_view() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		return isset( $_POST['view'] ) && 'history' === sanitize_key( wp_unslash( $_POST['view'] ) );
	}
	/**
	 * Build a formatted history page and comparison data.
	 *
	 * @param int $before_id Cursor for older history rows.
	 * @return array|\WP_Error
	 */
	private function get_history_snapshot( $before_id = 0 ) {
		global $wpdb;
		$rows = Database::get_scan_history( $before_id, self::HISTORY_PAGE_SIZE + 1 );
		if ( ! is_array( $rows ) || '' !== $wpdb->last_error ) {
			return new \WP_Error( 'urlsniff_history_read_failed', __( 'Scan history could not be loaded. Please try again.', 'urlsniff' ) );
		}
		$has_more  = count( $rows ) > self::HISTORY_PAGE_SIZE;
		$lookahead = $has_more ? $rows[ self::HISTORY_PAGE_SIZE ] : null;
		if ( $has_more ) {
			array_pop( $rows );
		}
		$history = array();
		foreach ( $rows as $index => $row ) {
			$older     = $rows[ $index + 1 ] ?? $lookahead;
			$history[] = array(
				'id'              => absint( $row['id'] ),
				'status'          => in_array( $row['status'], array( 'completed', 'interrupted' ), true ) ? $row['status'] : 'interrupted',
				'finished_at'     => $row['finished_at'] ? get_date_from_gmt( $row['finished_at'], 'M j, Y H:i' ) : '',
				'total_posts'     => absint( $row['total_posts'] ),
				'completed_posts' => absint( $row['completed_posts'] ),
				'result_count'    => absint( $row['result_count'] ),
				'broken_count'    => absint( $row['broken_count'] ),
				'broken_change'   => $older ? absint( $row['broken_count'] ) - absint( $older['broken_count'] ) : null,
				'error_count'     => absint( $row['error_count'] ),
			);
		}
		$last = end( $history );
		return array(
			'rows'           => $history,
			'has_more'       => $has_more,
			'next_before_id' => $last ? $last['id'] : 0,
		);
	}
	/**
	 * Build the current filtered results and statistics.
	 *
	 * @return array
	 */
	private function get_results_snapshot() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		global $wpdb;
		$table     = Database::table_name();
		$page      = max( 1, absint( wp_unslash( $_POST['page'] ?? 1 ) ) );
		$per_page  = 20;
		$search    = sanitize_text_field( wp_unslash( $_POST['s'] ?? '' ) );
		$status    = sanitize_key( wp_unslash( $_POST['status'] ?? '' ) );
		$status    = in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ? $status : '';
		$like      = '%' . $wpdb->esc_like( $search ) . '%';
		$total     = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s)',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status
			)
		);
		$pages     = max( 1, (int) ceil( $total / $per_page ) );
		$page      = min( $page, $pages );
		$rows      = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT r.*,p.post_title FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s) ORDER BY r.checked_at DESC,r.id DESC LIMIT %d OFFSET %d',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status,
				$per_page,
				( $page - 1 ) * $per_page
			)
		);
		$all_total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		$items     = array();
		foreach ( $rows as $row ) {
			$items[] = array(
				'id'          => absint( $row->id ),
				'url'         => esc_url_raw( $row->url, array( 'http', 'https' ) ),
				'final_url'   => esc_url_raw( $row->final_url, array( 'http', 'https' ) ),
				'post_title'  => sanitize_text_field( $row->post_title ?? '' ),
				'post_id'     => absint( $row->post_id ),
				'edit_link'   => $row->post_title ? esc_url_raw( get_edit_post_link( $row->post_id ) ) : '',
				'link_type'   => sanitize_key( $row->link_type ),
				'status_code' => absint( $row->status_code ),
				'status'      => sanitize_key( $row->status ),
				'error'       => sanitize_text_field( $row->error ),
				'checked_at'  => $row->checked_at ? get_date_from_gmt( $row->checked_at, 'M j, Y H:i' ) : '',
			);
		}
		$counts      = array_fill_keys( array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), 0 );
		$counts_rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT r.status,COUNT(*) AS item_count FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s) GROUP BY r.status',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status
			),
			ARRAY_A
		);
		foreach ( $counts_rows as $count ) {
			if ( isset( $counts[ $count['status'] ] ) ) {
				$counts[ $count['status'] ] = absint( $count['item_count'] );
			}
		}
		$pagination = '';
		if ( $pages > 1 ) {
			$base_args = array(
				'page'  => 'urlsniff',
				'paged' => '%#%',
			);
			if ( '' !== $search ) {
				$base_args['s'] = $search;
			}
			if ( in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ) {
				$base_args['status'] = $status;
			}
			$links      = paginate_links(
				array(
					'base'    => add_query_arg( $base_args, admin_url( 'admin.php' ) ),
					'format'  => '',
					'current' => $page,
					'total'   => $pages,
					'type'    => 'plain',
				)
			);
			$pagination = '<div class="tablenav-pages">' . $links . '</div>';
		}
		return array(
			'rows'       => $items,
			'stats'      => Database::get_result_stats(),
			'total'      => $total,
			'all_total'  => $all_total,
			'page'       => $page,
			'pages'      => $pages,
			'counts'     => $counts,
			'pagination' => $pagination,
		);
	}
	/**
	 * Retrieve one result row by its identifier.
	 *
	 * @param int $id Result row identifier.
	 * @return object|null
	 */
	private function get_result( $id ) {
		global $wpdb;
		$table = Database::table_name();
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id=%d', $table, absint( $id ) ) );
	}
	/**
	 * Read and validate a posted result identifier.
	 *
	 * @return int
	 */
	private function posted_result_id() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		$value = sanitize_text_field( wp_unslash( $_POST['id'] ?? '' ) );
		if ( ! is_scalar( $value ) || ! preg_match( '/^[0-9]+$/D', (string) $value ) ) {
			return 0;
		}
		return absint( $value );
	}
	/**
	 * Recheck one saved URL.
	 *
	 * @return void
	 */
	public function recheck() {
		$this->authorize();
		$id = $this->posted_result_id();
		if ( ! $id ) {
			wp_send_json_error( array( 'message' => __( 'The result ID is invalid.', 'urlsniff' ) ), 400 );
		}
		$result = Scanner::instance()->when_idle(
			function () use ( $id ) {
				$row = $this->get_result( $id );
				if ( ! $row ) {
					return new \WP_Error( 'urlsniff_result_not_found', __( 'Result not found.', 'urlsniff' ) );
				}
				return Scanner::instance()->recheck( $row );
			}
		);
		if ( is_wp_error( $result ) ) {
			$this->send_action_error( $result, 500 );
		}
		wp_send_json_success( $result );
	}
	/**
	 * Remove a link from post content and its saved result.
	 *
	 * @return void
	 */
	public function unlink() {
		$this->authorize();
		$id = $this->posted_result_id();
		if ( ! $id ) {
			wp_send_json_error( array( 'message' => __( 'The result ID is invalid.', 'urlsniff' ) ), 400 );
		}
		$result = Scanner::instance()->when_idle(
			function () use ( $id ) {
				$row = $this->get_result( $id );
				if ( ! $row ) {
					return new \WP_Error( 'urlsniff_result_not_found', __( 'Result not found.', 'urlsniff' ) );
				}
				if ( ! current_user_can( 'edit_post', $row->post_id ) ) {
					return new \WP_Error( 'urlsniff_edit_forbidden', __( 'You cannot edit this content.', 'urlsniff' ) );
				}
				if ( 'image' === $row->link_type ) {
					return new \WP_Error( 'urlsniff_image_unlink_unsupported', __( 'Image removal is not supported from this screen.', 'urlsniff' ) );
				}
				$updated = $this->update_content_url( $row, '', true );
				if ( is_wp_error( $updated ) ) {
					return $updated;
				}
				if ( ! $this->delete_row( $row->id ) ) {
					return new \WP_Error( 'urlsniff_result_cleanup_failed', __( 'The link was removed, but its result could not be cleared.', 'urlsniff' ) );
				}
				return array( 'message' => __( 'Link removed.', 'urlsniff' ) );
			}
		);
		if ( is_wp_error( $result ) ) {
			$this->send_action_error( $result );
		}
		wp_send_json_success( $result );
	}
	/**
	 * Replace a saved link URL in post content.
	 *
	 * @return void
	 */
	public function edit_url() {
		$this->authorize();
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		$id      = $this->posted_result_id();
		$raw_url = isset( $_POST['url'] ) && is_string( $_POST['url'] ) ? trim( wp_unslash( $_POST['url'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized by esc_url_raw() below; sanitize_text_field() would strip percent-encoded characters.
		if ( ! $id || '' === $raw_url || strlen( $raw_url ) > 2048 ) {
			wp_send_json_error( array( 'message' => __( 'Invalid result ID or URL.', 'urlsniff' ) ), 400 );
		}
		$url   = esc_url_raw( $raw_url, array( 'http', 'https' ) );
		$parts = wp_parse_url( $url );
		if ( ! $url || ! is_array( $parts ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || ! in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Enter a valid HTTP or HTTPS URL without embedded credentials.', 'urlsniff' ) ), 400 );
		}
		$result = Scanner::instance()->when_idle(
			function () use ( $id, $url ) {
				$row = $this->get_result( $id );
				if ( ! $row ) {
					return new \WP_Error( 'urlsniff_result_not_found', __( 'Result not found.', 'urlsniff' ) );
				}
				if ( ! current_user_can( 'edit_post', $row->post_id ) ) {
					return new \WP_Error( 'urlsniff_edit_forbidden', __( 'You cannot edit this content.', 'urlsniff' ) );
				}
				$updated = $this->update_content_url( $row, $url, false );
				if ( is_wp_error( $updated ) ) {
					return $updated;
				}
				if ( ! $this->delete_row( $row->id ) ) {
					return new \WP_Error( 'urlsniff_result_cleanup_failed', __( 'The content was updated, but its result could not be cleared.', 'urlsniff' ) );
				}
				return array(
					'message' => __( 'Content updated. The new URL will be checked on the next scan.', 'urlsniff' ),
					'url'     => $url,
				);
			}
		);
		if ( is_wp_error( $result ) ) {
			$this->send_action_error( $result );
		}
		wp_send_json_success( $result );
	}
	/**
	 * Update a matching URL in a post's content.
	 *
	 * @param object $row Saved result row.
	 * @param string $new_url Replacement URL, or empty when unlinking.
	 * @param bool   $unlink Whether to remove the link element.
	 * @return bool|\WP_Error
	 */
	private function update_content_url( $row, $new_url, $unlink ) {
		$post = get_post( $row->post_id );
		if ( ! $post || ! current_user_can( 'edit_post', $post->ID ) || ! class_exists( '\WP_HTML_Tag_Processor' ) ) {
			return new \WP_Error( 'urlsniff_edit_unavailable', __( 'This WordPress version cannot safely edit this content.', 'urlsniff' ) );
		}
		// The content the edit is prepared from is read from the database, not from a cached post object.
		$original = $this->fresh_post_content( $post->ID );
		if ( null === $original ) {
			return new \WP_Error( 'urlsniff_content_read_failed', __( 'The content of this post could not be read, so nothing was changed.', 'urlsniff' ) );
		}
		$processor = new \WP_HTML_Tag_Processor( $original );
		$attribute = 'image' === $row->link_type ? 'src' : 'href';
		$changed   = false;
		// Match references exactly as the scanner resolved them: against this post's permalink.
		$base   = Scanner::reference_base( $post );
		$stored = (string) ( $row->base_url ?? '' );
		// A result records the post address its URL was resolved against. If the post has moved since the scan, its
		// relative references now point elsewhere, so nothing is edited until a new scan has resolved them again.
		if ( '' !== $stored && esc_url_raw( $base, array( 'http', 'https' ) ) !== $stored ) {
			return new \WP_Error( 'urlsniff_result_outdated', __( 'The address of this post has changed since the scan, so its relative links may now point somewhere else. Nothing was changed. Start a new scan, then edit the link from the new result.', 'urlsniff' ) );
		}
		// Results without a stored address (saved by UrlSniff 1.1.1 or earlier) may only drive edits of references
		// whose resolution does not depend on the post's address, and only when the old and new resolutions agree.
		$legacy = '' === $stored;
		while ( $processor->next_tag() ) {
			$tag = strtolower( (string) $processor->get_tag() );
			if ( ! $this->row_matches_element( $row, $tag, $processor->get_attribute( $attribute ), $base, $legacy ) ) {
				continue;
			}
			if ( $unlink ) {
				$processor->remove_attribute( $attribute );
			} else {
				$processor->set_attribute( $attribute, $new_url );
			}
			$changed = true;
		}
		if ( ! $changed ) {
			if ( $legacy ) {
				return new \WP_Error( 'urlsniff_result_outdated', __( 'This result was saved by an earlier UrlSniff version, which resolved relative links against the site address instead of the post address. Start a new scan, then edit the link from the new result.', 'urlsniff' ) );
			}
			return new \WP_Error( 'urlsniff_link_missing', __( 'The matching link could not be found in the current content.', 'urlsniff' ) );
		}
		return $this->save_post_content_if_unchanged( $post->ID, $original, $processor->get_updated_html() );
	}

	/**
	 * Read a post's stored content straight from the database.
	 *
	 * @param int $post_id Post identifier.
	 * @return string|null Null when the content could not be read.
	 */
	private function fresh_post_content( $post_id ) {
		global $wpdb;
		$content = $wpdb->get_var( $wpdb->prepare( 'SELECT post_content FROM %i WHERE ID=%d', $wpdb->posts, absint( $post_id ) ) );
		return is_string( $content ) ? $content : null;
	}

	/**
	 * Save new post content only if the stored content is still the content it was prepared from.
	 *
	 * This is the one write path of every repair (edit URL, unlink and bulk). The write itself is WordPress's normal
	 * wp_update_post(), so sanitising, hooks, revisions and cache handling are unchanged. The comparison with the
	 * stored content is part of the SQL UPDATE that wp_update_post() runs (AND post_content = expected), so there is no
	 * gap between checking and writing in which an editor save could be overwritten. When that UPDATE matches no row
	 * because the content changed, it is not applied, wp_update_post() stops with an error before any save hook runs,
	 * and the newer content is left untouched.
	 *
	 * @param int    $post_id Post identifier.
	 * @param string $expected Stored content the new content was prepared from.
	 * @param string $new_content New content.
	 * @return true|\WP_Error The WP_Error code urlsniff_content_conflict means the content changed and nothing was written.
	 */
	private function save_post_content_if_unchanged( $post_id, $expected, $new_content ) {
		global $wpdb;
		$post_id  = absint( $post_id );
		$conflict = new \WP_Error( 'urlsniff_content_conflict', __( 'The content of this post changed while the repair was being prepared, so nothing was changed and the result was kept. Reload the post, then recheck the link or start a new scan and try again.', 'urlsniff' ) );
		/**
		 * Fires after a repair was prepared and before it is written. Present so the automated tests can save the post
		 * at this exact point, as a concurrent editor save would.
		 *
		 * @param int $post_id Post identifier.
		 */
		do_action( 'urlsniff_before_content_save', $post_id );
		$current = $this->fresh_post_content( $post_id );
		if ( null === $current ) {
			return new \WP_Error( 'urlsniff_content_read_failed', __( 'The content of this post could not be read, so nothing was changed.', 'urlsniff' ) );
		}
		if ( $current !== $expected ) {
			return $conflict;
		}
		$head         = 'UPDATE `' . $wpdb->posts . '` SET ';
		$tail         = ' WHERE `ID` = ' . $post_id;
		$running      = false;
		$guarded      = false;
		$conflict_hit = false;
		// Built here because the guard below is a static closure and cannot call instance methods.
		$condition = $this->exact_content_condition( $expected );
		$guard     = static function ( $query ) use ( $wpdb, $post_id, $head, $tail, $expected, $condition, &$running, &$guarded, &$conflict_hit ) {
			if ( $running || $guarded || ! is_string( $query ) || 0 !== strpos( $query, $head ) || false === strpos( $query, '`post_content` = ' ) || substr( $query, -strlen( $tail ) ) !== $tail ) {
				return $query;
			}
			// This is the UPDATE wp_update_post() runs for the post. Run it with the content condition added.
			$guarded = true;
			$running = true;
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $query is dynamically generated by wp_update_post(); appending the separately prepared condition is the existing SQL behavior.
			$affected = $wpdb->query( $query . $condition );
			$running  = false;
			if ( false === $affected ) {
				$conflict_hit = true;
				return '';
			}
			if ( 0 === $affected ) {
				// No row matched, or the row was already identical; only a content difference is a conflict.
				$stored = $wpdb->get_var( $wpdb->prepare( 'SELECT post_content FROM %i WHERE ID=%d', $wpdb->posts, $post_id ) );
				if ( $stored !== $expected ) {
					$conflict_hit = true;
					return '';
				}
			}
			// The write is done; give WordPress a harmless statement so it carries on with its normal save steps.
			return 'SELECT 1';
		};
		add_filter( 'query', $guard );
		try {
			$updated = wp_update_post(
				wp_slash(
					array(
						'ID'           => $post_id,
						'post_content' => $new_content,
					)
				),
				true
			);
		} finally {
			remove_filter( 'query', $guard );
		}
		if ( $conflict_hit ) {
			return $conflict;
		}
		if ( is_wp_error( $updated ) ) {
			return $updated;
		}
		return $updated ? true : new \WP_Error( 'urlsniff_content_update_failed', __( 'The content update did not succeed.', 'urlsniff' ) );
	}
	/**
	 * SQL condition that matches the stored post content only when it is byte-for-byte equal to the expected content.
	 *
	 * A plain `post_content = 'text'` follows the column collation (utf8mb4_unicode_520_ci on a default WordPress
	 * install), which ignores case, accents and trailing spaces, so a concurrent edit that only changes those would
	 * pass the check. Casting both sides to binary strings compares bytes. The expected text is first converted to
	 * the column's own character set so both sides use the same byte representation.
	 *
	 * @param string $expected Exact content the repair was prepared from.
	 * @return string SQL fragment starting with " AND ".
	 */
	private function exact_content_condition( $expected ) {
		global $wpdb;
		$charset = $wpdb->get_col_charset( $wpdb->posts, 'post_content' );
		$value   = '%s';
		if ( is_string( $charset ) && preg_match( '/^[a-z0-9_]+$/i', $charset ) ) {
			// The character set name comes from the database's own column metadata and only has identifier characters.
			$value = 'CONVERT( %s USING ' . $charset . ' )';
		}
		$format = ' AND CAST( `post_content` AS BINARY ) = CAST( ' . $value . ' AS BINARY )';
		return $wpdb->prepare( $format, $expected ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- The format only differs by a validated character set name; the content is a placeholder.
	}
	/**
	 * Delete one result row.
	 *
	 * @param int $id Result row identifier.
	 * @return bool
	 */
	private function delete_row( $id ) {
		global $wpdb;
		$deleted = $wpdb->delete( Database::table_name(), array( 'id' => absint( $id ) ), array( '%d' ) );
		return false !== $deleted && 0 < $deleted;
	}
	/**
	 * Delete one saved result without changing post content.
	 *
	 * @return void
	 */
	public function delete_result() {
		$this->authorize();
		$id = $this->posted_result_id();
		if ( ! $id ) {
			wp_send_json_error( array( 'message' => __( 'The result ID is invalid.', 'urlsniff' ) ), 400 );
		}
		$result = Scanner::instance()->when_idle(
			function () use ( $id ) {
				$row = $this->get_result( $id );
				if ( ! $row ) {
					return new \WP_Error( 'urlsniff_result_not_found', __( 'Result not found.', 'urlsniff' ) );
				}
				if ( ! $this->delete_row( $row->id ) ) {
					return new \WP_Error( 'urlsniff_result_delete_failed', __( 'The result could not be removed.', 'urlsniff' ) );
				}
				return true;
			}
		);
		if ( is_wp_error( $result ) ) {
			$this->send_action_error( $result, 500 );
		}
		wp_send_json_success();
	}
	/**
	 * Render the UrlSniff dashboard.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		global $wpdb;
		$table    = Database::table_name();
		$page     = max( 1, absint( wp_unslash( $_GET['paged'] ?? 1 ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list filter; no state is changed.
		$per_page = 20;
		$search   = sanitize_text_field( wp_unslash( $_GET['s'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list filter.
		$status   = sanitize_key( wp_unslash( $_GET['status'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only list filter.
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$status            = in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ? $status : '';
		$like              = '%' . $wpdb->esc_like( $search ) . '%';
		$total             = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s)',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status
			)
		);
		$page              = min( $page, max( 1, (int) ceil( $total / $per_page ) ) );
		$rows              = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT r.*,p.post_title FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s) ORDER BY r.checked_at DESC,r.id DESC LIMIT %d OFFSET %d',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status,
				$per_page,
				( $page - 1 ) * $per_page
			)
		);
		$all_results_total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		Scanner::instance()->reconcile();
		$progress      = Scanner::instance()->get_progress();
		$show_progress = $progress['active'];
		$stats         = Database::get_result_stats();

		$schedule_error = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
		$result_counts  = array_fill_keys( array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), 0 );
		$counts_rows    = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT r.status,COUNT(*) AS item_count FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE (%d = 0 OR r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s) AND (%d = 0 OR r.status=%s) GROUP BY r.status',
				$table,
				$wpdb->posts,
				'' !== $search ? 1 : 0,
				$like,
				$like,
				$like,
				'' !== $status ? 1 : 0,
				$status
			),
			ARRAY_A
		);
		foreach ( $counts_rows as $count ) {
			if ( isset( $result_counts[ $count['status'] ] ) ) {
				$result_counts[ $count['status'] ] = absint( $count['item_count'] );
			}
		}
		$progress_labels = array(
			'ready'       => __( 'Ready to scan', 'urlsniff' ),
			'preparing'   => __( 'Preparing scan', 'urlsniff' ),
			/* translators: %1$d: posts completed; %2$d: total posts to scan. */
			'scanning'    => sprintf( __( 'Scanning %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
			/* translators: %1$d: total posts completed. */
			'completed'   => sprintf( __( 'Completed · %1$d posts', 'urlsniff' ), $progress['done'] ),
			/* translators: %1$d: posts completed; %2$d: total posts to scan. */
			'interrupted' => sprintf( __( 'Interrupted · %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
		);
		$progress_label  = $progress_labels[ $progress['status'] ] ?? $progress_labels['ready'];
		$export_url      = wp_nonce_url( admin_url( 'admin-post.php?action=urlsniff_export' ), 'urlsniff_export' );
		$active_filters  = array();
		if ( '' !== $search ) {
			/* translators: %s: search term used to filter results. */
			$active_filters[] = sprintf( __( 'Search: %s', 'urlsniff' ), $search );
		}
		if ( in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ) {
			/* translators: %s: result status used to filter results. */
			$active_filters[] = sprintf( __( 'Status: %s', 'urlsniff' ), self::status_label( $status ) );
		}
		/* translators: %1$d: number of results; %2$d: number of broken results. */
		$result_count_label = sprintf( __( '%1$d results · %2$d broken', 'urlsniff' ), $total, $result_counts['broken'] );
		if ( $active_filters ) {
			$result_count_label .= ' · ' . implode( ' · ', $active_filters );
		}
		?>
		<div class="wrap urlsniff-wrap">
			<?php $this->render_dependency_notices( $schedule_error ); ?>
			<?php
			if ( $schedule_error ) :
				?>
				<div class="notice notice-error"><p><?php echo esc_html( $schedule_error ); ?></p></div><?php endif; ?>
			<?php
			if ( ! empty( $progress['replace_error'] ) ) :
				?>
				<div class="notice notice-error"><p><?php echo esc_html( $progress['replace_error'] ); ?></p></div><?php endif; ?>
			<?php
			$this->render_header(
				array(
					'eyebrow'  => __( 'UrlSniff · By Muhammad Abdullah', 'urlsniff' ),
					'title'    => __( 'UrlSniff - Broken Link Auditor', 'urlsniff' ),
					'subtitle' => __( 'Find and resolve broken links and images across your published content.', 'urlsniff' ),
					'actions'  => array( 'support', 'start' ),
				),
				$progress
			);
			$this->render_nav( 'urlsniff' );
			$this->render_stats( $stats, $progress );
			?>
			<section class="urlsniff-progress" aria-live="polite" 
			<?php
			if ( ! $show_progress ) :
				?>
				hidden<?php endif; ?>><div><strong><?php esc_html_e( 'Scan status', 'urlsniff' ); ?></strong><span class="urlsniff-progress-label"><?php echo esc_html( $progress_label ); ?></span></div><progress max="100" value="<?php echo esc_attr( null === $progress['percent'] ? 0 : $progress['percent'] ); ?>" aria-label="<?php esc_attr_e( 'Completed posts', 'urlsniff' ); ?>" 
				<?php
				if ( 0 === $progress['total'] ) :
					?>
				hidden<?php endif; ?>></progress></section>
			<section class="urlsniff-results" data-result-count="<?php echo esc_attr( $all_results_total ); ?>" 
			<?php
			if ( 0 === $all_results_total ) :
				?>
				hidden<?php endif; ?>><h2><?php esc_html_e( 'Latest scan results', 'urlsniff' ); ?></h2>
			<p class="urlsniff-context-help"><?php esc_html_e( 'On desktop, right-click a row or focus it and press Shift+F10 for actions. On mobile, use the buttons in each result card.', 'urlsniff' ); ?></p>
			<div class="urlsniff-toolbar"><form method="get"><input type="hidden" name="page" value="urlsniff"><label class="screen-reader-text" for="urlsniff-search"><?php esc_html_e( 'Search results', 'urlsniff' ); ?></label><input id="urlsniff-search" type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'Search URLs or content…', 'urlsniff' ); ?>"><select name="status" aria-label="<?php esc_attr_e( 'Filter by status', 'urlsniff' ); ?>"><option value=""><?php esc_html_e( 'All statuses', 'urlsniff' ); ?></option>
			<?php
			foreach ( array( 'broken', 'ok', 'error', 'blocked', 'redirect_error' ) as $option ) :
				?>
				<option value="<?php echo esc_attr( $option ); ?>" <?php selected( $status, $option ); ?>><?php echo esc_html( self::status_label( $option ) ); ?></option><?php endforeach; ?></select><button class="button"><?php esc_html_e( 'Filter', 'urlsniff' ); ?></button><span class="urlsniff-result-count" aria-live="polite"><?php echo esc_html( $result_count_label ); ?></span></form><button type="button" class="button urlsniff-review-fixes" disabled><?php esc_html_e( 'Preview selected fixes', 'urlsniff' ); ?></button><a class="button urlsniff-export" data-urlsniff-href="<?php echo esc_url( $export_url ); ?>" 
				<?php
				if ( $progress['active'] && ! $progress['pending_commit'] ) :
					?>
				aria-disabled="true" tabindex="-1"
								<?php
else :
	?>
	href="<?php echo esc_url( $export_url ); ?>"<?php endif; ?>><?php esc_html_e( 'Export CSV', 'urlsniff' ); ?></a></div>
			<div class="urlsniff-table-wrap"><table class="widefat striped urlsniff-table"><thead><tr><th><input type="checkbox" class="urlsniff-select-all" aria-label="<?php esc_attr_e( 'Select all broken links on this page', 'urlsniff' ); ?>" <?php disabled( $progress['active'] ); ?>></th><th><?php esc_html_e( 'URL', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Content', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Type', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Result', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Replacement URL', 'urlsniff' ); ?></th></tr></thead><tbody>
			<?php
			if ( $rows ) :
				foreach ( $rows as $row ) :
					$fixable = 'broken' === $row->status && 'link' === $row->link_type && current_user_can( 'edit_post', $row->post_id );
					if ( $fixable ) {
						/* translators: %s: URL of the broken link. */
						$select_label = sprintf( __( 'Select broken link %s', 'urlsniff' ), $row->url );
						/* translators: %s: URL of the broken link being replaced. */
						$replacement_label = sprintf( __( 'Replacement URL for %s', 'urlsniff' ), $row->url );
					}
					?>
					<tr data-result-id="<?php echo esc_attr( $row->id ); ?>" data-link-type="<?php echo esc_attr( $row->link_type ); ?>"><td>
					<?php
					if ( $fixable ) :
						?>
	<input type="checkbox" class="urlsniff-select-fix" aria-label="<?php echo esc_attr( $select_label ); ?>" <?php disabled( $progress['active'] ); ?>><?php endif; ?></td><td><a class="urlsniff-url" href="<?php echo esc_url( $row->url ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $row->url ); ?></a>
					<?php
					if ( $row->final_url && $row->final_url !== $row->url ) :
						?>
	<small><?php esc_html_e( 'Redirects to', 'urlsniff' ); ?> <?php echo esc_html( $row->final_url ); ?></small><?php endif; ?></td><td>
					<?php
					if ( $row->post_title ) :
						?>
	<a href="<?php echo esc_url( get_edit_post_link( $row->post_id ) ); ?>"><?php echo esc_html( $row->post_title ); ?></a>
						<?php
else :
	esc_html_e( 'Content removed', 'urlsniff' );
				endif;
?>
</td><td><?php echo esc_html( self::type_label( $row->link_type ) ); ?></td><td><span class="urlsniff-badge urlsniff-status-<?php echo esc_attr( $row->status ); ?>"><?php echo esc_html( $row->status_code ? $row->status_code . ' · ' . self::status_label( $row->status ) : self::status_label( $row->status ) ); ?></span>
					<?php
					if ( $row->error ) :
						?>
				<small><?php echo esc_html( $row->error ); ?></small><?php endif; ?></td><td>
					<?php
					if ( $fixable ) :
						?>
	<input type="url" class="urlsniff-fix-url" placeholder="<?php esc_attr_e( 'Enter a replacement URL', 'urlsniff' ); ?>" aria-label="<?php echo esc_attr( $replacement_label ); ?>" <?php disabled( $progress['active'] ); ?>><?php endif; ?></td><td class="urlsniff-mobile-actions"><div class="urlsniff-mobile-action-buttons"><button type="button" class="button button-small urlsniff-mobile-action urlsniff-action-recheck urlsniff-recheck"><?php esc_html_e( 'Recheck', 'urlsniff' ); ?></button>
					<?php
					if ( 'link' === $row->link_type ) :
						?>
	<button type="button" class="button button-small urlsniff-mobile-action urlsniff-action-edit urlsniff-edit"><?php esc_html_e( 'Edit URL', 'urlsniff' ); ?></button><button type="button" class="button button-small urlsniff-mobile-action urlsniff-action-unlink urlsniff-unlink"><?php esc_html_e( 'Unlink', 'urlsniff' ); ?></button><?php endif; ?><button type="button" class="button button-small urlsniff-mobile-action urlsniff-action-dismiss urlsniff-delete"><?php esc_html_e( 'Dismiss', 'urlsniff' ); ?></button></div></td></tr>
					<?php
endforeach; else :
	?>
	<tr><td colspan="6" class="urlsniff-empty"><?php esc_html_e( 'No results match your filters. Start a scan to audit your content.', 'urlsniff' ); ?></td></tr><?php endif; ?>
			</tbody></table></div>
			<?php
			$pages = (int) ceil( $total / $per_page ); if ( $pages > 1 ) :
				?>
				<div class="tablenav urlsniff-pagination"><div class="tablenav-pages">
				<?php
				echo wp_kses_post(
					paginate_links(
						array(
							'base'    => add_query_arg( 'paged', '%#%' ),
							'format'  => '',
							'current' => $page,
							'total'   => $pages,
						)
					)
				);
				?>
				</div></div>
				<?php
else :
	?>
				<div class="tablenav urlsniff-pagination"></div><?php endif; ?>
			<p class="urlsniff-footnote"><?php /* translators: %1$d: number of saved results; %2$s: privacy notice. */ echo esc_html( sprintf( __( '%1$d results · %2$s', 'urlsniff' ), $total, __( 'Checks run from your server. Checked hosts receive ordinary HTTP requests and standard request metadata; scan reports are not uploaded to a third party.', 'urlsniff' ) ) ); ?></p></section>
			<dialog class="urlsniff-fix-dialog" aria-labelledby="urlsniff-fix-title"><h2 id="urlsniff-fix-title"><?php esc_html_e( 'Review proposed link fixes', 'urlsniff' ); ?></h2><p><?php esc_html_e( 'Review each replacement. Content changes only after you apply these fixes.', 'urlsniff' ); ?></p><ol class="urlsniff-fix-preview"></ol><div class="urlsniff-dialog-actions"><button type="button" class="button urlsniff-cancel-fixes"><?php esc_html_e( 'Cancel', 'urlsniff' ); ?></button><button type="button" class="button button-primary urlsniff-apply-fixes"><?php esc_html_e( 'Apply reviewed fixes', 'urlsniff' ); ?></button></div></dialog>
			<dialog class="urlsniff-action-dialog" aria-labelledby="urlsniff-action-dialog-title" aria-describedby="urlsniff-action-dialog-message"><h2 id="urlsniff-action-dialog-title"></h2><p id="urlsniff-action-dialog-message"></p><label class="urlsniff-action-dialog-label" for="urlsniff-action-dialog-input" hidden></label><input id="urlsniff-action-dialog-input" class="urlsniff-action-dialog-input" type="url" autocomplete="url" hidden><p class="urlsniff-action-dialog-error" role="alert" hidden></p><div class="urlsniff-dialog-actions"><button type="button" class="button urlsniff-action-dialog-cancel"><?php esc_html_e( 'Cancel', 'urlsniff' ); ?></button><button type="button" class="button button-primary urlsniff-action-dialog-confirm"><?php esc_html_e( 'Confirm', 'urlsniff' ); ?></button></div></dialog>
		</div>
		<?php
	}
	/**
	 * Hosting requirements that are not met on this server, as buyer-facing messages.
	 *
	 * The same functions produce the scan errors, so the dashboard, the scan errors and the user guide agree.
	 *
	 * @return string[]
	 */
	public static function dependency_issues() {
		$issues = array();
		if ( ! Scanner::dom_available() ) {
			$issues[] = Scanner::dom_message() . ' ' . __( 'Until then, scans cannot start; your existing results are kept.', 'urlsniff' );
		}
		$transport = Url_Checker::transport_issue();
		if ( '' !== $transport ) {
			$issues[] = $transport;
		}
		return array_merge( $issues, Url_Checker::environment_issues() );
	}

	/**
	 * Print a notice for each unmet hosting requirement.
	 *
	 * @param string $schedule_error Scheduling error already shown on the page, if any.
	 * @return void
	 */
	private function render_dependency_notices( $schedule_error = '' ) {
		foreach ( self::dependency_issues() as $issue ) {
			if ( '' !== $schedule_error && false !== strpos( $issue, Scanner::dom_message() ) && false !== strpos( $schedule_error, Scanner::dom_message() ) ) {
				continue;
			}
			?>
			<div class="notice notice-warning urlsniff-dependency-notice"><p><strong><?php esc_html_e( 'Hosting requirement:', 'urlsniff' ); ?></strong> <?php echo esc_html( $issue ); ?></p></div>
			<?php
		}
	}

	/**
	 * Print the shared page header with the plugin icon.
	 *
	 * @param array      $args Header arguments: eyebrow, title, subtitle and actions (support|start|clear).
	 * @param array|null $progress Current scan progress, used by the Start scan button.
	 * @return void
	 */
	private function render_header( $args, $progress = null ) {
		$actions = (array) ( $args['actions'] ?? array() );
		$active  = is_array( $progress ) && ! empty( $progress['active'] );
		?>
		<header class="urlsniff-header">
			<div class="urlsniff-brand">
				<img class="urlsniff-logo" src="<?php echo esc_url( URLSNIFF_URL . 'assets/images/urlsniff-icon-64.png' ); ?>" srcset="<?php echo esc_url( URLSNIFF_URL . 'assets/images/urlsniff-icon-128.png' ); ?> 2x, <?php echo esc_url( URLSNIFF_URL . 'assets/images/urlsniff-icon-192.png' ); ?> 3x" width="64" height="64" alt="">
				<div>
					<p class="urlsniff-eyebrow"><?php echo esc_html( $args['eyebrow'] ); ?></p>
					<h1><?php echo esc_html( $args['title'] ); ?></h1>
					<p class="urlsniff-subtitle"><?php echo esc_html( $args['subtitle'] ); ?></p>
				</div>
			</div>
			<?php if ( $actions ) : ?>
				<div class="urlsniff-header-actions">
					<?php if ( in_array( 'support', $actions, true ) ) : ?>
						<a class="button" href="mailto:hello.codedbyabdullah@gmail.com"><?php esc_html_e( 'Email support', 'urlsniff' ); ?></a>
					<?php endif; ?>
					<?php if ( in_array( 'start', $actions, true ) ) : ?>
						<button type="button" class="button button-primary urlsniff-start" <?php disabled( $active ); ?> aria-busy="<?php echo $active ? 'true' : 'false'; ?>"><?php echo esc_html( $active ? ( 'preparing' === $progress['status'] ? __( 'Preparing…', 'urlsniff' ) : __( 'Scanning…', 'urlsniff' ) ) : __( 'Start scan', 'urlsniff' ) ); ?></button>
					<?php endif; ?>
				</div>
			<?php endif; ?>
		</header>
		<?php
	}

	/**
	 * Print the navigation between UrlSniff pages.
	 *
	 * @param string $current Slug of the current page.
	 * @return void
	 */
	private function render_nav( $current ) {
		$tabs = array(
			'urlsniff'          => __( 'Dashboard', 'urlsniff' ),
			'urlsniff-history'  => __( 'Scan History', 'urlsniff' ),
			'urlsniff-settings' => __( 'Settings', 'urlsniff' ),
		);
		?>
		<nav class="nav-tab-wrapper urlsniff-nav" aria-label="<?php esc_attr_e( 'UrlSniff pages', 'urlsniff' ); ?>">
			<?php foreach ( $tabs as $slug => $label ) : ?>
				<a class="nav-tab<?php echo $slug === $current ? ' nav-tab-active' : ''; ?>" href="<?php echo esc_url( add_query_arg( 'page', $slug, admin_url( 'admin.php' ) ) ); ?>" <?php echo $slug === $current ? 'aria-current="page"' : ''; ?>><?php echo esc_html( $label ); ?></a>
			<?php endforeach; ?>
		</nav>
		<?php
	}

	/**
	 * Print the three latest-scan statistics cards.
	 *
	 * @param array $stats Result of Database::get_result_stats().
	 * @param array $progress Current scan progress.
	 * @return void
	 */
	private function render_stats( $stats, $progress ) {
		$cards    = array(
			'total'   => array(
				'label' => __( 'Total Results', 'urlsniff' ),
				'icon'  => '<path d="M3 3v18h18"/><path d="M8 17v-5"/><path d="M13 17V7"/><path d="M18 17v-8"/>',
			),
			'broken'  => array(
				'label' => __( 'Broken', 'urlsniff' ),
				'icon'  => '<path d="M9 17H7A5 5 0 0 1 7 7h2"/><path d="M15 7h2a5 5 0 0 1 4 8"/><path d="M8 12h4"/><path d="m2 2 20 20"/>',
			),
			'healthy' => array(
				'label' => __( 'Healthy', 'urlsniff' ),
				'icon'  => '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
			),
		);
		$finished = absint( $progress['finished'] ?? 0 );
		if ( ! empty( $progress['active'] ) ) {
			$meta = __( 'Scan in progress. Numbers update as results arrive.', 'urlsniff' );
		} elseif ( $finished && in_array( $progress['status'], array( 'completed', 'interrupted' ), true ) ) {
			/* translators: %s: date and time the latest scan finished. */
			$meta = sprintf( __( 'Latest scan finished %s', 'urlsniff' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $finished ) );
		} else {
			$meta = __( 'No scan has been run yet. Start a scan to audit your content.', 'urlsniff' );
		}
		?>
		<section class="urlsniff-latest" aria-labelledby="urlsniff-latest-title">
			<div class="urlsniff-section-heading">
				<h2 id="urlsniff-latest-title"><?php esc_html_e( 'Latest scan', 'urlsniff' ); ?></h2>
				<p class="urlsniff-latest-meta"><?php echo esc_html( $meta ); ?></p>
			</div>
			<div class="urlsniff-stats">
				<?php foreach ( $cards as $key => $card ) : ?>
					<article class="urlsniff-stat urlsniff-stat-<?php echo esc_attr( $key ); ?>">
						<span class="urlsniff-stat-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" focusable="false"><?php echo wp_kses( $card['icon'], $this->svg_allowed_html() ); ?></svg></span>
						<div class="urlsniff-stat-body">
							<strong class="urlsniff-stat-value" data-urlsniff-stat="<?php echo esc_attr( $key ); ?>"><?php echo esc_html( number_format_i18n( $stats[ $key ] ) ); ?></strong>
							<span class="urlsniff-stat-label"><?php echo esc_html( $card['label'] ); ?></span>
							<?php if ( 'total' === $key ) : ?>
								<small class="urlsniff-stat-note" <?php echo $stats['other'] > 0 ? '' : 'hidden'; ?>><?php /* translators: %s: number of inconclusive results. */ echo esc_html( sprintf( __( 'Includes %s inconclusive', 'urlsniff' ), number_format_i18n( $stats['other'] ) ) ); ?></small>
							<?php endif; ?>
						</div>
					</article>
				<?php endforeach; ?>
			</div>
		</section>
		<?php
	}

	/**
	 * Allowed SVG markup for the statistics icons.
	 *
	 * @return array
	 */
	private function svg_allowed_html() {
		return array(
			'path'   => array( 'd' => true ),
			'circle' => array(
				'cx' => true,
				'cy' => true,
				'r'  => true,
			),
		);
	}

	/**
	 * Render the dedicated Scan History page.
	 *
	 * @return void
	 */
	public function render_history() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		Scanner::instance()->reconcile();
		$progress      = Scanner::instance()->get_progress();
		$show_progress = $progress['active'];
		$history       = $this->get_history_snapshot();
		$history_error = '';
		if ( is_wp_error( $history ) ) {
			$history_error = $history->get_error_message();
			$history       = array(
				'rows'           => array(),
				'has_more'       => false,
				'next_before_id' => 0,
			);
		}
		$schedule_error = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
		?>
		<div class="wrap urlsniff-wrap urlsniff-history-page">
			<?php
			if ( $schedule_error ) :
				?>
				<div class="notice notice-error"><p><?php echo esc_html( $schedule_error ); ?></p></div><?php endif; ?>
			<?php
			$this->render_header(
				array(
					'eyebrow'  => __( 'SCAN HISTORY', 'urlsniff' ),
					'title'    => __( 'Scan History', 'urlsniff' ),
					'subtitle' => __( 'Summaries of completed and interrupted scans. Historical URLs are not stored.', 'urlsniff' ),
					'actions'  => array(),
				)
			);
			$this->render_nav( 'urlsniff-history' );
			?>
			<section class="urlsniff-progress" aria-live="polite" <?php echo $show_progress ? '' : 'hidden'; ?>><div><strong><?php esc_html_e( 'Scan status', 'urlsniff' ); ?></strong><span class="urlsniff-progress-label"><?php echo esc_html( $this->progress_label( $progress ) ); ?></span></div><progress max="100" value="<?php echo esc_attr( null === $progress['percent'] ? 0 : $progress['percent'] ); ?>" aria-label="<?php esc_attr_e( 'Completed posts', 'urlsniff' ); ?>" <?php echo 0 === $progress['total'] ? 'hidden' : ''; ?>></progress></section>
			<section class="urlsniff-history">
			<?php
			if ( $history_error ) :
				?>
				<div class="notice notice-error"><p><?php echo esc_html( $history_error ); ?></p></div><?php endif; ?><div class="urlsniff-history-heading"><h2><?php esc_html_e( 'Scan history', 'urlsniff' ); ?></h2><button type="button" class="button urlsniff-clear-history" data-history-count="<?php echo esc_attr( ! empty( $history['rows'] ) || $history['has_more'] ? 1 : 0 ); ?>" <?php disabled( $progress['active'] || ( empty( $history['rows'] ) && ! $history['has_more'] ) ); ?>><?php esc_html_e( 'Clear History', 'urlsniff' ); ?></button></div><div class="urlsniff-table-wrap"><table class="widefat striped urlsniff-table"><thead><tr><th><?php esc_html_e( 'Completed', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Status', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Posts', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Results', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Broken', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Change', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Errors', 'urlsniff' ); ?></th></tr></thead><tbody class="urlsniff-history-body">
				<?php
				foreach ( $history['rows'] as $scan ) :
								$change = null !== $scan['broken_change'] ? sprintf( '%+d', $scan['broken_change'] ) : '—';
					?>
					<tr><td><?php echo esc_html( $scan['finished_at'] ); ?></td><td><?php echo esc_html( self::status_label( $scan['status'] ) ); ?></td><td><?php echo esc_html( $scan['completed_posts'] . ' / ' . $scan['total_posts'] ); ?></td><td><?php echo esc_html( $scan['result_count'] ); ?></td><td><?php echo esc_html( $scan['broken_count'] ); ?></td><td><?php echo esc_html( $change ); ?></td><td><?php echo esc_html( $scan['error_count'] ); ?></td></tr>
					<?php
endforeach; if ( empty( $history['rows'] ) ) :
					?>
				<tr><td colspan="7" class="urlsniff-empty"><?php esc_html_e( 'Completed scans will appear here.', 'urlsniff' ); ?></td></tr><?php endif; ?></tbody></table></div><div class="urlsniff-history-pagination"><button type="button" class="button urlsniff-load-history" data-before-id="<?php echo esc_attr( $history['next_before_id'] ); ?>" 
				<?php
				if ( ! $history['has_more'] ) :
					?>
	hidden disabled<?php endif; ?>><?php esc_html_e( 'Load older scans', 'urlsniff' ); ?></button></div><p class="urlsniff-footnote"><?php esc_html_e( 'Scan summaries are retained until cleared; historical URLs are not stored.', 'urlsniff' ); ?></p></section>
			<dialog class="urlsniff-action-dialog" aria-labelledby="urlsniff-action-dialog-title" aria-describedby="urlsniff-action-dialog-message"><h2 id="urlsniff-action-dialog-title"></h2><p id="urlsniff-action-dialog-message"></p><label class="urlsniff-action-dialog-label" for="urlsniff-action-dialog-input" hidden></label><input id="urlsniff-action-dialog-input" class="urlsniff-action-dialog-input" type="url" autocomplete="url" hidden><p class="urlsniff-action-dialog-error" role="alert" hidden></p><div class="urlsniff-dialog-actions"><button type="button" class="button urlsniff-action-dialog-cancel"><?php esc_html_e( 'Cancel', 'urlsniff' ); ?></button><button type="button" class="button button-primary urlsniff-action-dialog-confirm"><?php esc_html_e( 'Confirm', 'urlsniff' ); ?></button></div></dialog>
		</div>
		<?php
	}

	/**
	 * Human-readable label for the current scan progress.
	 *
	 * @param array $progress Progress from Scanner::get_progress().
	 * @return string
	 */
	private function progress_label( $progress ) {
		$labels = array(
			'ready'       => __( 'Ready to scan', 'urlsniff' ),
			'preparing'   => __( 'Preparing scan', 'urlsniff' ),
			/* translators: %1$d: posts completed; %2$d: total posts to scan. */
			'scanning'    => sprintf( __( 'Scanning %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
			/* translators: %1$d: total posts completed. */
			'completed'   => sprintf( __( 'Completed · %1$d posts', 'urlsniff' ), $progress['done'] ),
			/* translators: %1$d: posts completed; %2$d: total posts to scan. */
			'interrupted' => sprintf( __( 'Interrupted · %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
		);
		return $labels[ $progress['status'] ] ?? $labels['ready'];
	}
	/**
	 * Render plugin settings.
	 *
	 * @return void
	 */
	public function render_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings  = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$next_scan = wp_next_scheduled( Scanner::SCHEDULE_HOOK );
		?>
		<div class="wrap urlsniff-wrap">
			<?php
			$this->render_header(
				array(
					'eyebrow'  => __( 'PREFERENCES', 'urlsniff' ),
					'title'    => __( 'UrlSniff settings', 'urlsniff' ),
					'subtitle' => __( 'Tune scan behavior for your site.', 'urlsniff' ),
					'actions'  => array(),
				)
			);
			$this->render_nav( 'urlsniff-settings' );
			$schedule_error = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
			$this->render_dependency_notices( $schedule_error );
			?>
			<?php
			if ( $schedule_error ) :
				?>
				<div class="notice notice-error"><p><?php echo esc_html( $schedule_error ); ?></p></div><?php endif; ?>
			<form class="urlsniff-settings" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php wp_nonce_field( 'urlsniff_save_settings' ); ?>
				<input type="hidden" name="action" value="urlsniff_save_settings">
				<label><?php esc_html_e( 'URLs per background batch (maximum 5)', 'urlsniff' ); ?><input type="number" name="batch_size" min="1" max="5" value="<?php echo esc_attr( min( 5, $settings['batch_size'] ) ); ?>"></label>
				<label><?php esc_html_e( 'Request timeout (seconds)', 'urlsniff' ); ?><input type="number" name="timeout" min="3" max="15" value="<?php echo esc_attr( $settings['timeout'] ); ?>"></label>
				<label><?php esc_html_e( 'Automatic scans', 'urlsniff' ); ?><select name="scan_frequency"><option value="off" <?php selected( $settings['scan_frequency'], 'off' ); ?>><?php esc_html_e( 'Disabled', 'urlsniff' ); ?></option><option value="daily" <?php selected( $settings['scan_frequency'], 'daily' ); ?>><?php esc_html_e( 'Daily', 'urlsniff' ); ?></option><option value="weekly" <?php selected( $settings['scan_frequency'], 'weekly' ); ?>><?php esc_html_e( 'Weekly', 'urlsniff' ); ?></option><option value="monthly" <?php selected( $settings['scan_frequency'], 'monthly' ); ?>><?php esc_html_e( 'Every 30 days', 'urlsniff' ); ?></option></select></label>
				<?php
				if ( $next_scan ) :
					?>
					<p class="description"><?php /* translators: %s: date and time of the next automatic scan. */ echo esc_html( sprintf( __( 'Next automatic scan: %s', 'urlsniff' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $next_scan ) ) ); ?></p><?php endif; ?>
				<label class="urlsniff-check"><input type="checkbox" name="check_external" value="1" <?php checked( $settings['check_external'] ); ?>> <?php esc_html_e( 'Check external links', 'urlsniff' ); ?></label>
				<label class="urlsniff-check"><input type="checkbox" name="check_images" value="1" <?php checked( $settings['check_images'] ); ?>> <?php esc_html_e( 'Check image URLs', 'urlsniff' ); ?></label>
				<label><?php esc_html_e( 'Ignore exact URLs (one HTTP or HTTPS URL per line)', 'urlsniff' ); ?><textarea name="ignore_urls" rows="4"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_urls'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore domains (their subdomains are included)', 'urlsniff' ); ?><textarea name="ignore_domains" rows="3" placeholder="example.com"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_domains'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore URL prefixes (full HTTP or HTTPS URL per line)', 'urlsniff' ); ?><textarea name="ignore_paths" rows="3" placeholder="https://example.com/archive/"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_paths'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore post IDs (one numeric ID per line)', 'urlsniff' ); ?><textarea name="ignore_post_ids" rows="3"><?php echo esc_textarea( implode( "\n", array_map( 'absint', (array) $settings['ignore_post_ids'] ) ) ); ?></textarea></label>
				<p class="description"><?php esc_html_e( 'Automatic scans replace the current result set. Scan summaries are kept until you clear history. WP-Cron must run for scheduled scans to start.', 'urlsniff' ); ?></p>
				<?php submit_button( __( 'Save settings', 'urlsniff' ) ); ?>
			</form>
		</div>
		<?php
	}
	/**
	 * Validate and save plugin settings.
	 *
	 * @return void
	 */
	public function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_save_settings' );
		if ( ! isset( $_POST['scan_frequency'] ) || ! is_string( $_POST['scan_frequency'] ) ) {
			wp_die( esc_html__( 'Choose a supported automatic scan frequency.', 'urlsniff' ), '', array( 'response' => 400 ) );
		}
		$frequency = sanitize_key( wp_unslash( $_POST['scan_frequency'] ) );
		if ( ! in_array( $frequency, array( 'off', 'daily', 'weekly', 'monthly' ), true ) ) {
			wp_die( esc_html__( 'Choose a supported automatic scan frequency.', 'urlsniff' ), '', array( 'response' => 400 ) );
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$settings = array_merge(
			$settings,
			array(
				'batch_size'      => min( 5, max( 1, absint( wp_unslash( $_POST['batch_size'] ?? 5 ) ) ) ),
				'timeout'         => min( 15, max( 3, absint( wp_unslash( $_POST['timeout'] ?? 8 ) ) ) ),
				'check_external'  => isset( $_POST['check_external'] ) ? 1 : 0,
				'check_images'    => isset( $_POST['check_images'] ) ? 1 : 0,
				'scan_frequency'  => $frequency,
				'ignore_urls'     => $this->sanitize_url_lines( 'ignore_urls' ),
				'ignore_domains'  => $this->sanitize_domain_lines( 'ignore_domains' ),
				'ignore_paths'    => $this->sanitize_url_lines( 'ignore_paths' ),
				'ignore_post_ids' => $this->sanitize_id_lines( 'ignore_post_ids' ),
			)
		);
		update_option( 'urlsniff_settings', $settings, false );
		$scheduled = Scanner::instance()->configure_schedule( $frequency );
		if ( is_wp_error( $scheduled ) ) {
			update_option( 'urlsniff_schedule_error', $scheduled->get_error_message(), false );
			wp_die( esc_html( $scheduled->get_error_message() ), '', array( 'response' => 500 ) );
		}
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => 'urlsniff-settings',
					'updated' => 'true',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
	/**
	 * Read a sanitized newline-separated setting.
	 *
	 * @param string $key Posted setting key.
	 * @return array
	 */
	private function posted_lines( $key ) {
		check_admin_referer( 'urlsniff_save_settings' );
		$value = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : '';
		if ( ! is_string( $value ) ) {
			return array();
		}
		return array_values( array_filter( array_map( 'trim', preg_split( '/\r\n|\r|\n/', $value ) ) ) );
	}
	/**
	 * Validate URL values from a multiline setting.
	 *
	 * @param string $key Posted setting key.
	 * @return array
	 */
	private function sanitize_url_lines( $key ) {
		$urls = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$url   = esc_url_raw( $line, array( 'http', 'https' ) );
			$parts = wp_parse_url( $url );
			if ( $url && is_array( $parts ) && ! empty( $parts['host'] ) && in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) ) {
				$urls[] = $url;
			}
		}
		return array_values( array_unique( $urls ) );
	}
	/**
	 * Validate domain values from a multiline setting.
	 *
	 * @param string $key Posted setting key.
	 * @return array
	 */
	private function sanitize_domain_lines( $key ) {
		$domains = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$domain     = strtolower( trim( ltrim( $line, '.' ), '.' ) );
			$valid_host = filter_var( $domain, FILTER_VALIDATE_IP ) || preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain );
			if ( $valid_host ) {
				$domains[] = $domain;
			}
		}
		return array_values( array_unique( $domains ) );
	}
	/**
	 * Validate post identifiers from a multiline setting.
	 *
	 * @param string $key Posted setting key.
	 * @return array
	 */
	private function sanitize_id_lines( $key ) {
		$ids = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$id = absint( $line );
			if ( $id ) {
				$ids[] = $id;
			}
		}
		return array_values( array_unique( $ids ) );
	}
	/**
	 * Stream the saved results of the current audit as a CSV download.
	 *
	 * @return void
	 */
	public function export_csv() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_export' );
		// The snapshot is built in a temporary stream under the scan lock and only sent once it is complete, verified
		// and the lock is confirmed to still be owned. A failure therefore never produces a truncated download or an
		// error page inside the CSV, and a slow download does not keep the scan lock.
		$prepared = $this->prepare_csv_download();
		if ( is_wp_error( $prepared ) ) {
			$code = $prepared->get_error_code();
			if ( 'urlsniff_scan_active' === $code ) {
				wp_die( esc_html__( 'CSV export is available after the current scan finishes.', 'urlsniff' ), '', array( 'response' => 409 ) );
			}
			if ( 'urlsniff_scan_busy' === $code ) {
				wp_die( esc_html__( 'UrlSniff is busy with another operation. Please try the export again shortly.', 'urlsniff' ), '', array( 'response' => 409 ) );
			}
			wp_die( esc_html( $prepared->get_error_message() ), '', array( 'response' => 500 ) );
		}
		$this->send_csv_download( $prepared['buffer'], $prepared['bytes'] );
		exit;
	}

	/**
	 * Build the complete CSV of the current audit in a temporary stream and verify it.
	 *
	 * @return array{buffer:resource,bytes:int}|\WP_Error The stream (positioned at its end) and its size in bytes, or an error. Nothing is returned for an incomplete file.
	 */
	public function prepare_csv_download() {
		/**
		 * Filters the temporary stream the CSV is built in. Return a writable stream resource to replace it, or false to
		 * simulate unavailable temporary storage. Present so the automated tests can simulate failing storage.
		 *
		 * @param resource|false|null $buffer Null to use the default temporary stream.
		 */
		$buffer = apply_filters( 'urlsniff_csv_buffer', null );
		if ( null === $buffer ) {
			$buffer = fopen( 'php://temp/maxmemory:4194304', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Temporary stream holding the export until it is complete.
		}
		if ( ! is_resource( $buffer ) ) {
			return new \WP_Error( 'urlsniff_csv_temp_failed', __( 'The CSV export could not be created because temporary storage is unavailable.', 'urlsniff' ) );
		}
		$bytes  = 0;
		$result = $this->export_csv_to( $buffer, $bytes );
		if ( ! is_wp_error( $result ) ) {
			// The completed buffer must hold exactly the bytes that were written to it.
			$flushed = fflush( $buffer );
			$stat    = fstat( $buffer );
			if ( ! $flushed || ! is_array( $stat ) || (int) $stat['size'] !== $bytes ) {
				$result = new \WP_Error( 'urlsniff_csv_incomplete', __( 'The CSV export could not be completed, so no file was created. Please try again.', 'urlsniff' ) );
			}
		}
		if ( is_wp_error( $result ) ) {
			fclose( $buffer ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Discards the incomplete temporary stream.
			return $result;
		}
		return array(
			'buffer' => $buffer,
			'bytes'  => $bytes,
		);
	}

	/**
	 * Send a verified CSV buffer as a download. Never returns an error page after the headers were sent.
	 *
	 * @param resource $buffer Complete CSV stream.
	 * @param int      $bytes Size of the CSV in bytes.
	 * @return void
	 */
	private function send_csv_download( $buffer, $bytes ) {
		// Everything that can fail before the first header is checked first, so a failure is still a proper error page.
		$output = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- HTTP output stream for the download.
		if ( ! $output || ! rewind( $buffer ) ) {
			fclose( $buffer ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the temporary stream.
			wp_die( esc_html__( 'The CSV export could not be sent. Please try again.', 'urlsniff' ), '', array( 'response' => 500 ) );
		}
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=urlsniff-results-' . gmdate( 'Y-m-d' ) . '.csv' );
		if ( ! ini_get( 'zlib.output_compression' ) ) {
			// With the exact length announced, a transfer that stops early is reported by the browser as a failed
			// download instead of being saved as a complete-looking file.
			header( 'Content-Length: ' . (int) $bytes );
		}
		stream_copy_to_stream( $buffer, $output );
		fclose( $output ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the php://output stream opened above; WP_Filesystem does not apply to HTTP output.
		fclose( $buffer ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the temporary stream.
	}

	/**
	 * Write the saved results of the current audit to a stream as one consistent snapshot.
	 *
	 * The scan lock is held for the whole export, so a replacement scan, a recheck or an edit cannot change the rows
	 * between chunks (they report that UrlSniff is busy instead). The lock lease is renewed before every chunk, the
	 * highest result ID is fixed before the first chunk and later chunks never read beyond it, and ownership of the
	 * lock is confirmed again after the last chunk. If ownership is lost or a read fails, an error is returned and the
	 * caller must discard what was written.
	 *
	 * @param resource $output Writable stream.
	 * @param int      $bytes Receives the number of bytes written to the stream.
	 * @return true|\WP_Error Error when a scan is running, the lock is busy or lost, a read failed or a write failed.
	 */
	public function export_csv_to( $output, &$bytes = 0 ) {
		return Scanner::instance()->when_idle(
			function ( $lock ) use ( $output, &$bytes ) {
				global $wpdb;
				// While a replacement is staged the previous audit still owns every row. The first worker needs this same
				// lock to commit, so it cannot replace the rows until the export is finished.
				$before = Scanner::instance()->get_progress();
				$max_id = $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', Database::table_name() ) );
				if ( null === $max_id && '' !== $wpdb->last_error ) {
					return new \WP_Error( 'urlsniff_csv_read_failed', __( 'The results could not be read, so the CSV export was not created.', 'urlsniff' ) );
				}
				$written = $this->write_csv( $output, (int) $max_id, $lock, $bytes );
				if ( true === $written ) {
					// The audit that owns the results must be the same one at the end as at the start.
					$after = Scanner::instance()->get_progress();
					if ( $after['scan_id'] !== $before['scan_id'] || $after['pending_commit'] !== $before['pending_commit'] ) {
						return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'The CSV export stopped because the scan changed while it was being created, so it was not created.', 'urlsniff' ) );
					}
				}
				return $written;
			},
			true
		);
	}

	/**
	 * Write the result rows up to a fixed result ID as CSV, in bounded batches.
	 *
	 * @param resource $output Writable stream.
	 * @param int|null $max_id Highest result ID that belongs to the snapshot, or null for no upper bound.
	 * @param string   $lock Lock value held by the export.
	 * @param int      $bytes Receives the number of bytes written.
	 * @return true|\WP_Error
	 */
	private function write_csv( $output, $max_id, $lock, &$bytes = 0 ) {
		global $wpdb;
		$lost = new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'The CSV export stopped because it no longer owns the scan lock, so it was not created.', 'urlsniff' ) );
		if ( ! Scanner::instance()->refresh_lock( $lock ) ) {
			return $lost;
		}
		$write_failed = new \WP_Error( 'urlsniff_csv_write_failed', __( 'The CSV export could not be written, so no file was created. Please try again.', 'urlsniff' ) );
		$written      = fputcsv( $output, array( 'URL', 'Final URL', 'Content', 'Post ID', 'Type', 'HTTP status', 'Result', 'Error', 'Checked at (UTC)' ), ',', '"', '' );
		if ( false === $written ) {
			return $write_failed;
		}
		$bytes   = $written;
		$last_id = 0;
		do {
			if ( ! Scanner::instance()->refresh_lock( $lock ) ) {
				return $lost;
			}
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT r.*,p.post_title FROM %i r LEFT JOIN %i p ON p.ID=r.post_id WHERE r.id>%d AND r.id<=%d ORDER BY r.id ASC LIMIT 500',
					Database::table_name(),
					$wpdb->posts,
					$last_id,
					null === $max_id ? PHP_INT_MAX : absint( $max_id )
				),
				ARRAY_A
			);
			// wpdb::get_results() returns an empty array, not null, when the query fails, so the error state is checked too.
			if ( ! is_array( $rows ) || '' !== $wpdb->last_error ) {
				// A failed read must never look like the end of the data: the export would be silently truncated.
				return new \WP_Error( 'urlsniff_csv_read_failed', __( 'The results could not be read, so the CSV export was not created.', 'urlsniff' ) );
			}
			foreach ( $rows as $row ) {
				$last_id = absint( $row['id'] );
				$written = fputcsv( $output, array_map( array( $this, 'csv_safe' ), array( $row['url'], $row['final_url'], $row['post_title'], $row['post_id'], $row['link_type'], $row['status_code'], $row['status'], $row['error'], $row['checked_at'] ) ), ',', '"', '' );
				if ( false === $written ) {
					return $write_failed;
				}
				$bytes += $written;
			}
			$row_count = count( $rows );
			/**
			 * Fires after one chunk of rows has been written to the CSV export. Present so the automated tests can run
			 * code (for example start a replacement scan) between chunks.
			 *
			 * @param int $last_id Highest result ID written so far.
			 */
			do_action( 'urlsniff_csv_chunk_written', $last_id );
		} while ( 500 === $row_count );
		// The rows were read under the lock; confirm it was still ours after the last chunk, so the snapshot is complete.
		return Database::lock_held( $lock ) ? true : $lost;
	}
	/**
	 * Prevent spreadsheet formula execution in exported cells.
	 *
	 * @param mixed $value Cell value.
	 * @return string
	 */
	private function csv_safe( $value ) {
		$value = (string) $value;
		return preg_match( '/^[\s]*[=+\-@\t\r]/', $value ) ? "'" . $value : $value;
	}
}
