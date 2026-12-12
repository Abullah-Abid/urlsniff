<?php
/**
 * Scheduled, bounded content scanning.
 *
 * @package UrlSniff
 */

namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Coordinates UrlSniff scans, progress, and scheduled work.
 *
 * @package UrlSniff
 */
final class Scanner {
	/**
	 * The singleton scanner.
	 *
	 * @var self|null
	 */
	private static $instance;
	const STATE_OPTION        = 'urlsniff_scan_state';
	const LOCK_OPTION         = 'urlsniff_scan_lock';
	const DEACTIVATION_OPTION = 'urlsniff_deactivation_requested';
	const LOCK_TTL            = 900;
	const SCHEDULE_HOOK       = 'urlsniff_scheduled_scan';
	const BATCH_HOOK          = 'urlsniff_process_batch';

	/**
	 * Default elapsed-time budget, in seconds, for one background batch (all of its DNS lookups and requests).
	 */
	const BATCH_TIME_BUDGET = 20;

	/**
	 * Seconds kept free below PHP's max_execution_time so a batch can always save and reschedule.
	 */
	const TIME_SAFETY_MARGIN = 5;

	/**
	 * Minimum remaining batch time, in seconds, required to start another URL check.
	 */
	const MIN_CHECK_TIME = 2.0;

	/**
	 * Extra seconds a batch lock outlives the batch budget before another worker may take it over.
	 */
	const LOCK_GRACE = 30;

	/**
	 * How many times one URL may be started before it is recorded as an error instead of being retried.
	 */
	const MAX_ITEM_ATTEMPTS = 2;

	/**
	 * Smallest PHP max_execution_time, in seconds, that leaves a batch time for one check after the safety margin.
	 * With a lower limit no batch could ever make progress, so the scan is interrupted with an explanation.
	 */
	const MIN_WORKER_TIME = 10;

	/**
	 * Consecutive batches that may end without starting a check or advancing the scan before it is interrupted. This
	 * catches hosts whose WordPress/cron startup uses most of max_execution_time, leaving no time for any check.
	 */
	const MAX_IDLE_BATCHES = 3;

	/**
	 * Name of the action fired after an unlocked progress request has read the scan state and before it takes
	 * ownership to reconcile it. Used by the automated tests to pause a request at exactly that point.
	 */
	const RECONCILE_READ_ACTION = 'urlsniff_progress_state_read';

	/**
	 * Get the scanner singleton.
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
	 * Register scan and scheduling hooks.
	 *
	 * @return void
	 */
	private function __construct() {
		add_filter( 'cron_schedules', array( $this, 'cron_schedules' ) );
		add_action( self::BATCH_HOOK, array( $this, 'process_batch' ) );
		add_action( self::SCHEDULE_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( 'init', array( $this, 'ensure_automatic_scan' ) );
	}

	/**
	 * Add the UrlSniff monthly cron recurrence.
	 *
	 * @param array $schedules Existing cron schedules.
	 * @return array
	 */
	public function cron_schedules( $schedules ) {
		$schedules['urlsniff_monthly'] = array(
			'interval' => 30 * DAY_IN_SECONDS,
			'display'  => __( 'Every 30 days (UrlSniff)', 'urlsniff' ),
		);
		return $schedules;
	}

	/**
	 * Stop scheduled work and mark an active scan interrupted.
	 *
	 * Deactivating for the whole network does this for every site; deactivating on a single site only affects that
	 * site. Settings, results and history are never removed.
	 *
	 * @param bool $network_wide Whether WordPress is deactivating the plugin for the whole network (passed by the deactivation hook).
	 * @return void
	 */
	public static function deactivate( $network_wide = false ) {
		if ( ! $network_wide || ! is_multisite() ) {
			self::deactivate_site();
			return;
		}
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
		foreach ( (array) $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			try {
				self::deactivate_site();
			} catch ( \Throwable $error ) {
				// One broken site must not leave the remaining sites with running scans or scheduled events.
				unset( $error );
			} finally {
				restore_current_blog();
			}
		}
	}

	/**
	 * Interrupt the active scan and clear every UrlSniff scheduled event of the current site.
	 *
	 * @return void
	 */
	private static function deactivate_site() {
		update_option( self::DEACTIVATION_OPTION, 1, false );
		wp_unschedule_hook( self::BATCH_HOOK );
		wp_clear_scheduled_hook( self::SCHEDULE_HOOK );
		$scanner = self::instance();
		$lock    = $scanner->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return;
		}
		try {
			$scanner->mark_active_scan_interrupted();
			delete_option( self::DEACTIVATION_OPTION );
		} finally {
			$scanner->release_lock( $lock );
			wp_unschedule_hook( self::BATCH_HOOK );
			wp_clear_scheduled_hook( self::SCHEDULE_HOOK );
		}
	}

	/**
	 * Recover interrupted deactivation and ensure automatic schedule state.
	 *
	 * @return void
	 */
	public function ensure_automatic_scan() {
		$this->recover_deactivation();
		$settings   = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$frequency  = sanitize_key( $settings['scan_frequency'] );
		$recurrence = $this->schedule_recurrence( $frequency );
		$event      = wp_get_scheduled_event( self::SCHEDULE_HOOK );
		if ( ! $recurrence ) {
			if ( $event ) {
				wp_clear_scheduled_hook( self::SCHEDULE_HOOK );
			}
			return;
		}
		if ( $event && $event->schedule === $recurrence ) {
			return;
		}
		$result = $this->configure_schedule( $frequency );
		if ( is_wp_error( $result ) ) {
			update_option( 'urlsniff_schedule_error', $result->get_error_message(), false );
		}
	}

	/**
	 * Configure the automatic scan recurrence.
	 *
	 * @param string $frequency Requested recurrence.
	 * @return true|\WP_Error
	 */
	public function configure_schedule( $frequency ) {
		$frequency  = sanitize_key( $frequency );
		$recurrence = $this->schedule_recurrence( $frequency );
		if ( 'off' !== $frequency && ! $recurrence ) {
			return new \WP_Error( 'urlsniff_schedule_invalid', __( 'Choose daily, weekly, monthly, or disabled automatic scans.', 'urlsniff' ) );
		}
		wp_clear_scheduled_hook( self::SCHEDULE_HOOK );
		if ( ! $recurrence ) {
			delete_option( 'urlsniff_schedule_error' );
			return true;
		}
		$result = wp_schedule_event( time() + MINUTE_IN_SECONDS, $recurrence, self::SCHEDULE_HOOK, array(), true );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( false === $result ) {
			return new \WP_Error( 'urlsniff_schedule_failed', __( 'The automatic scan could not be scheduled. Check that WordPress cron is available.', 'urlsniff' ) );
		}
		delete_option( 'urlsniff_schedule_error' );
		return true;
	}

	/**
	 * Map a settings value to a WordPress cron recurrence.
	 *
	 * @param string $frequency Requested recurrence.
	 * @return string
	 */
	private function schedule_recurrence( $frequency ) {
		$schedules = array(
			'daily'   => 'daily',
			'weekly'  => 'weekly',
			'monthly' => 'urlsniff_monthly',
		);
		return $schedules[ $frequency ] ?? '';
	}

	/**
	 * Start an automatic scan when its cron event fires.
	 *
	 * @return void
	 */
	public function run_scheduled_scan() {
		$state = $this->start( false );
		if ( is_wp_error( $state ) ) {
			update_option( 'urlsniff_schedule_error', $state->get_error_message(), false );
			return;
		}
		delete_option( 'urlsniff_schedule_error' );
	}

	/**
	 * Initialize a scan after safely replacing prior state.
	 *
	 * The previous audit (results, state and history) is left untouched until the replacement scan can actually
	 * start: every requirement is checked and the first batch is enqueued first, all under the scan lock. Only then
	 * is the previous scan finalised, its results cleared and the new state written.
	 *
	 * @param bool $replace_active Whether a new manual scan may replace an active scan.
	 * @return array|\WP_Error
	 */
	public function start( $replace_active = true ) {
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return $lock;
		}
		try {
			global $wpdb;
			if ( ! self::dom_available() ) {
				return new \WP_Error( 'urlsniff_dom_missing', self::dom_message() . ' ' . __( 'No scan was started and your existing results were kept.', 'urlsniff' ) );
			}
			// Worker prerequisites are checked before anything is replaced: with too little execution time no batch
			// could ever check a URL, so a scan started now would only erase the previous audit.
			$time_limit = self::short_time_limit();
			if ( $time_limit ) {
				return new \WP_Error( 'urlsniff_worker_time_short', self::time_limit_message( $time_limit ) . ' ' . __( 'No scan was started and your existing results were kept.', 'urlsniff' ) );
			}
			self::flush_state_cache();
			$previous = get_option( self::STATE_OPTION, array() );
			if ( ! empty( $previous['active'] ) ) {
				$this->reconcile_locked( $lock );
				$previous = get_option( self::STATE_OPTION, array() );
				if ( ! empty( $previous['active'] ) && ! $replace_active ) {
					return new \WP_Error( 'urlsniff_scan_active', __( 'The scheduled scan was skipped because another scan is still running.', 'urlsniff' ) );
				}
			}
			if ( ! empty( $previous['pending_commit'] ) ) {
				// A replacement that has not started yet is replaced again: the audit it was going to replace is kept.
				wp_clear_scheduled_hook( self::BATCH_HOOK, array( (string) ( $previous['scan_id'] ?? '' ) ) );
				$previous = is_array( $previous['previous'] ?? null ) ? $previous['previous'] : array();
			}
			$post_types = array_values( get_post_types( array( 'public' => true ), 'names' ) );
			if ( empty( $post_types ) ) {
				$post_types = array( 'post', 'page' );
			}
			$post_query = new \WP_Query(
				array(
					'post_type'              => $post_types,
					'post_status'            => array( 'publish', 'private' ),
					'posts_per_page'         => 1,
					'fields'                 => 'ids',
					'no_found_rows'          => false,
					'cache_results'          => false,
					'update_post_meta_cache' => false,
					'update_post_term_cache' => false,
				)
			);
			if ( '' !== $wpdb->last_error ) {
				return new \WP_Error( 'urlsniff_post_count_failed', __( 'The content to scan could not be counted. Existing results were kept.', 'urlsniff' ) );
			}
			$total   = absint( $post_query->found_posts );
			$scan_id = wp_generate_uuid4();
			// Enqueue the first batch before the previous audit is touched. If WordPress cannot schedule it, the
			// previous results, state and history stay exactly as they were (dashboard and CSV are unchanged).
			if ( $total > 0 ) {
				$scheduled = $this->schedule_batch( $scan_id, 1 );
				if ( is_wp_error( $scheduled ) ) {
					return new \WP_Error(
						'urlsniff_batch_schedule_failed',
						/* translators: %s: scheduling error reported by WordPress. */
						sprintf( __( '%s The new scan was not started and your previous results were kept.', 'urlsniff' ), $scheduled->get_error_message() )
					);
				}
			}
			// With content to scan, the replacement is only staged here: the previous audit stays in place until the
			// first worker has passed its own prerequisites (see commit_pending()). With nothing to scan there is no
			// worker, so it is committed straight away.
			$committed = $total > 0
				? $this->stage_new_scan( $previous, $scan_id, $total, $post_types, $lock )
				: $this->commit_new_scan( $previous, $scan_id, $total, $post_types, $lock );
			if ( is_wp_error( $committed ) ) {
				wp_clear_scheduled_hook( self::BATCH_HOOK, array( $scan_id ) );
				return $committed;
			}
			self::flush_state_cache();
			return $this->get_progress();
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * Record a replacement scan without touching the previous audit. Caller holds the scan lock.
	 *
	 * The previous scan state is kept inside the staged state, and the previous results and history stay exactly as
	 * they are. The worker that runs the first batch commits the replacement once its own prerequisites pass, or
	 * restores the previous audit and reports why it could not run.
	 *
	 * @param array  $previous Previous scan state.
	 * @param string $scan_id New scan identifier.
	 * @param int    $total Number of content items to scan.
	 * @param array  $post_types Post types included in the scan.
	 * @param string $lock Lock value held by this request.
	 * @return true|\WP_Error
	 */
	private function stage_new_scan( $previous, $scan_id, $total, $post_types, $lock ) {
		global $wpdb;
		$previous = is_array( $previous ) ? $previous : array();
		if ( ! empty( $previous['active'] ) ) {
			$previous['active']   = false;
			$previous['status']   = 'interrupted';
			$previous['finished'] = time();
			$previous['error']    = __( 'This scan was replaced by a newly confirmed scan.', 'urlsniff' );
		}
		unset( $previous['replacement_error'] );
		if ( ! Database::lock_held( $lock ) ) {
			return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
		}
		if ( ! empty( $previous['scan_id'] ) ) {
			// Discard rows from unrelated scan IDs while retaining this audit and legacy rows with no scan ID.
			$pruned = $wpdb->query(
				$wpdb->prepare(
					'DELETE r FROM %i AS r INNER JOIN %i AS l ON l.option_name=%s AND l.option_value LIKE %s WHERE r.scan_id<>%s AND r.scan_id<>%s',
					Database::table_name(),
					$wpdb->options,
					self::LOCK_OPTION,
					$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%',
					(string) $previous['scan_id'],
					''
				)
			);
			if ( false === $pruned ) {
				return new \WP_Error( 'urlsniff_previous_results_cleanup_failed', __( 'Results from the previous audit could not be isolated, so the new scan was not started.', 'urlsniff' ) );
			}
			if ( ! Database::lock_held( $lock ) ) {
				return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
			}
		}
		// The previous audit's summary only adds data and is based on results that are still in place, so it is saved
		// now. Its rows remain available until the first worker commits the replacement.
		if ( ! empty( $previous['scan_id'] ) && in_array( $previous['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $previous['history_recorded'] ) ) {
			$saved = Database::save_scan_history( $previous, true );
			if ( is_wp_error( $saved ) ) {
				return new \WP_Error( 'urlsniff_history_save_failed', $saved->get_error_message() );
			}
			$previous['history_recorded'] = true;
			if ( ! Database::lock_held( $lock ) ) {
				return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
			}
		}
		$staged = array(
			'scan_id'        => $scan_id,
			'active'         => true,
			'status'         => 'preparing',
			'cursor'         => 0,
			'current_post'   => 0,
			'items'          => array(),
			'item_cursor'    => 0,
			'attempt'        => 0,
			'total'          => $total,
			'done'           => 0,
			'post_types'     => $post_types,
			'started'        => time(),
			'last_activity'  => time(),
			'finished'       => 0,
			'pending_commit' => true,
			'previous'       => $previous,
		);
		if ( ! $this->write_state( $staged, $lock ) ) {
			return new \WP_Error( 'urlsniff_state_save_failed', __( 'The new scan could not be saved, so it was not started. Your previous results were kept.', 'urlsniff' ) );
		}
		if ( ! empty( $previous['scan_id'] ) && $previous['scan_id'] !== $scan_id ) {
			// Pending batches of the replaced scan would exit on their own; remove them anyway.
			wp_clear_scheduled_hook( self::BATCH_HOOK, array( (string) $previous['scan_id'] ) );
		}
		return true;
	}

	/**
	 * Commit a staged replacement scan. Called by the worker, under the scan lock, after its prerequisites passed.
	 *
	 * @param array  $state Staged scan state.
	 * @param string $lock Lock value held by the worker.
	 * @return true|\WP_Error
	 */
	private function commit_pending( $state, $lock ) {
		$previous = is_array( $state['previous'] ?? null ) ? $state['previous'] : array();
		return $this->commit_new_scan( $previous, (string) $state['scan_id'], absint( $state['total'] ), (array) ( $state['post_types'] ?? array() ), $lock );
	}

	/**
	 * Give up on a staged replacement: the previous audit is restored with an explanation. Caller holds the lock.
	 *
	 * @param array  $state Staged scan state.
	 * @param string $lock Lock value held by the worker.
	 * @param string $scan_id Staged scan identifier.
	 * @param string $message Reason shown to the administrator.
	 * @return void
	 */
	private function abort_pending( $state, $lock, $scan_id, $message ) {
		wp_clear_scheduled_hook( self::BATCH_HOOK, array( $scan_id ) );
		$restored = self::restored_previous( $state, $message );
		if ( in_array( $restored['status'] ?? '', array( 'completed', 'interrupted' ), true ) ) {
			$this->record_history( $restored );
		}
		$this->write_state( $restored, $lock );
	}

	/**
	 * The state to show when a staged replacement never started: the previous audit plus the reason.
	 *
	 * @param array  $state Staged scan state.
	 * @param string $message Reason.
	 * @return array
	 */
	private static function restored_previous( $state, $message ) {
		$previous = is_array( $state['previous'] ?? null ) ? $state['previous'] : array();
		if ( empty( $previous['scan_id'] ) ) {
			// There was no previous audit: the replacement itself ends as interrupted.
			unset( $state['pending_commit'], $state['previous'] );
			$state['active']   = false;
			$state['status']   = 'interrupted';
			$state['finished'] = time();
			$state['error']    = $message;
			return $state;
		}
		$previous['replacement_error'] = $message;
		return $previous;
	}

	/**
	 * Replace the previous audit with a new scan whose first batch is already enqueued. Caller holds the scan lock.
	 *
	 * Steps that only add data run first (the previous scan's history summary, then the new state, confirmed by
	 * reading it back). The previous results are deleted last; if that fails, the previous state is restored.
	 *
	 * @param array  $previous Previous scan state.
	 * @param string $scan_id New scan identifier.
	 * @param int    $total Number of content items to scan.
	 * @param array  $post_types Post types included in the scan.
	 * @param string $lock Lock value held by this request.
	 * @return true|\WP_Error
	 */
	private function commit_new_scan( $previous, $scan_id, $total, $post_types, $lock ) {
		global $wpdb;
		if ( ! Database::lock_held( $lock ) ) {
			return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
		}
		$previous = is_array( $previous ) ? $previous : array();
		if ( ! empty( $previous['scan_id'] ) ) {
			if ( ! empty( $previous['active'] ) ) {
				$previous['active']   = false;
				$previous['status']   = 'interrupted';
				$previous['finished'] = time();
				$previous['error']    = __( 'This scan was replaced by a newly confirmed scan.', 'urlsniff' );
			}
			// The summary is taken from the current results table, so it must be saved before the table is cleared.
			if ( in_array( $previous['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $previous['history_recorded'] ) ) {
				// The previous state owns the table being summarised, so its unlabeled legacy rows are counted with it.
				$saved = Database::save_scan_history( $previous, true );
				if ( is_wp_error( $saved ) ) {
					return new \WP_Error( 'urlsniff_history_save_failed', $saved->get_error_message() );
				}
				if ( ! Database::lock_held( $lock ) ) {
					return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
				}
			}
		}
		$state = array(
			'scan_id'       => $scan_id,
			'active'        => $total > 0,
			'status'        => $total > 0 ? 'preparing' : 'completed',
			'cursor'        => 0,
			'current_post'  => 0,
			'items'         => array(),
			'item_cursor'   => 0,
			'attempt'       => 0,
			'total'         => $total,
			'done'          => 0,
			'post_types'    => $post_types,
			'started'       => time(),
			'last_activity' => time(),
			'finished'      => $total > 0 ? 0 : time(),
		);
		// Write the new state first and confirm it by reading it back from the database. If it cannot be saved,
		// nothing else has changed yet: the previous results and state are still in place.
		$original = get_option( self::STATE_OPTION, null );
		if ( ! $this->write_state( $state, $lock ) ) {
			return new \WP_Error( 'urlsniff_state_save_failed', __( 'The new scan could not be saved, so it was not started. Your previous results were kept.', 'urlsniff' ) );
		}
		$cleared = $wpdb->query(
			$wpdb->prepare(
				'DELETE r FROM %i AS r INNER JOIN %i AS l ON l.option_name=%s AND l.option_value LIKE %s',
				Database::table_name(),
				$wpdb->options,
				self::LOCK_OPTION,
				$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%'
			)
		);
		if ( false === $cleared ) {
			// Put the previous state back so the previous audit is shown exactly as before.
			if ( null === $original ) {
				$wpdb->query(
					$wpdb->prepare(
						'DELETE s FROM %i AS s INNER JOIN %i AS l ON l.option_name=%s AND l.option_value LIKE %s WHERE s.option_name=%s',
						$wpdb->options,
						$wpdb->options,
						self::LOCK_OPTION,
						$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%',
						self::STATE_OPTION
					)
				);
				self::flush_state_cache();
			} else {
				$this->write_state( $original, $lock );
			}
			return new \WP_Error( 'urlsniff_clear_failed', __( 'Previous results could not be cleared, so the new scan was not started. Your previous results were kept.', 'urlsniff' ) );
		}
		if ( ! Database::lock_held( $lock ) ) {
			return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
		}
		if ( ! empty( $previous['scan_id'] ) && $previous['scan_id'] !== $scan_id ) {
			// Pending batches of the replaced scan would exit on their own; remove them anyway.
			wp_clear_scheduled_hook( self::BATCH_HOOK, array( (string) $previous['scan_id'] ) );
		}
		if ( 0 === $total ) {
			$this->record_history( $state );
			if ( ! $this->write_state( $state, $lock ) ) {
				return new \WP_Error( 'urlsniff_scan_ownership_lost', __( 'This request no longer owns the scan lock, so the new scan was not started.', 'urlsniff' ) );
			}
		}
		return true;
	}

	/**
	 * Whether the scan state stored in the database (not the object cache) equals the given state.
	 *
	 * @param array $state Expected state.
	 * @return bool
	 */
	private function state_is( $state ) {
		global $wpdb;
		self::flush_state_cache();
		$stored = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name=%s', $wpdb->options, self::STATE_OPTION ) );
		return is_string( $stored ) && maybe_unserialize( $stored ) === $state;
	}

	/**
	 * Drop cached copies of the scan state so the next read comes from the database.
	 *
	 * @return void
	 */
	private static function flush_state_cache() {
		wp_cache_delete( self::STATE_OPTION, 'options' );
		$alloptions = wp_cache_get( 'alloptions', 'options' );
		if ( is_array( $alloptions ) && isset( $alloptions[ self::STATE_OPTION ] ) ) {
			wp_cache_delete( 'alloptions', 'options' );
		}
		$notoptions = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $notoptions ) && isset( $notoptions[ self::STATE_OPTION ] ) ) {
			unset( $notoptions[ self::STATE_OPTION ] );
			wp_cache_set( 'notoptions', $notoptions, 'options' );
		}
	}

	/**
	 * Save the scan state only while this batch still holds the scan lock.
	 *
	 * The update and the lock check are one SQL statement, so a batch whose lock expired and was taken over by a newer
	 * scan cannot overwrite that scan's state.
	 *
	 * @param array  $state Scan state.
	 * @param string $lock Lock value held by this batch.
	 * @return bool False when the lock is no longer held or the state could not be saved; the batch must stop.
	 */
	private function write_state( $state, $lock ) {
		global $wpdb;
		$value   = maybe_serialize( $state );
		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i AS s INNER JOIN %i AS l ON l.option_name=%s AND l.option_value LIKE %s SET s.option_value=%s WHERE s.option_name=%s',
				$wpdb->options,
				$wpdb->options,
				self::LOCK_OPTION,
				$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%',
				$value,
				self::STATE_OPTION
			)
		);
		self::flush_state_cache();
		if ( false === $updated ) {
			return false;
		}
		if ( $updated > 0 ) {
			return true;
		}
		$inserted = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (option_name,option_value,autoload) SELECT %s,%s,%s FROM %i WHERE option_name=%s AND option_value LIKE %s ON DUPLICATE KEY UPDATE option_value=VALUES(option_value)',
				$wpdb->options,
				self::STATE_OPTION,
				$value,
				'no',
				$wpdb->options,
				self::LOCK_OPTION,
				$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%'
			)
		);
		self::flush_state_cache();
		if ( false === $inserted || ! Database::lock_held( $lock ) ) {
			return false;
		}
		return $this->state_is( $state );
	}

	/**
	 * Run an operation while no scan is active and the scan lock is held.
	 *
	 * @param callable $operation Operation to run.
	 * @param bool     $allow_pending Also run while a replacement scan is staged but not committed. Only operations that
	 *                                merely read the previous audit may set this: the first worker needs this same lock
	 *                                to commit, so it cannot replace the results while the operation runs.
	 * @return mixed|\WP_Error
	 */
	public function when_idle( callable $operation, $allow_pending = false ) {
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return $lock;
		}
		try {
			$this->reconcile_locked( $lock );
			$progress = $this->get_progress();
			if ( $progress['active'] && ! ( $allow_pending && $progress['pending_commit'] ) ) {
				return new \WP_Error( 'urlsniff_scan_active', __( 'This action is unavailable while a scan is running.', 'urlsniff' ) );
			}
			return call_user_func( $operation, $lock );
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * Renew the current lock lease without changing its ownership token.
	 *
	 * @param string $lock Lock value returned when it was acquired.
	 * @return bool Whether this request still owns the lock.
	 */
	public function refresh_lock( $lock ) {
		global $wpdb;
		$parts   = explode( '|', (string) $lock );
		$ttl     = 3 === count( $parts ) ? max( 1, min( self::LOCK_TTL, absint( $parts[2] ) ) ) : self::LOCK_TTL;
		$renewed = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET option_value=%s WHERE option_name=%s AND option_value LIKE %s',
				$wpdb->options,
				maybe_serialize( Database::lock_token( $lock ) . '|' . time() . '|' . $ttl ),
				self::LOCK_OPTION,
				$wpdb->esc_like( Database::lock_token( $lock ) ) . '|%'
			)
		);
		wp_cache_delete( self::LOCK_OPTION, 'options' );
		return false !== $renewed && ( $renewed > 0 || Database::lock_held( $lock ) );
	}

	/**
	 * Clear history only when scanning is idle.
	 *
	 * @return int|\WP_Error
	 */
	public function clear_history() {
		return $this->when_idle(
			function () {
				return Database::clear_scan_history();
			}
		);
	}

	/**
	 * Process a bounded batch of scan work.
	 *
	 * @param string $scan_id Identifier of the active scan.
	 * @return void
	 */
	public function process_batch( $scan_id = '' ) {
		$scan_id = is_string( $scan_id ) ? $scan_id : '';
		$started = microtime( true );
		$budget  = self::batch_time_budget();
		$lock    = $this->acquire_lock( (int) ceil( $budget ) + self::LOCK_GRACE );
		if ( is_wp_error( $lock ) ) {
			// Another request holds the lock: a running batch, or a new scan being committed. Retry shortly; a batch
			// whose scan is no longer current exits as soon as it gets the lock.
			if ( '' !== $scan_id ) {
				$scheduled = $this->schedule_batch( $scan_id, 5 );
				if ( is_wp_error( $scheduled ) ) {
					update_option( 'urlsniff_schedule_error', $scheduled->get_error_message(), false );
				}
			}
			return;
		}
		try {
			$state = get_option( self::STATE_OPTION, array() );
			if ( empty( $state['active'] ) || '' === $scan_id || ! hash_equals( (string) ( $state['scan_id'] ?? '' ), $scan_id ) ) {
				return;
			}
			$limit = (int) ini_get( 'max_execution_time' );
			if ( $limit > 0 && $limit < self::MIN_WORKER_TIME ) {
				// No batch could ever start a check, so stop instead of rescheduling an empty batch forever.
				if ( ! empty( $state['pending_commit'] ) ) {
					// The previous audit was never replaced: restore it and report the problem.
					$this->abort_pending( $state, $lock, $scan_id, self::time_limit_message( $limit ) . ' ' . __( 'No scan was started and your existing results were kept.', 'urlsniff' ) );
					return;
				}
				$this->interrupt( $state, self::time_limit_message( $limit ) );
				$this->finish_batch( $state, $lock, $scan_id, false, false );
				return;
			}
			if ( ! empty( $state['pending_commit'] ) && ! self::dom_available() ) {
				// Without the PHP DOM extension no post could be read, so the replacement could only erase the previous
				// audit. Nothing has been replaced yet: restore the previous audit and explain what to enable.
				$this->abort_pending( $state, $lock, $scan_id, self::dom_message() . ' ' . __( 'No scan was started and your existing results were kept.', 'urlsniff' ) );
				return;
			}
			if ( ! empty( $state['pending_commit'] ) && ! empty( $state['previous']['scan_id'] ) ) {
				// Startup may already have used most of this request's time. With less than one check's worth of budget
				// left no useful work can happen, so the previous audit must not be replaced by an empty scan.
				$remaining = self::batch_time_budget();
				if ( $remaining < self::MIN_CHECK_TIME ) {
					$this->abort_pending( $state, $lock, $scan_id, self::budget_message( $remaining ) . ' ' . __( 'No scan was started and your existing results were kept.', 'urlsniff' ) );
					return;
				}
			}
			$deadline = $started + $budget;
			// Schedule the continuation before any network work. If this worker is killed, the continuation runs after
			// the lock expires and resumes from the last checkpoint saved below.
			$watchdog = $this->schedule_batch( $scan_id, (int) ceil( $budget ) + self::LOCK_GRACE + 15 );
			if ( is_wp_error( $watchdog ) ) {
				if ( ! empty( $state['pending_commit'] ) ) {
					$this->abort_pending( $state, $lock, $scan_id, $watchdog->get_error_message() . ' ' . __( 'The new scan was not started and your previous results were kept.', 'urlsniff' ) );
					return;
				}
				$this->interrupt( $state, $watchdog->get_error_message() );
				$this->finish_batch( $state, $lock, $scan_id, false, false );
				return;
			}
			if ( ! empty( $state['pending_commit'] ) ) {
				// The worker is ready: only now is the previous audit replaced.
				$committed = $this->commit_pending( $state, $lock );
				if ( is_wp_error( $committed ) ) {
					$this->abort_pending( $state, $lock, $scan_id, $committed->get_error_message() );
					return;
				}
				self::flush_state_cache();
				$state = get_option( self::STATE_OPTION, array() );
				if ( ! empty( $state['pending_commit'] ) || ! is_array( $state ) ) {
					return;
				}
			}
			$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
			// Keep each cron request bounded even when the user selects a larger batch.
			$batch_size          = min( 5, max( 1, absint( $settings['batch_size'] ) ) );
			$settings['timeout'] = min( 8, max( 3, absint( $settings['timeout'] ) ) );
			// The operating system resolver cannot be time-limited, so background batches never use it.
			$settings['native_dns'] = false;
			$post_types             = array_map( 'sanitize_key', $state['post_types'] ?? array( 'post', 'page' ) );
			$requests               = 0;
			$work_units             = 0;
			$progressed             = false;
			$continue_soon          = false;
			$started_check          = false;
			$advanced_items         = false;
			$done_at_start          = absint( $state['done'] ?? 0 );
			while ( $requests < $batch_size && $work_units < ( $batch_size * 25 ) ) {
				if ( empty( $state['current_post'] ) ) {
					$post_id = $this->get_next_post_id( absint( $state['cursor'] ), $post_types );
					if ( is_wp_error( $post_id ) ) {
						$this->interrupt( $state, __( 'The next content item could not be loaded. Start a new scan to continue.', 'urlsniff' ) );
						break;
					}
					if ( ! $post_id ) {
						$state['active']   = false;
						$state['status']   = 'completed';
						$state['finished'] = time();
						break;
					}
					++$work_units;
					$post  = get_post( $post_id );
					$base  = self::reference_base( $post );
					$items = $post ? self::extract_links( $post->post_content, $base ) : array();
					if ( is_wp_error( $items ) ) {
						// The current post stays unprocessed and every result saved so far is kept.
						$this->interrupt( $state, self::dom_message() . ' ' . __( 'The scan was interrupted; results saved so far were kept. Start a new scan after the extension is enabled.', 'urlsniff' ) );
						break;
					}
					$state['current_post'] = absint( $post_id );
					$state['items']        = $items;
					$state['item_cursor']  = 0;
					$state['attempt']      = 0;
					// Saved with every result of this post, so a later edit can confirm the post address is unchanged.
					$state['base'] = $base;
					$progressed    = true;
				}
				if ( $state['item_cursor'] >= count( $state['items'] ) ) {
					$state['cursor']       = absint( $state['current_post'] );
					$state['current_post'] = 0;
					$state['items']        = array();
					$state['item_cursor']  = 0;
					$state['attempt']      = 0;
					unset( $state['base'] );
					++$state['done'];
					$progressed = true;
					continue;
				}
				$item = $state['items'][ $state['item_cursor'] ];
				++$work_units;
				if ( self::should_ignore( $item['url'], $state['current_post'], $settings ) || ( 'image' === $item['type'] && empty( $settings['check_images'] ) ) || ( ! self::is_internal( $item['url'] ) && empty( $settings['check_external'] ) ) ) {
					++$state['item_cursor'];
					$state['attempt'] = 0;
					$progressed       = true;
					$advanced_items   = true;
					continue;
				}
				$attempt = absint( $state['attempt'] ?? 0 );
				if ( $attempt >= self::MAX_ITEM_ATTEMPTS ) {
					// Earlier runs started this URL but never finished it (time limit or a killed worker).
					$result = array(
						'code'      => 0,
						'final_url' => $item['url'],
						'status'    => 'error',
						'error'     => __( 'UrlSniff could not finish checking this URL within its time limit.', 'urlsniff' ),
					);
				} else {
					if ( $deadline - microtime( true ) < self::MIN_CHECK_TIME ) {
						$continue_soon = true;
						break;
					}
					// Checkpoint: if this worker dies during the check, the next run retries this same URL.
					$started_check          = true;
					$state['attempt']       = $attempt + 1;
					$state['status']        = 'scanning';
					$state['last_activity'] = time();
					if ( ! $this->write_state( $state, $lock ) ) {
						// The scan lock was taken over by a newer request: stop without writing anything else.
						return;
					}
					$settings['deadline'] = $deadline;
					$result               = Url_Checker::check( $item['url'], $settings, self::is_internal( $item['url'] ) );
					if ( ! empty( $result['deferred'] ) && $state['attempt'] < self::MAX_ITEM_ATTEMPTS ) {
						// Out of time before the check could finish: retry this URL in the next batch.
						$continue_soon = true;
						break;
					}
				}
				unset( $result['deferred'] );
				// Items queued by UrlSniff 1.1.1 (before an update during a scan) have no base: they were resolved
				// against the home URL and are saved as legacy results.
				$item['url_resolution'] = isset( $state['base'] ) ? Database::URL_RESOLUTION : 0;
				$item['base']           = isset( $state['base'] ) ? (string) $state['base'] : '';
				$item['scan_id']        = $scan_id;
				$saved                  = Database::save_result( $state['current_post'], $item, $result, $lock );
				if ( is_wp_error( $saved ) && 'urlsniff_scan_ownership_lost' === $saved->get_error_code() ) {
					return;
				}
				if ( is_wp_error( $saved ) ) {
					$this->interrupt( $state, __( 'A result could not be saved. The scan stopped to avoid losing data.', 'urlsniff' ) );
					break;
				}
				++$state['item_cursor'];
				$state['attempt']       = 0;
				$state['last_activity'] = time();
				$progressed             = true;
				$advanced_items         = true;
				++$requests;
				if ( ! $this->write_state( $state, $lock ) ) {
					return;
				}
			}
			if ( ! empty( $state['active'] ) && get_option( self::DEACTIVATION_OPTION ) ) {
				$this->interrupt( $state, __( 'The plugin was deactivated before this scan finished.', 'urlsniff' ) );
				delete_option( self::DEACTIVATION_OPTION );
			}
			if ( ! empty( $state['active'] ) ) {
				// A batch that neither started a check, moved past a URL (checked, skipped or recorded as an error) nor
				// finished a post made no progress (merely loading the next post does not count, since no URL was
				// processed). Slow startup can leave every batch without time to work, so a few in a row stop the scan
				// instead of rescheduling forever.
				$state['idle_batches'] = ( $started_check || $advanced_items || absint( $state['done'] ?? 0 ) > $done_at_start ) ? 0 : absint( $state['idle_batches'] ?? 0 ) + 1;
				if ( $state['idle_batches'] >= self::MAX_IDLE_BATCHES ) {
					$this->interrupt(
						$state,
						sprintf(
							/* translators: 1: number of batches, 2: PHP max_execution_time in seconds (0 means unlimited), 3: minimum seconds UrlSniff needs. */
							__( 'The scan stopped because %1$d background batches in a row had no time left to check any URL. This usually means PHP\'s max_execution_time (%2$d seconds; 0 means unlimited) is too short for this server\'s WordPress startup time. Ask your host to raise it to at least %3$d seconds (30 or more is recommended), then start a new scan. Results saved so far were kept.', 'urlsniff' ),
							self::MAX_IDLE_BATCHES,
							$limit,
							self::MIN_WORKER_TIME
						)
					);
					unset( $state['idle_batches'] );
				}
			}
			$this->finish_batch( $state, $lock, $scan_id, $continue_soon, $progressed );
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * End a batch: replace the watchdog with the real continuation, record history for a finished scan and save the
	 * state. Nothing is scheduled or written once the scan lock has been taken over by a newer request.
	 *
	 * @param array  $state Scan state, updated in place.
	 * @param string $lock Lock value held by this batch.
	 * @param string $scan_id Scan identifier.
	 * @param bool   $continue_soon Whether to continue after one second instead of five.
	 * @param bool   $progressed Whether this batch made progress.
	 * @return void
	 */
	private function finish_batch( &$state, $lock, $scan_id, $continue_soon, $progressed ) {
		if ( ! Database::lock_held( $lock ) ) {
			return;
		}
		wp_clear_scheduled_hook( self::BATCH_HOOK, array( $scan_id ) );
		if ( ! empty( $state['active'] ) ) {
			$scheduled = $this->schedule_batch( $scan_id, $continue_soon ? 1 : 5 );
			if ( is_wp_error( $scheduled ) ) {
				$this->interrupt( $state, $scheduled->get_error_message() );
			} else {
				$state['status'] = 'scanning';
				if ( $progressed ) {
					$state['last_activity'] = time();
				}
			}
		}
		if ( empty( $state['active'] ) && in_array( $state['status'] ?? '', array( 'completed', 'interrupted' ), true ) ) {
			$this->record_history( $state );
		}
		$this->write_state( $state, $lock );
	}

	/**
	 * Mark a scan state interrupted with a reason.
	 *
	 * @param array  $state Scan state, updated in place.
	 * @param string $message Reason shown to the administrator.
	 * @return void
	 */
	private function interrupt( &$state, $message ) {
		$state['active']   = false;
		$state['status']   = 'interrupted';
		$state['finished'] = time();
		$state['error']    = $message;
	}

	/**
	 * Elapsed-time budget for one background batch, in seconds.
	 *
	 * Bounded by the filterable default and by PHP's max_execution_time, minus the time this request has already
	 * used and a safety margin, so the batch always has time left to save its checkpoint and reschedule.
	 *
	 * @return float
	 */
	public static function batch_time_budget() {
		/**
		 * Filters the elapsed-time budget (seconds) for one background scan batch.
		 *
		 * @param float $budget Budget in seconds.
		 */
		$budget = (float) apply_filters( 'urlsniff_batch_time_budget', (float) self::BATCH_TIME_BUDGET );
		$limit  = (int) ini_get( 'max_execution_time' );
		if ( $limit > 0 ) {
			$request_start = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : microtime( true );
			$budget        = min( $budget, $limit - ( microtime( true ) - $request_start ) - self::TIME_SAFETY_MARGIN );
		}
		return max( 0.0, min( 120.0, $budget ) );
	}

	/**
	 * PHP's max_execution_time when it is too short for a background batch to check any URL.
	 *
	 * @return int Seconds, or 0 when the limit is unlimited or long enough.
	 */
	public static function short_time_limit() {
		$limit = (int) ini_get( 'max_execution_time' );
		return $limit > 0 && $limit < self::MIN_WORKER_TIME ? $limit : 0;
	}

	/**
	 * Administrator-facing text for a worker that started with too little execution time left.
	 *
	 * @param float $remaining Seconds of budget left when the worker started.
	 * @return string
	 */
	public static function budget_message( $remaining ) {
		$limit = (int) ini_get( 'max_execution_time' );
		if ( $limit > 0 ) {
			/* translators: 1: seconds of execution time left, 2: PHP max_execution_time in seconds, 3: minimum seconds UrlSniff needs for one check. */
			return sprintf( __( 'Only %1$s seconds were left of PHP\'s max_execution_time (%2$d seconds) when the background worker started, which is less than the %3$s seconds UrlSniff needs to check one URL. Ask your host to raise max_execution_time to 30 seconds or more (or reduce what WordPress loads on cron requests), then start a new scan.', 'urlsniff' ), number_format_i18n( max( 0, $remaining ), 1 ), $limit, number_format_i18n( self::MIN_CHECK_TIME, 0 ) );
		}
		/* translators: %s: minimum seconds UrlSniff needs for one check. */
		return sprintf( __( 'The background worker was given less than the %s seconds UrlSniff needs to check one URL. Check any filter that shortens the batch time budget, then start a new scan.', 'urlsniff' ), number_format_i18n( self::MIN_CHECK_TIME, 0 ) );
	}

	/**
	 * Administrator-facing text for an execution time limit that is too short.
	 *
	 * @param int $limit PHP max_execution_time in seconds.
	 * @return string
	 */
	public static function time_limit_message( $limit ) {
		/* translators: 1: PHP max_execution_time in seconds, 2: minimum seconds UrlSniff needs. */
		return sprintf( __( 'PHP\'s max_execution_time (%1$d seconds) is too short for UrlSniff\'s background checks, which need at least %2$d seconds. Ask your host to raise it, then start a new scan.', 'urlsniff' ), (int) $limit, self::MIN_WORKER_TIME );
	}

	/**
	 * Find the next eligible content item after the scan cursor.
	 *
	 * @param int   $cursor Last processed post identifier.
	 * @param array $post_types Public post types included in the scan.
	 * @return int|\WP_Error
	 */
	private function get_next_post_id( $cursor, $post_types ) {
		global $wpdb;
		$after_cursor = static function ( $where ) use ( $wpdb, $cursor ) {
			return $where . $wpdb->prepare( ' AND %i.ID > %d', $wpdb->posts, $cursor );
		};
		add_filter( 'posts_where', $after_cursor );
		try {
			$query = new \WP_Query(
				array(
					'post_type'              => $post_types,
					'post_status'            => array( 'publish', 'private' ),
					'posts_per_page'         => 1,
					'orderby'                => 'ID',
					'order'                  => 'ASC',
					'fields'                 => 'ids',
					'no_found_rows'          => true,
					'cache_results'          => false,
					'update_post_meta_cache' => false,
					'update_post_term_cache' => false,
				)
			);
		} finally {
			remove_filter( 'posts_where', $after_cursor );
		}
		if ( '' !== $wpdb->last_error ) {
			return new \WP_Error( 'urlsniff_next_post_failed', __( 'The next content item could not be loaded.', 'urlsniff' ) );
		}
		return empty( $query->posts ) ? 0 : absint( $query->posts[0] );
	}

	/**
	 * Whether the PHP DOM extension needed to read content is available.
	 *
	 * @return bool
	 */
	public static function dom_available() {
		$available = class_exists( '\DOMDocument' ) && class_exists( '\DOMXPath' ) && function_exists( 'libxml_use_internal_errors' );
		/**
		 * Filters whether the PHP DOM extension is available. It can only report DOM as unavailable (used by the
		 * automated tests); it cannot make UrlSniff use DOM when the extension is missing.
		 *
		 * @param bool $available Whether DOM is available.
		 */
		return $available && (bool) apply_filters( 'urlsniff_dom_available', true );
	}

	/**
	 * Buyer-facing text for a missing PHP DOM extension. The user guide and readme use the same wording.
	 *
	 * @return string
	 */
	public static function dom_message() {
		return __( 'UrlSniff needs the PHP DOM extension (ext-dom, usually provided by the php-xml package) to read links and images from your content. Ask your host to enable it.', 'urlsniff' );
	}

	/**
	 * Base URL against which relative references in a post are resolved: the post's permalink.
	 *
	 * @param \WP_Post|int|null $post Post.
	 * @return string
	 */
	public static function reference_base( $post ) {
		$permalink = $post ? get_permalink( $post ) : false;
		return is_string( $permalink ) && preg_match( '#^https?://#i', $permalink ) ? $permalink : home_url( '/' );
	}

	/**
	 * Whether an attribute value is a reference UrlSniff checks (and therefore may edit).
	 *
	 * @param string $reference Raw href or src value.
	 * @return bool
	 */
	public static function is_checkable_reference( $reference ) {
		$reference = trim( (string) $reference );
		return '' !== $reference && 0 !== strpos( $reference, '#' ) && ! preg_match( '/^(?:mailto|tel|javascript|data):/i', $reference );
	}

	/**
	 * Whether a reference resolves the same way whatever the post's address: an absolute URL, a scheme-relative
	 * URL ("//host/path") or a root-relative path ("/path"). Path-relative and query-only references do not.
	 *
	 * @param string $reference Raw href or src value.
	 * @return bool
	 */
	public static function is_base_independent_reference( $reference ) {
		$reference = trim( (string) $reference );
		return 1 === preg_match( '#^(?:[a-z][a-z0-9+.\-]*:|/)#i', $reference );
	}

	/**
	 * Extract unique HTTP links and images from post content.
	 *
	 * @param string $content Post HTML content.
	 * @param string $base Base URL for relative references (the post's permalink). Defaults to the site home URL.
	 * @return array|\WP_Error Error when the PHP DOM extension is unavailable.
	 */
	public static function extract_links( $content, $base = '' ) {
		$links = array();
		if ( ! self::dom_available() ) {
			return new \WP_Error( 'urlsniff_dom_missing', self::dom_message() );
		}
		$base     = '' !== (string) $base ? (string) $base : home_url( '/' );
		$previous = libxml_use_internal_errors( true );
		$dom      = new \DOMDocument();
		$dom->loadHTML( '<?xml encoding="utf-8" ?><div>' . $content . '</div>', LIBXML_NONET | LIBXML_HTML_NODEFDTD | LIBXML_HTML_NOIMPLIED );
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );
		$xpath = new \DOMXPath( $dom );
		foreach ( $xpath->query( '//a[@href] | //img[@src]' ) as $node ) {
			$is_image  = 1 === $xpath->query( 'self::img', $node )->length;
			$attribute = $is_image ? 'src' : 'href';
			$raw       = trim( $node->getAttribute( $attribute ) );
			if ( ! self::is_checkable_reference( $raw ) ) {
				continue;
			}
			$url = self::resolve_url( $raw, $base );
			if ( ! $url ) {
				continue;
			}
			$type          = $is_image ? 'image' : 'link';
			$key           = $type . '|' . $url;
			$links[ $key ] = array(
				'url'      => $url,
				'text'     => $is_image ? sanitize_text_field( $node->getAttribute( 'alt' ) ) : sanitize_text_field( trim( (string) $xpath->evaluate( 'string(.)', $node ) ) ),
				'type'     => $type,
				'nofollow' => $node->hasAttribute( 'rel' ) && false !== stripos( $node->getAttribute( 'rel' ), 'nofollow' ),
			);
		}
		return array_values( $links );
	}

	/**
	 * Resolve a URL against the configured site URL.
	 *
	 * This is the resolution used by UrlSniff 1.1.1 and earlier for every reference. It is kept for absolute URLs
	 * from settings and to match result rows saved by those versions; content references use resolve_url().
	 *
	 * @param string $url Relative or absolute URL.
	 * @return string
	 */
	public static function absolute_url( $url ) {
		if ( ! preg_match( '#^https?://#i', $url ) ) {
			$url = \WP_Http::make_absolute_url( $url, home_url( '/' ) );
		}
		return esc_url_raw( $url, array( 'http', 'https' ) );
	}

	/**
	 * Resolve a reference against a base URL as a browser does (RFC 3986, section 5.2).
	 *
	 * Handles absolute, protocol-relative, root-relative, path-relative (including ./ and ../) and query-only
	 * references. The fragment is kept, as before.
	 *
	 * @param string $reference Raw href or src value.
	 * @param string $base Absolute base URL, normally the post's permalink.
	 * @return string Absolute HTTP(S) URL, or an empty string when it cannot be resolved.
	 */
	public static function resolve_url( $reference, $base ) {
		$reference = trim( (string) $reference );
		if ( preg_match( '#^[a-z][a-z0-9+.\-]*:#i', $reference ) ) {
			return esc_url_raw( $reference, array( 'http', 'https' ) );
		}
		$base_parts = wp_parse_url( (string) $base );
		if ( ! is_array( $base_parts ) || empty( $base_parts['scheme'] ) || empty( $base_parts['host'] ) ) {
			return '';
		}
		$scheme = strtolower( $base_parts['scheme'] );
		if ( 0 === strpos( $reference, '//' ) ) {
			return esc_url_raw( $scheme . ':' . $reference, array( 'http', 'https' ) );
		}
		$authority = $base_parts['host'] . ( isset( $base_parts['port'] ) ? ':' . $base_parts['port'] : '' );
		$path      = $reference;
		$query     = null;
		$fragment  = null;
		$position  = strpos( $path, '#' );
		if ( false !== $position ) {
			$fragment = substr( $path, $position + 1 );
			$path     = substr( $path, 0, $position );
		}
		$position = strpos( $path, '?' );
		if ( false !== $position ) {
			$query = substr( $path, $position + 1 );
			$path  = substr( $path, 0, $position );
		}
		$base_path = isset( $base_parts['path'] ) && '' !== $base_parts['path'] ? $base_parts['path'] : '/';
		if ( '' === $path ) {
			$path = $base_path;
			if ( null === $query && isset( $base_parts['query'] ) ) {
				$query = $base_parts['query'];
			}
		} elseif ( '/' === $path[0] ) {
			$path = self::remove_dot_segments( $path );
		} else {
			$path = self::remove_dot_segments( substr( $base_path, 0, strrpos( $base_path, '/' ) + 1 ) . $path );
		}
		$url = $scheme . '://' . $authority . $path . ( null !== $query ? '?' . $query : '' ) . ( null !== $fragment ? '#' . $fragment : '' );
		return esc_url_raw( $url, array( 'http', 'https' ) );
	}

	/**
	 * Remove "." and ".." segments from an absolute path (RFC 3986, section 5.2.4).
	 *
	 * @param string $path Path beginning with "/".
	 * @return string
	 */
	private static function remove_dot_segments( $path ) {
		$segments = explode( '/', $path );
		$last     = count( $segments ) - 1;
		$output   = array();
		foreach ( $segments as $index => $segment ) {
			if ( 0 === $index ) {
				continue;
			}
			if ( '.' === $segment || '..' === $segment ) {
				if ( '..' === $segment ) {
					array_pop( $output );
				}
				if ( $index === $last ) {
					$output[] = '';
				}
				continue;
			}
			$output[] = $segment;
		}
		return '/' . implode( '/', $output );
	}

	/**
	 * Determine whether a URL shares the configured site origin.
	 *
	 * @param string $url URL to compare.
	 * @return bool
	 */
	public static function is_internal( $url ) {
		$home   = wp_parse_url( home_url( '/' ) );
		$target = wp_parse_url( $url );
		if ( empty( $home['host'] ) || empty( $target['host'] ) ) {
			return false;
		}
		$home_port   = isset( $home['port'] ) ? (int) $home['port'] : ( 'https' === strtolower( $home['scheme'] ?? '' ) ? 443 : 80 );
		$target_port = isset( $target['port'] ) ? (int) $target['port'] : ( 'https' === strtolower( $target['scheme'] ?? '' ) ? 443 : 80 );
		return strtolower( $home['scheme'] ?? '' ) === strtolower( $target['scheme'] ?? '' ) && strtolower( rtrim( $home['host'], '.' ) ) === strtolower( rtrim( $target['host'], '.' ) ) && $home_port === $target_port;
	}

	/**
	 * Check whether a URL or post is covered by an ignore setting.
	 *
	 * @param string     $url URL to check.
	 * @param int        $post_id WordPress post identifier.
	 * @param array|null $settings Optional settings snapshot.
	 * @return bool
	 */
	public static function should_ignore( $url, $post_id, $settings = null ) {
		if ( null === $settings ) {
			$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		}
		$target = wp_parse_url( $url );
		if ( ! is_array( $target ) || empty( $target['host'] ) ) {
			return false;
		}
		$host = strtolower( rtrim( $target['host'], '.' ) );
		foreach ( (array) ( $settings['ignore_urls'] ?? array() ) as $ignored_url ) {
			if ( is_string( $ignored_url ) && self::absolute_url( $ignored_url ) === $url ) {
				return true;
			}
		}
		foreach ( (array) ( $settings['ignore_domains'] ?? array() ) as $domain ) {
			if ( ! is_string( $domain ) ) {
				continue;
			}
			$domain = strtolower( trim( ltrim( $domain, '.' ), '.' ) );
			if ( '' !== $domain && ( $host === $domain || substr( $host, -strlen( '.' . $domain ) ) === '.' . $domain ) ) {
				return true;
			}
		}
		foreach ( (array) ( $settings['ignore_paths'] ?? array() ) as $prefix ) {
			if ( ! is_string( $prefix ) ) {
				continue;
			}
			$prefix = esc_url_raw( $prefix, array( 'http', 'https' ) );
			if ( '' !== $prefix && 0 === strpos( $url, $prefix ) ) {
				return true;
			}
		}
		$ignored_posts = array_map( 'absint', (array) ( $settings['ignore_post_ids'] ?? array() ) );
		return in_array( absint( $post_id ), $ignored_posts, true );
	}

	/**
	 * Recheck and persist one result row.
	 *
	 * @param object $row Saved result row.
	 * @return array|\WP_Error
	 */
	public function recheck( $row ) {
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$result   = Url_Checker::check( $row->url, $settings, self::is_internal( $row->url ) );
		$saved    = Database::save_result(
			$row->post_id,
			array(
				'url'            => $row->url,
				'text'           => $row->link_text,
				'type'           => $row->link_type,
				'url_resolution' => absint( $row->url_resolution ?? 0 ),
				'base'           => (string) ( $row->base_url ?? '' ),
				'scan_id'        => (string) ( $row->scan_id ?? '' ),
			),
			$result
		);
		if ( is_wp_error( $saved ) ) {
			return new \WP_Error( 'urlsniff_recheck_save_failed', __( 'The URL was checked, but its result could not be saved.', 'urlsniff' ) );
		}
		return $result;
	}

	/**
	 * Whether a stored scan state needs its timeout or its history summary written.
	 *
	 * @param mixed $state Stored scan state.
	 * @return bool
	 */
	private function needs_reconciliation( $state ) {
		if ( ! is_array( $state ) ) {
			return false;
		}
		if ( ! empty( $state['active'] ) ) {
			return time() - absint( $state['last_activity'] ?? $state['started'] ?? 0 ) > self::LOCK_TTL;
		}
		return in_array( $state['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $state['history_recorded'] );
	}

	/**
	 * Persist an overdue timeout or missing history summary, for callers that do not hold the scan lock.
	 *
	 * The state read here is only a hint. Ownership of the scan lock is taken before anything is written and the state
	 * is read again under it, so a request that was paused after reading an old state (for example while a new scan
	 * started) finds the newer state and changes nothing. When the lock is busy the work is skipped; whoever holds it
	 * reconciles, and the next request retries.
	 *
	 * @return void
	 */
	public function reconcile() {
		$state = get_option( self::STATE_OPTION, array() );
		if ( ! $this->needs_reconciliation( $state ) ) {
			return;
		}
		/**
		 * Fires after an unlocked progress request has read the scan state and before it reconciles it.
		 * Present so the automated tests can pause a request at this exact point.
		 *
		 * @param array $state Scan state as first read.
		 */
		do_action( 'urlsniff_progress_state_read', $state );
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return;
		}
		try {
			$this->reconcile_locked( $lock );
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * Mark an overdue scan interrupted and record the history summary of a finished scan. Caller holds the scan lock.
	 *
	 * The state is read again from the database here, never taken from an earlier read. Every write is conditional on
	 * the lock still being held, and the summary counts only the scan being summarised.
	 *
	 * @param string $lock Scan lock value held by the caller.
	 * @return void
	 */
	private function reconcile_locked( $lock ) {
		self::flush_state_cache();
		$state = get_option( self::STATE_OPTION, array() );
		if ( ! $this->needs_reconciliation( $state ) ) {
			return;
		}
		if ( ! empty( $state['active'] ) && ! empty( $state['pending_commit'] ) ) {
			// The replacement never started, so the previous audit is still the current one.
			wp_clear_scheduled_hook( self::BATCH_HOOK, array( (string) ( $state['scan_id'] ?? '' ) ) );
			$state = self::restored_previous( $state, __( 'The new scan did not start in time, so your previous results were kept. Start a new scan to try again.', 'urlsniff' ) );
		} elseif ( ! empty( $state['active'] ) ) {
			$state['active']   = false;
			$state['status']   = 'interrupted';
			$state['finished'] = time();
			$state['error']    = __( 'No scan activity was recorded recently. Start a new scan to continue.', 'urlsniff' );
		}
		$this->record_history( $state );
		$this->write_state( $state, $lock );
	}

	/**
	 * Return normalized progress for the current scan. Reading progress never writes anything: an overdue active scan is
	 * reported as interrupted here, and reconcile() persists that under the scan lock.
	 *
	 * @return array
	 */
	public function get_progress() {
		$state = get_option( self::STATE_OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		if ( ! empty( $state['active'] ) && $this->needs_reconciliation( $state ) ) {
			if ( ! empty( $state['pending_commit'] ) ) {
				$state = self::restored_previous( $state, __( 'The new scan did not start in time, so your previous results were kept. Start a new scan to try again.', 'urlsniff' ) );
			} else {
				$state['active']   = false;
				$state['status']   = 'interrupted';
				$state['finished'] = time();
				$state['error']    = __( 'No scan activity was recorded recently. Start a new scan to continue.', 'urlsniff' );
			}
		}
		$total = absint( $state['total'] ?? 0 );
		$done  = min( $total, absint( $state['done'] ?? 0 ) );
		return array(
			'scan_id'        => sanitize_text_field( $state['scan_id'] ?? '' ),
			'active'         => ! empty( $state['active'] ),
			'status'         => sanitize_key( $state['status'] ?? 'ready' ),
			'total'          => $total,
			'done'           => $done,
			'percent'        => $total > 0 ? min( 100, (int) floor( 100 * $done / $total ) ) : null,
			'started'        => absint( $state['started'] ?? 0 ),
			'finished'       => absint( $state['finished'] ?? 0 ),
			'error'          => sanitize_text_field( $state['error'] ?? '' ),
			'history_error'  => sanitize_text_field( $state['history_error'] ?? '' ),
			// Why the most recent replacement scan could not start (the previous audit is shown meanwhile).
			'replace_error'  => sanitize_text_field( $state['replacement_error'] ?? '' ),
			// A replacement scan is staged but has not committed: the previous audit still owns the current results.
			'pending_commit' => ! empty( $state['active'] ) && ! empty( $state['pending_commit'] ),
		);

	}

	/**
	 * Persist scan history once for a terminal scan state.
	 *
	 * @param array $state Scan state to record.
	 * @return bool
	 */
	private function record_history( &$state ) {
		if ( ! empty( $state['history_recorded'] ) ) {
			return true;
		}
		// Every caller summarises the stored scan state, which owns the results table, so unlabeled legacy rows count.
		$saved = Database::save_scan_history( $state, true );
		if ( is_wp_error( $saved ) ) {
			$state['history_error'] = $saved->get_error_message();
			return false;
		}
		$state['history_recorded'] = true;
		unset( $state['history_error'] );
		return true;
	}

	/**
	 * Mark an active scan interrupted.
	 *
	 * @param array|null $state Optional state to update in place.
	 * @return void
	 */
	private function mark_active_scan_interrupted( &$state = null ) {
		if ( null === $state ) {
			$state = get_option( self::STATE_OPTION, array() );
		}
		if ( empty( $state['active'] ) ) {
			return;
		}
		if ( ! empty( $state['pending_commit'] ) ) {
			$state = self::restored_previous( $state, __( 'The plugin was deactivated before the new scan started, so your previous results were kept.', 'urlsniff' ) );
			$this->record_history( $state );
			update_option( self::STATE_OPTION, $state, false );
			return;
		}
		$state['active']   = false;
		$state['status']   = 'interrupted';
		$state['finished'] = time();
		$state['error']    = __( 'The plugin was deactivated before this scan finished.', 'urlsniff' );
		$this->record_history( $state );
		update_option( self::STATE_OPTION, $state, false );
	}

	/**
	 * Recover a scan interrupted during plugin deactivation.
	 *
	 * @return void
	 */
	private function recover_deactivation() {
		if ( ! get_option( self::DEACTIVATION_OPTION ) ) {
			return;
		}
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return;
		}
		try {
			$this->mark_active_scan_interrupted();
			delete_option( self::DEACTIVATION_OPTION );
			wp_unschedule_hook( 'urlsniff_process_batch' );
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * Schedule the next single scan batch.
	 *
	 * @param string $scan_id Active scan identifier.
	 * @param int    $delay Delay in seconds.
	 * @return true|\WP_Error
	 */
	private function schedule_batch( $scan_id, $delay ) {
		$args      = array( $scan_id );
		$scheduled = wp_schedule_single_event( time() + absint( $delay ), self::BATCH_HOOK, $args, true );
		if ( is_wp_error( $scheduled ) ) {
			if ( 'duplicate_event' === $scheduled->get_error_code() && wp_next_scheduled( self::BATCH_HOOK, $args ) ) {
				return true;
			}
			return new \WP_Error( 'urlsniff_batch_schedule_failed', $scheduled->get_error_message() );
		}
		if ( false === $scheduled && ! wp_next_scheduled( self::BATCH_HOOK, $args ) ) {
			return new \WP_Error( 'urlsniff_batch_schedule_failed', __( 'The scan batch could not be scheduled. Check that WordPress cron is available.', 'urlsniff' ) );
		}
		return true;
	}

	/**
	 * Acquire the scan lock or return a busy error.
	 *
	 * The lock value is "token|acquired|ttl"; values written by earlier versions ("token|acquired") use LOCK_TTL.
	 *
	 * The lock row is created with one INSERT IGNORE, so exactly one request can create it. add_option() is not used:
	 * it falls back to INSERT ... ON DUPLICATE KEY UPDATE and skips its existence check while the "option does not
	 * exist" cache entry is stale, which lets a second request silently replace a lock that is held. The current lock
	 * is read from the database, never from the option cache.
	 *
	 * @param int $ttl Seconds after which another request may take over this lock.
	 * @return string|\WP_Error
	 */
	private function acquire_lock( $ttl = self::LOCK_TTL ) {
		global $wpdb;
		$ttl = max( 1, min( self::LOCK_TTL, absint( $ttl ) ) );
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$lock     = wp_generate_uuid4() . '|' . time() . '|' . $ttl;
			$inserted = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (option_name,option_value,autoload) VALUES (%s,%s,%s)', $wpdb->options, self::LOCK_OPTION, $lock, 'no' ) );
			self::forget_lock_cache();
			if ( 1 === (int) $inserted ) {
				return $lock;
			}
			$current = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name=%s', $wpdb->options, self::LOCK_OPTION ) );
			if ( ! is_string( $current ) ) {
				// The lock was released between the two statements (or the insert failed): try once more.
				continue;
			}
			$parts    = explode( '|', $current );
			$held_ttl = 3 === count( $parts ) ? max( 1, absint( $parts[2] ) ) : self::LOCK_TTL;
			if ( ! in_array( count( $parts ), array( 2, 3 ), true ) || time() - absint( $parts[1] ) <= $held_ttl ) {
				return new \WP_Error( 'urlsniff_scan_busy', __( 'A scan is already being updated. Please try again shortly.', 'urlsniff' ) );
			}
			// The lease expired: remove exactly that value, then try again. If another request took it over first,
			// the value no longer matches and nothing is deleted.
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name=%s AND option_value=%s', $wpdb->options, self::LOCK_OPTION, $current ) );
			self::forget_lock_cache();
		}
		return new \WP_Error( 'urlsniff_scan_busy', __( 'A scan is already being updated. Please try again shortly.', 'urlsniff' ) );
	}

	/**
	 * Drop cached copies of the scan lock, including a cached "option does not exist" marker.
	 *
	 * @return void
	 */
	private static function forget_lock_cache() {
		wp_cache_delete( self::LOCK_OPTION, 'options' );
		$notoptions = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $notoptions ) && isset( $notoptions[ self::LOCK_OPTION ] ) ) {
			unset( $notoptions[ self::LOCK_OPTION ] );
			wp_cache_set( 'notoptions', $notoptions, 'options' );
		}
	}

	/**
	 * Release the scan lock if it is still owned by this request.
	 *
	 * @param string $lock Lock token.
	 * @return void
	 */
	private function release_lock( $lock ) {
		global $wpdb;
		// Matched by token, so a lock this request no longer holds (taken over after expiry) is never released.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name=%s AND option_value LIKE %s", self::LOCK_OPTION, $wpdb->esc_like( Database::lock_token( $lock ) ) . '|%' ) );
		self::forget_lock_cache();
	}
}
