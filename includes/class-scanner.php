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
	 * @return void
	 */
	public static function deactivate() {
		update_option( self::DEACTIVATION_OPTION, 1, false );
		wp_unschedule_hook( 'urlsniff_process_batch' );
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
			wp_unschedule_hook( 'urlsniff_process_batch' );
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
			$previous = get_option( self::STATE_OPTION, array() );
			if ( ! empty( $previous['active'] ) ) {
				$this->get_progress();
				$previous = get_option( self::STATE_OPTION, array() );
				if ( ! empty( $previous['active'] ) && ! $replace_active ) {
					return new \WP_Error( 'urlsniff_scan_active', __( 'The scheduled scan was skipped because another scan is still running.', 'urlsniff' ) );
				}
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
			$committed = $this->commit_new_scan( $previous, $scan_id, $total, $post_types );
			if ( is_wp_error( $committed ) ) {
				wp_clear_scheduled_hook( self::BATCH_HOOK, array( $scan_id ) );
				return $committed;
			}
			return $this->get_progress();
		} finally {
			$this->release_lock( $lock );
		}
	}

	/**
	 * Replace the previous audit with a new scan whose first batch is already enqueued. Caller holds the scan lock.
	 *
	 * @param array  $previous Previous scan state.
	 * @param string $scan_id New scan identifier.
	 * @param int    $total Number of content items to scan.
	 * @param array  $post_types Post types included in the scan.
	 * @return true|\WP_Error
	 */
	private function commit_new_scan( $previous, $scan_id, $total, $post_types ) {
		global $wpdb;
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
				$saved = Database::save_scan_history( $previous );
				if ( is_wp_error( $saved ) ) {
					return new \WP_Error( 'urlsniff_history_save_failed', $saved->get_error_message() );
				}
			}
		}
		if ( false === $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) ) ) {
			return new \WP_Error( 'urlsniff_clear_failed', __( 'Previous results could not be cleared. The scan was not started.', 'urlsniff' ) );
		}
		if ( ! empty( $previous['scan_id'] ) && $previous['scan_id'] !== $scan_id ) {
			// Pending batches of the replaced scan would exit on their own; remove them anyway.
			wp_clear_scheduled_hook( self::BATCH_HOOK, array( (string) $previous['scan_id'] ) );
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
		if ( 0 === $total ) {
			$this->record_history( $state );
		}
		update_option( self::STATE_OPTION, $state, false );
		return true;
	}

	/**
	 * Run an operation while no scan is active and the scan lock is held.
	 *
	 * @param callable $operation Operation to run.
	 * @return mixed|\WP_Error
	 */
	public function when_idle( callable $operation ) {
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return $lock;
		}
		try {
			if ( $this->get_progress()['active'] ) {
				return new \WP_Error( 'urlsniff_scan_active', __( 'This action is unavailable while a scan is running.', 'urlsniff' ) );
			}
			return call_user_func( $operation );
		} finally {
			$this->release_lock( $lock );
		}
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
			$deadline = $started + $budget;
			// Schedule the continuation before any network work. If this worker is killed, the continuation runs after
			// the lock expires and resumes from the last checkpoint saved below.
			$watchdog = $this->schedule_batch( $scan_id, (int) ceil( $budget ) + self::LOCK_GRACE + 15 );
			if ( is_wp_error( $watchdog ) ) {
				$this->interrupt( $state, $watchdog->get_error_message() );
				$this->record_history( $state );
				update_option( self::STATE_OPTION, $state, false );
				return;
			}
			$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
			// Keep each cron request bounded even when the user selects a larger batch.
			$batch_size          = min( 5, max( 1, absint( $settings['batch_size'] ) ) );
			$settings['timeout'] = min( 8, max( 3, absint( $settings['timeout'] ) ) );
			$post_types          = array_map( 'sanitize_key', $state['post_types'] ?? array( 'post', 'page' ) );
			$requests            = 0;
			$work_units          = 0;
			$progressed          = false;
			$continue_soon       = false;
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
					$items = $post ? self::extract_links( $post->post_content, self::reference_base( $post ) ) : array();
					if ( is_wp_error( $items ) ) {
						// The current post stays unprocessed and every result saved so far is kept.
						$this->interrupt( $state, self::dom_message() . ' ' . __( 'The scan was interrupted; results saved so far were kept. Start a new scan after the extension is enabled.', 'urlsniff' ) );
						break;
					}
					$state['current_post'] = absint( $post_id );
					$state['items']        = $items;
					$state['item_cursor']  = 0;
					$state['attempt']      = 0;
					$progressed            = true;
				}
				if ( $state['item_cursor'] >= count( $state['items'] ) ) {
					$state['cursor']       = absint( $state['current_post'] );
					$state['current_post'] = 0;
					$state['items']        = array();
					$state['item_cursor']  = 0;
					$state['attempt']      = 0;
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
					$state['attempt']       = $attempt + 1;
					$state['status']        = 'scanning';
					$state['last_activity'] = time();
					update_option( self::STATE_OPTION, $state, false );
					$settings['deadline'] = $deadline;
					$result               = Url_Checker::check( $item['url'], $settings, self::is_internal( $item['url'] ) );
					if ( ! empty( $result['deferred'] ) && $state['attempt'] < self::MAX_ITEM_ATTEMPTS ) {
						// Out of time before the check could finish: retry this URL in the next batch.
						$continue_soon = true;
						break;
					}
				}
				unset( $result['deferred'] );
				if ( ! Database::save_result( $state['current_post'], $item, $result ) ) {
					$this->interrupt( $state, __( 'A result could not be saved. The scan stopped to avoid losing data.', 'urlsniff' ) );
					break;
				}
				++$state['item_cursor'];
				$state['attempt']       = 0;
				$state['last_activity'] = time();
				$progressed             = true;
				++$requests;
				update_option( self::STATE_OPTION, $state, false );
			}
			if ( ! empty( $state['active'] ) && get_option( self::DEACTIVATION_OPTION ) ) {
				$this->mark_active_scan_interrupted( $state );
				delete_option( self::DEACTIVATION_OPTION );
			}
			// Replace the watchdog with the real continuation (or remove it when the scan has ended).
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
			update_option( self::STATE_OPTION, $state, false );
		} finally {
			$this->release_lock( $lock );
		}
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
		if ( ! Database::save_result(
			$row->post_id,
			array(
				'url'            => $row->url,
				'text'           => $row->link_text,
				'type'           => $row->link_type,
				'url_resolution' => absint( $row->url_resolution ?? 0 ),
			),
			$result
		) ) {
			return new \WP_Error( 'urlsniff_recheck_save_failed', __( 'The URL was checked, but its result could not be saved.', 'urlsniff' ) );
		}
		return $result;
	}

	/**
	 * Return normalized progress for the current scan.
	 *
	 * @return array
	 */
	public function get_progress() {
		$state   = get_option( self::STATE_OPTION, array() );
		$changed = false;
		if ( ! empty( $state['active'] ) && time() - absint( $state['last_activity'] ?? $state['started'] ?? 0 ) > self::LOCK_TTL ) {
			$state['active']   = false;
			$state['status']   = 'interrupted';
			$state['finished'] = time();
			$state['error']    = __( 'No scan activity was recorded recently. Start a new scan to continue.', 'urlsniff' );
			$changed           = true;
		}
		if ( empty( $state['active'] ) && in_array( $state['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $state['history_recorded'] ) ) {
			$this->record_history( $state );
			$changed = true;
		}
		if ( $changed ) {
			update_option( self::STATE_OPTION, $state, false );
		}
		$total = absint( $state['total'] ?? 0 );
		$done  = min( $total, absint( $state['done'] ?? 0 ) );
		return array(
			'scan_id'       => sanitize_text_field( $state['scan_id'] ?? '' ),
			'active'        => ! empty( $state['active'] ),
			'status'        => sanitize_key( $state['status'] ?? 'ready' ),
			'total'         => $total,
			'done'          => $done,
			'percent'       => $total > 0 ? min( 100, (int) floor( 100 * $done / $total ) ) : null,
			'started'       => absint( $state['started'] ?? 0 ),
			'finished'      => absint( $state['finished'] ?? 0 ),
			'error'         => sanitize_text_field( $state['error'] ?? '' ),
			'history_error' => sanitize_text_field( $state['history_error'] ?? '' ),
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
		$saved = Database::save_scan_history( $state );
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
	 * @param int $ttl Seconds after which another request may take over this lock.
	 * @return string|\WP_Error
	 */
	private function acquire_lock( $ttl = self::LOCK_TTL ) {
		$ttl = max( 1, min( self::LOCK_TTL, absint( $ttl ) ) );
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$lock = wp_generate_uuid4() . '|' . time() . '|' . $ttl;
			if ( add_option( self::LOCK_OPTION, $lock, '', false ) ) {
				return $lock;
			}
			$current  = get_option( self::LOCK_OPTION, '' );
			$parts    = explode( '|', (string) $current );
			$held_ttl = 3 === count( $parts ) ? max( 1, absint( $parts[2] ) ) : self::LOCK_TTL;
			if ( ! in_array( count( $parts ), array( 2, 3 ), true ) || time() - absint( $parts[1] ) <= $held_ttl ) {
				return new \WP_Error( 'urlsniff_scan_busy', __( 'A scan is already being updated. Please try again shortly.', 'urlsniff' ) );
			}
			global $wpdb;
			$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name=%s AND option_value=%s", self::LOCK_OPTION, maybe_serialize( $current ) ) );
			if ( $deleted ) {
				wp_cache_delete( self::LOCK_OPTION, 'options' );
			}
		}
		return new \WP_Error( 'urlsniff_scan_busy', __( 'A scan is already being updated. Please try again shortly.', 'urlsniff' ) );
	}

	/**
	 * Release the scan lock if it is still owned by this request.
	 *
	 * @param string $lock Lock token.
	 * @return void
	 */
	private function release_lock( $lock ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name=%s AND option_value=%s", self::LOCK_OPTION, maybe_serialize( $lock ) ) );
		wp_cache_delete( self::LOCK_OPTION, 'options' );
	}
}
