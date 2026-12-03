<?php
/** Scheduled, bounded content scanning. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Scanner {
	private static $instance;
	const STATE_OPTION = 'urlsniff_scan_state';
	const LOCK_OPTION = 'urlsniff_scan_lock';
	const DEACTIVATION_OPTION = 'urlsniff_deactivation_requested';
	const LOCK_TTL = 900;
	const SCHEDULE_HOOK = 'urlsniff_scheduled_scan';

	public static function instance() {
		if ( ! self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_filter( 'cron_schedules', array( $this, 'cron_schedules' ) );
		add_action( 'urlsniff_process_batch', array( $this, 'process_batch' ) );
		add_action( self::SCHEDULE_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( 'init', array( $this, 'ensure_automatic_scan' ) );
	}

	public function cron_schedules( $schedules ) {
		$schedules['urlsniff_minute'] = array( 'interval' => 60, 'display' => __( 'Every minute (UrlSniff)', 'urlsniff' ) );
		$schedules['urlsniff_monthly'] = array( 'interval' => 30 * DAY_IN_SECONDS, 'display' => __( 'Every 30 days (UrlSniff)', 'urlsniff' ) );
		return $schedules;
	}

	public static function deactivate() {
		update_option( self::DEACTIVATION_OPTION, 1, false );
		wp_unschedule_hook( 'urlsniff_process_batch' );
		wp_clear_scheduled_hook( self::SCHEDULE_HOOK );
		$scanner = self::instance();
		$lock = $scanner->acquire_lock();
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

	public function ensure_automatic_scan() {
		$this->recover_deactivation();
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$frequency = sanitize_key( $settings['scan_frequency'] );
		$recurrence = $this->schedule_recurrence( $frequency );
		$event = wp_get_scheduled_event( self::SCHEDULE_HOOK );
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

	public function configure_schedule( $frequency ) {
		$frequency = sanitize_key( $frequency );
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

	private function schedule_recurrence( $frequency ) {
		$schedules = array( 'daily' => 'daily', 'weekly' => 'weekly', 'monthly' => 'urlsniff_monthly' );
		return $schedules[ $frequency ] ?? '';
	}

	public function run_scheduled_scan() {
		$state = $this->start( false );
		if ( is_wp_error( $state ) ) {
			update_option( 'urlsniff_schedule_error', $state->get_error_message(), false );
			return;
		}
		delete_option( 'urlsniff_schedule_error' );
	}

	public function start( $replace_active = true ) {
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			return $lock;
		}
		try {
		global $wpdb;
		$previous = get_option( self::STATE_OPTION, array() );
		if ( ! empty( $previous['active'] ) ) {
			$this->get_progress();
			$previous = get_option( self::STATE_OPTION, array() );
			if ( ! empty( $previous['active'] ) && ! $replace_active ) {
				return new \WP_Error( 'urlsniff_scan_active', __( 'The scheduled scan was skipped because another scan is still running.', 'urlsniff' ) );
			}
		}
		if ( ! empty( $previous['scan_id'] ) ) {
			if ( ! empty( $previous['active'] ) ) {
				$previous['active'] = false;
				$previous['status'] = 'interrupted';
				$previous['finished'] = time();
				$previous['error'] = __( 'This scan was replaced by a newly confirmed scan.', 'urlsniff' );
			}
			if ( in_array( $previous['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $previous['history_recorded'] ) ) {
				$saved = Database::save_scan_history( $previous );
				if ( is_wp_error( $saved ) ) {
					return new \WP_Error( 'urlsniff_history_save_failed', $saved->get_error_message() );
				}
				$previous['history_recorded'] = true;
				unset( $previous['history_error'] );
				update_option( self::STATE_OPTION, $previous, false );
			}
		}
		$post_types = array_values( get_post_types( array( 'public' => true ), 'names' ) );
		if ( empty( $post_types ) ) {
			$post_types = array( 'post', 'page' );
		}
		$type_marks = implode( ',', array_fill( 0, count( $post_types ), '%s' ) );
		$total_raw = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN ({$type_marks}) AND post_status IN ('publish','private')", $post_types ) );
		if ( null === $total_raw || '' !== $wpdb->last_error ) {
			return new \WP_Error( 'urlsniff_post_count_failed', __( 'The content to scan could not be counted. Existing results were kept.', 'urlsniff' ) );
		}
		$total = (int) $total_raw;
		if ( false === $wpdb->query( 'DELETE FROM ' . Database::table_name() ) ) {
			return new \WP_Error( 'urlsniff_clear_failed', __( 'Previous results could not be cleared. The scan was not started.', 'urlsniff' ) );
		}
		$scan_id = wp_generate_uuid4();
		$state = array( 'scan_id' => $scan_id, 'active' => $total > 0, 'status' => $total > 0 ? 'preparing' : 'completed', 'cursor' => 0, 'current_post' => 0, 'items' => array(), 'item_cursor' => 0, 'total' => $total, 'done' => 0, 'post_types' => $post_types, 'started' => time(), 'last_activity' => time(), 'finished' => $total > 0 ? 0 : time() );
		update_option( self::STATE_OPTION, $state, false );
		wp_unschedule_hook( 'urlsniff_process_batch' );
		if ( $total > 0 ) {
			$scheduled = $this->schedule_batch( $scan_id, 1 );
			if ( is_wp_error( $scheduled ) ) {
				$state['active'] = false;
				$state['status'] = 'interrupted';
				$state['finished'] = time();
				$state['error'] = $scheduled->get_error_message();
				$this->record_history( $state );
				update_option( self::STATE_OPTION, $state, false );
				return new \WP_Error( 'urlsniff_batch_schedule_failed', $state['error'] );
			}
		} else {
			$this->record_history( $state );
			update_option( self::STATE_OPTION, $state, false );
		}
		return $this->get_progress();
		} finally {
			$this->release_lock( $lock );
		}
	}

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

	public function clear_history() {
		return $this->when_idle(
			function () {
				return Database::clear_scan_history();
			}
		);
	}

	public function process_batch( $scan_id = '' ) {
		$lock = $this->acquire_lock();
		if ( is_wp_error( $lock ) ) {
			$state = get_option( self::STATE_OPTION, array() );
			if ( ! empty( $state['active'] ) && hash_equals( (string) ( $state['scan_id'] ?? '' ), (string) $scan_id ) ) {
				$scheduled = $this->schedule_batch( $scan_id, 5 );
				if ( is_wp_error( $scheduled ) ) {
					update_option( 'urlsniff_schedule_error', $scheduled->get_error_message(), false );
				}
			}
			return;
		}
		try {
		$state = get_option( self::STATE_OPTION, array() );
		if ( empty( $state['active'] ) || empty( $scan_id ) || ! hash_equals( (string) ( $state['scan_id'] ?? '' ), (string) $scan_id ) ) {
			return;
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		global $wpdb;
		// Keep each cron request bounded even when the user selects a larger batch.
		$batch_size = min( 5, max( 1, absint( $settings['batch_size'] ) ) );
		$settings['timeout'] = min( 8, max( 3, absint( $settings['timeout'] ) ) );
		$post_types = array_map( 'sanitize_key', $state['post_types'] ?? array( 'post', 'page' ) );
		$type_marks = implode( ',', array_fill( 0, count( $post_types ), '%s' ) );
		$requests = 0;
		$work_units = 0;
		while ( $requests < $batch_size && $work_units < ( $batch_size * 25 ) ) {
			if ( empty( $state['current_post'] ) ) {
				$query_args = array_merge( array( absint( $state['cursor'] ) ), $post_types, array( 1 ) );
				$post_id = $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE ID > %d AND post_type IN ({$type_marks}) AND post_status IN ('publish','private') ORDER BY ID ASC LIMIT %d", $query_args ) );
				if ( '' !== $wpdb->last_error ) {
					$state['active'] = false;
					$state['status'] = 'interrupted';
					$state['finished'] = time();
					$state['error'] = __( 'The next content item could not be loaded. Start a new scan to continue.', 'urlsniff' );
					break;
				}
				if ( ! $post_id ) {
					$state['active'] = false;
					$state['status'] = 'completed';
					$state['finished'] = time();
					break;
				}
				++$work_units;
				$post = get_post( $post_id );
				$state['current_post'] = absint( $post_id );
				$state['items'] = $post ? self::extract_links( $post->post_content ) : array();
				$state['item_cursor'] = 0;
			}
			if ( $state['item_cursor'] >= count( $state['items'] ) ) {
				$state['cursor'] = absint( $state['current_post'] );
				$state['current_post'] = 0;
				$state['items'] = array();
				$state['item_cursor'] = 0;
				++$state['done'];
				continue;
			}
			$item = $state['items'][ $state['item_cursor']++ ];
			++$work_units;
			if ( self::should_ignore( $item['url'], $state['current_post'], $settings ) || ( 'image' === $item['type'] && empty( $settings['check_images'] ) ) || ( ! self::is_internal( $item['url'] ) && empty( $settings['check_external'] ) ) ) {
				continue;
			}
			$result = Url_Checker::check( $item['url'], $settings, self::is_internal( $item['url'] ) );
			if ( ! Database::save_result( $state['current_post'], $item, $result ) ) {
				$state['active'] = false;
				$state['status'] = 'interrupted';
				$state['finished'] = time();
				$state['error'] = __( 'A result could not be saved. The scan stopped to avoid losing data.', 'urlsniff' );
				break;
			}
			++$requests;
		}
		if ( ! empty( $state['active'] ) ) {
			if ( get_option( self::DEACTIVATION_OPTION ) ) {
				$this->mark_active_scan_interrupted( $state );
				delete_option( self::DEACTIVATION_OPTION );
			}
		}
		if ( ! empty( $state['active'] ) ) {
			$scheduled = $this->schedule_batch( $scan_id, 5 );
			if ( is_wp_error( $scheduled ) ) {
				$state['active'] = false;
				$state['status'] = 'interrupted';
				$state['finished'] = time();
				$state['error'] = $scheduled->get_error_message();
			} else {
				$state['status'] = 'scanning';
				$state['last_activity'] = time();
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

	public static function extract_links( $content ) {
		$links = array();
		if ( ! class_exists( '\DOMDocument' ) ) {
			return $links;
		}
		$previous = libxml_use_internal_errors( true );
		$dom = new \DOMDocument();
		$dom->loadHTML( '<?xml encoding="utf-8" ?><div>' . $content . '</div>', LIBXML_NONET | LIBXML_HTML_NODEFDTD | LIBXML_HTML_NOIMPLIED );
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );
		foreach ( $dom->getElementsByTagName( '*' ) as $node ) {
			$attribute = 'img' === strtolower( $node->nodeName ) ? 'src' : ( 'a' === strtolower( $node->nodeName ) ? 'href' : '' );
			if ( ! $attribute || ! $node->hasAttribute( $attribute ) ) {
				continue;
			}
			$raw = trim( $node->getAttribute( $attribute ) );
			if ( '' === $raw || 0 === strpos( $raw, '#' ) || 0 === stripos( $raw, 'mailto:' ) || 0 === stripos( $raw, 'tel:' ) || 0 === stripos( $raw, 'javascript:' ) || 0 === stripos( $raw, 'data:' ) ) {
				continue;
			}
			$url = self::absolute_url( $raw );
			if ( ! $url ) {
				continue;
			}
			$type = 'img' === strtolower( $node->nodeName ) ? 'image' : 'link';
			$key  = $type . '|' . $url;
			$links[ $key ] = array(
				'url'      => $url,
				'text'     => 'image' === $type ? sanitize_text_field( $node->getAttribute( 'alt' ) ) : sanitize_text_field( trim( $node->textContent ) ),
				'type'     => $type,
				'nofollow' => $node->hasAttribute( 'rel' ) && false !== stripos( $node->getAttribute( 'rel' ), 'nofollow' ),
			);
		}
		return array_values( $links );
	}

	public static function absolute_url( $url ) {
		if ( ! preg_match( '#^https?://#i', $url ) ) {
			$url = \WP_Http::make_absolute_url( $url, home_url( '/' ) );
		}
		return esc_url_raw( $url, array( 'http', 'https' ) );
	}

	public static function is_internal( $url ) {
		$home = wp_parse_url( home_url( '/' ) );
		$target = wp_parse_url( $url );
		if ( empty( $home['host'] ) || empty( $target['host'] ) ) {
			return false;
		}
		$home_port = isset( $home['port'] ) ? (int) $home['port'] : ( 'https' === strtolower( $home['scheme'] ?? '' ) ? 443 : 80 );
		$target_port = isset( $target['port'] ) ? (int) $target['port'] : ( 'https' === strtolower( $target['scheme'] ?? '' ) ? 443 : 80 );
		return strtolower( $home['scheme'] ?? '' ) === strtolower( $target['scheme'] ?? '' ) && strtolower( rtrim( $home['host'], '.' ) ) === strtolower( rtrim( $target['host'], '.' ) ) && $home_port === $target_port;
	}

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

	public function recheck( $row ) {
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$result = Url_Checker::check( $row->url, $settings, self::is_internal( $row->url ) );
		if ( ! Database::save_result( $row->post_id, array( 'url' => $row->url, 'text' => $row->link_text, 'type' => $row->link_type ), $result ) ) {
			return new \WP_Error( 'urlsniff_recheck_save_failed', __( 'The URL was checked, but its result could not be saved.', 'urlsniff' ) );
		}
		return $result;
	}

	public function get_progress() {
		$state = get_option( self::STATE_OPTION, array() );
		$changed = false;
		if ( ! empty( $state['active'] ) && time() - absint( $state['last_activity'] ?? $state['started'] ?? 0 ) > self::LOCK_TTL ) {
			$state['active'] = false;
			$state['status'] = 'interrupted';
			$state['finished'] = time();
			$state['error'] = __( 'No scan activity was recorded recently. Start a new scan to continue.', 'urlsniff' );
			$changed = true;
		}
		if ( empty( $state['active'] ) && in_array( $state['status'] ?? '', array( 'completed', 'interrupted' ), true ) && empty( $state['history_recorded'] ) ) {
			$this->record_history( $state );
			$changed = true;
		}
		if ( $changed ) {
			update_option( self::STATE_OPTION, $state, false );
		}
		$total = absint( $state['total'] ?? 0 );
		$done = min( $total, absint( $state['done'] ?? 0 ) );
		return array( 'scan_id' => sanitize_text_field( $state['scan_id'] ?? '' ), 'active' => ! empty( $state['active'] ), 'status' => sanitize_key( $state['status'] ?? 'ready' ), 'total' => $total, 'done' => $done, 'percent' => $total > 0 ? min( 100, (int) floor( 100 * $done / $total ) ) : null, 'started' => absint( $state['started'] ?? 0 ), 'finished' => absint( $state['finished'] ?? 0 ), 'error' => sanitize_text_field( $state['error'] ?? '' ), 'history_error' => sanitize_text_field( $state['history_error'] ?? '' ) );
	}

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

	private function mark_active_scan_interrupted( &$state = null ) {
		if ( null === $state ) {
			$state = get_option( self::STATE_OPTION, array() );
		}
		if ( empty( $state['active'] ) ) {
			return;
		}
		$state['active'] = false;
		$state['status'] = 'interrupted';
		$state['finished'] = time();
		$state['error'] = __( 'The plugin was deactivated before this scan finished.', 'urlsniff' );
		$this->record_history( $state );
		update_option( self::STATE_OPTION, $state, false );
	}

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

	private function schedule_batch( $scan_id, $delay ) {
		$args = array( $scan_id );
		$scheduled = wp_schedule_single_event( time() + absint( $delay ), 'urlsniff_process_batch', $args, true );
		if ( is_wp_error( $scheduled ) ) {
			if ( 'duplicate_event' === $scheduled->get_error_code() && wp_next_scheduled( 'urlsniff_process_batch', $args ) ) {
				return true;
			}
			return new \WP_Error( 'urlsniff_batch_schedule_failed', $scheduled->get_error_message() );
		}
		if ( false === $scheduled && ! wp_next_scheduled( 'urlsniff_process_batch', $args ) ) {
			return new \WP_Error( 'urlsniff_batch_schedule_failed', __( 'The scan batch could not be scheduled. Check that WordPress cron is available.', 'urlsniff' ) );
		}
		return true;
	}

	private function acquire_lock() {
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$lock = wp_generate_uuid4() . '|' . time();
			if ( add_option( self::LOCK_OPTION, $lock, '', false ) ) {
				return $lock;
			}
			$current = get_option( self::LOCK_OPTION, '' );
			$parts = explode( '|', (string) $current );
			if ( 2 !== count( $parts ) || time() - absint( $parts[1] ) <= self::LOCK_TTL ) {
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

	private function release_lock( $lock ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name=%s AND option_value=%s", self::LOCK_OPTION, maybe_serialize( $lock ) ) );
		wp_cache_delete( self::LOCK_OPTION, 'options' );
	}
}
