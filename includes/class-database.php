<?php
/**
 * Persistent results and scan state.
 *
 * @package UrlSniff
 */

namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages UrlSniff's custom database tables and persisted settings.
 *
 * @package UrlSniff
 */
final class Database {
	const DB_VERSION     = '3';
	const OPTION_VERSION = 'urlsniff_db_version';

	/**
	 * How a result's URL was resolved from the content reference: 0 = against the site home URL (UrlSniff 1.1.1
	 * and earlier), 1 = against the post's permalink. Rows saved before 1.2.0 keep 0 after the upgrade.
	 */
	const URL_RESOLUTION = 1;

	/**
	 * Get the result table name.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;
		return $wpdb->prefix . 'urlsniff_results';
	}

	/**
	 * Get the scan history table name.
	 *
	 * @return string
	 */
	public static function history_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'urlsniff_scan_history';
	}

	/**
	 * Create plugin tables and initialize default settings.
	 *
	 * @return void
	 */
	public static function activate() {
		self::create_table();
		add_option( 'urlsniff_settings', self::default_settings() );
	}

	/**
	 * Upgrade plugin tables when the stored schema version differs.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		if ( self::DB_VERSION !== get_option( self::OPTION_VERSION ) ) {
			self::create_table();
		}
	}

	/**
	 * Create or update plugin-owned database tables.
	 *
	 * @return void
	 */
	private static function create_table() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table           = self::table_name();
		$charset_collate = $wpdb->get_charset_collate();
		$sql             = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			post_id bigint(20) unsigned NOT NULL,
			url_hash char(64) NOT NULL,
			url text NOT NULL,
			link_text text NOT NULL,
			link_type varchar(12) NOT NULL DEFAULT 'link',
			status_code smallint(5) unsigned NOT NULL DEFAULT 0,
			final_url text NOT NULL,
			status varchar(20) NOT NULL DEFAULT 'pending',
			error text NOT NULL,
			url_resolution tinyint(3) unsigned NOT NULL DEFAULT 0,
			checked_at datetime NULL,
			updated_at datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY post_url (post_id,url_hash),
			KEY status_checked (status,checked_at),
			KEY post_id (post_id)
		) {$charset_collate};";
		dbDelta( $sql );
		$history_table = self::history_table_name();
		$history_sql   = "CREATE TABLE {$history_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_id char(36) NOT NULL,
			status varchar(20) NOT NULL DEFAULT 'completed',
			started_at datetime NULL,
			finished_at datetime NOT NULL,
			total_posts int(10) unsigned NOT NULL DEFAULT 0,
			completed_posts int(10) unsigned NOT NULL DEFAULT 0,
			result_count int(10) unsigned NOT NULL DEFAULT 0,
			broken_count int(10) unsigned NOT NULL DEFAULT 0,
			error_count int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY scan_id (scan_id),
			KEY finished_at (finished_at)
		) {$charset_collate};";
		dbDelta( $history_sql );
		update_option( self::OPTION_VERSION, self::DB_VERSION, false );
	}

	/**
	 * Return default plugin settings.
	 *
	 * @return array
	 */
	public static function default_settings() {
		return array(
			'batch_size'       => 5,
			'timeout'          => 8,
			'check_external'   => 1,
			'check_images'     => 1,
			'user_agent_label' => 'UrlSniff/' . URLSNIFF_VERSION,
			'scan_frequency'   => 'off',
			'ignore_urls'      => array(),
			'ignore_domains'   => array(),
			'ignore_paths'     => array(),
			'ignore_post_ids'  => array(),
		);
	}

	/**
	 * Save a completed or interrupted scan summary.
	 *
	 * @param array $state Scan state to persist.
	 * @return true|\WP_Error
	 */
	public static function save_scan_history( $state ) {
		global $wpdb;
		if ( empty( $state['scan_id'] ) ) {
			return new \WP_Error( 'urlsniff_history_invalid', __( 'The scan history record is missing its scan ID.', 'urlsniff' ) );
		}
		$table = self::table_name();
		$rows  = $wpdb->get_results(
			$wpdb->prepare( 'SELECT status,COUNT(*) AS item_count FROM %i GROUP BY status', $table ),
			ARRAY_A
		);
		if ( null === $rows ) {
			return new \WP_Error( 'urlsniff_history_read_failed', __( 'Scan results could not be summarized for history.', 'urlsniff' ) );
		}
		$counts = array_fill_keys( array( 'broken', 'error' ), 0 );
		$total  = 0;
		foreach ( $rows as $row ) {
			$count  = absint( $row['item_count'] );
			$total += $count;
			if ( isset( $counts[ $row['status'] ] ) ) {
				$counts[ $row['status'] ] = $count;
			}
		}
		$started  = absint( $state['started'] ?? 0 );
		$finished = absint( $state['finished'] ?? time() );
		$saved    = $wpdb->replace(
			self::history_table_name(),
			array(
				'scan_id'         => sanitize_text_field( $state['scan_id'] ),
				'status'          => sanitize_key( $state['status'] ?? 'completed' ),
				'started_at'      => $started ? gmdate( 'Y-m-d H:i:s', $started ) : null,
				'finished_at'     => gmdate( 'Y-m-d H:i:s', $finished ),
				'total_posts'     => absint( $state['total'] ?? 0 ),
				'completed_posts' => absint( $state['done'] ?? 0 ),
				'result_count'    => $total,
				'broken_count'    => $counts['broken'],
				'error_count'     => $counts['error'],
			),
			array( '%s', '%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d' )
		);
		if ( false === $saved ) {
			return new \WP_Error( 'urlsniff_history_save_failed', __( 'The completed scan could not be saved to history.', 'urlsniff' ) );
		}
		return true;
	}

	/**
	 * Retrieve a bounded page of scan history.
	 *
	 * @param int $before_id Return rows older than this identifier.
	 * @param int $limit Maximum number of rows.
	 * @return array
	 */
	public static function get_scan_history( $before_id = 0, $limit = 26 ) {
		global $wpdb;
		$table     = self::history_table_name();
		$before_id = absint( $before_id );
		$limit     = min( 101, max( 1, absint( $limit ) ) );
		if ( $before_id ) {
			return $wpdb->get_results(
				$wpdb->prepare( 'SELECT id,scan_id,status,finished_at,total_posts,completed_posts,result_count,broken_count,error_count FROM %i WHERE id < %d ORDER BY id DESC LIMIT %d', $table, $before_id, $limit ),
				ARRAY_A
			);
		}
		return $wpdb->get_results(
			$wpdb->prepare( 'SELECT id,scan_id,status,finished_at,total_posts,completed_posts,result_count,broken_count,error_count FROM %i ORDER BY id DESC LIMIT %d', $table, $limit ),
			ARRAY_A
		);
	}

	/**
	 * Count the saved results of the latest scan, straight from the results table.
	 *
	 * Healthy results are those that returned a successful HTTP status. Everything that is neither broken nor
	 * healthy (errors, blocked destinations, redirect problems) is reported as "other" so totals always add up.
	 *
	 * @return array{total:int,broken:int,healthy:int,other:int}
	 */
	public static function get_result_stats() {
		global $wpdb;
		$rows  = $wpdb->get_results(
			$wpdb->prepare( 'SELECT status,COUNT(*) AS item_count FROM %i GROUP BY status', self::table_name() ),
			ARRAY_A
		);
		$stats = array(
			'total'   => 0,
			'broken'  => 0,
			'healthy' => 0,
			'other'   => 0,
		);
		foreach ( (array) $rows as $row ) {
			$count           = absint( $row['item_count'] );
			$stats['total'] += $count;
			if ( 'broken' === $row['status'] ) {
				$stats['broken'] += $count;
			} elseif ( 'ok' === $row['status'] ) {
				$stats['healthy'] += $count;
			} else {
				$stats['other'] += $count;
			}
		}
		return $stats;
	}

	/**
	 * Delete all scan history rows.
	 *
	 * @return int|\WP_Error
	 */
	public static function clear_scan_history() {
		global $wpdb;
		$deleted = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::history_table_name() ) );
		if ( false === $deleted ) {
			return new \WP_Error( 'urlsniff_history_clear_failed', __( 'Scan history could not be cleared. Please try again.', 'urlsniff' ) );
		}
		return (int) $deleted;
	}

	/**
	 * Insert or update one URL result.
	 *
	 * @param int   $post_id WordPress post identifier.
	 * @param array $item Extracted URL data.
	 * @param array $check URL check result.
	 * @return bool
	 */
	public static function save_result( $post_id, $item, $check ) {
		global $wpdb;
		$url        = esc_url_raw( $item['url'], array( 'http', 'https' ) );
		$hash       = hash( 'sha256', $item['type'] . '|' . $url );
		$now        = current_time( 'mysql', true );
		$table      = self::table_name();
		$resolution = isset( $item['url_resolution'] ) ? min( self::URL_RESOLUTION, absint( $item['url_resolution'] ) ) : self::URL_RESOLUTION;
		// An existing row keeps its url_resolution: a recheck does not change how its URL was derived.
		return false !== $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (post_id,url_hash,url,link_text,link_type,status_code,final_url,status,error,url_resolution,checked_at,updated_at)
				VALUES (%d,%s,%s,%s,%s,%d,%s,%s,%s,%d,%s,%s)
				ON DUPLICATE KEY UPDATE url=%s,link_text=%s,link_type=%s,status_code=%d,final_url=%s,status=%s,error=%s,checked_at=%s,updated_at=%s',
				$table,
				$post_id,
				$hash,
				$url,
				sanitize_text_field( $item['text'] ),
				$item['type'],
				absint( $check['code'] ),
				esc_url_raw( $check['final_url'] ),
				sanitize_key( $check['status'] ),
				sanitize_text_field( $check['error'] ),
				$resolution,
				$now,
				$now,
				$url,
				sanitize_text_field( $item['text'] ),
				$item['type'],
				absint( $check['code'] ),
				esc_url_raw( $check['final_url'] ),
				sanitize_key( $check['status'] ),
				sanitize_text_field( $check['error'] ),
				$now,
				$now
			)
		);
	}
}
