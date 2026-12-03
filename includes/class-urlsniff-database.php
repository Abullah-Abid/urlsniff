<?php
/** Persistent results and scan state. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Database {
	const DB_VERSION = '2';
	const OPTION_VERSION = 'urlsniff_db_version';

	public static function table_name() {
		global $wpdb;
		return $wpdb->prefix . 'urlsniff_results';
	}

	public static function history_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'urlsniff_scan_history';
	}

	public static function activate() {
		self::create_table();
		add_option( 'urlsniff_settings', self::default_settings() );
	}

	public static function maybe_upgrade() {
		if ( self::DB_VERSION !== get_option( self::OPTION_VERSION ) ) {
			self::create_table();
		}
	}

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

	public static function default_settings() {
		return array(
			'batch_size'      => 5,
			'timeout'         => 8,
			'check_external'  => 1,
			'check_images'    => 1,
			'user_agent_label'=> 'UrlSniff/' . URLSNIFF_VERSION,
			'scan_frequency'  => 'off',
			'ignore_urls'     => array(),
			'ignore_domains'  => array(),
			'ignore_paths'    => array(),
			'ignore_post_ids' => array(),
		);
	}

	public static function save_scan_history( $state ) {
		global $wpdb;
		if ( empty( $state['scan_id'] ) ) {
			return new \WP_Error( 'urlsniff_history_invalid', __( 'The scan history record is missing its scan ID.', 'urlsniff' ) );
		}
		$table = self::table_name();
		$rows  = $wpdb->get_results( "SELECT status,COUNT(*) AS item_count FROM {$table} GROUP BY status", ARRAY_A );
		if ( null === $rows ) {
			return new \WP_Error( 'urlsniff_history_read_failed', __( 'Scan results could not be summarized for history.', 'urlsniff' ) );
		}
		$counts = array_fill_keys( array( 'broken', 'error' ), 0 );
		$total  = 0;
		foreach ( $rows as $row ) {
			$count = absint( $row['item_count'] );
			$total += $count;
			if ( isset( $counts[ $row['status'] ] ) ) {
				$counts[ $row['status'] ] = $count;
			}
		}
		$started = absint( $state['started'] ?? 0 );
		$finished = absint( $state['finished'] ?? time() );
		$saved = $wpdb->replace(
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

	public static function get_scan_history( $before_id = 0, $limit = 26 ) {
		global $wpdb;
		$table = self::history_table_name();
		$before_id = absint( $before_id );
		$limit     = min( 101, max( 1, absint( $limit ) ) );
		$columns   = 'id,scan_id,status,finished_at,total_posts,completed_posts,result_count,broken_count,error_count';
		if ( $before_id ) {
			$query = $wpdb->prepare( "SELECT {$columns} FROM {$table} WHERE id < %d ORDER BY id DESC LIMIT %d", $before_id, $limit );
		} else {
			$query = $wpdb->prepare( "SELECT {$columns} FROM {$table} ORDER BY id DESC LIMIT %d", $limit );
		}
		return $wpdb->get_results( $query, ARRAY_A );
	}

	public static function clear_scan_history() {
		global $wpdb;
		$deleted = $wpdb->query( 'DELETE FROM ' . self::history_table_name() );
		if ( false === $deleted ) {
			return new \WP_Error( 'urlsniff_history_clear_failed', __( 'Scan history could not be cleared. Please try again.', 'urlsniff' ) );
		}
		return (int) $deleted;
	}

	public static function save_result( $post_id, $item, $check ) {
		global $wpdb;
		$url  = esc_url_raw( $item['url'], array( 'http', 'https' ) );
		$hash = hash( 'sha256', $item['type'] . '|' . $url );
		$now  = current_time( 'mysql', true );
		$table = self::table_name();
		return false !== $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (post_id,url_hash,url,link_text,link_type,status_code,final_url,status,error,checked_at,updated_at)
				VALUES (%d,%s,%s,%s,%s,%d,%s,%s,%s,%s,%s)
				ON DUPLICATE KEY UPDATE url=%s,link_text=%s,link_type=%s,status_code=%d,final_url=%s,status=%s,error=%s,checked_at=%s,updated_at=%s",
				$post_id, $hash, $url, sanitize_text_field( $item['text'] ), $item['type'], absint( $check['code'] ), esc_url_raw( $check['final_url'] ), sanitize_key( $check['status'] ), sanitize_text_field( $check['error'] ), $now, $now,
				$url, sanitize_text_field( $item['text'] ), $item['type'], absint( $check['code'] ), esc_url_raw( $check['final_url'] ), sanitize_key( $check['status'] ), sanitize_text_field( $check['error'] ), $now, $now
			)
		);
	}
}
