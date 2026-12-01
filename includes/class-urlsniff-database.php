<?php
/** Persistent results and scan state. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Database {
	const DB_VERSION = '1';
	const OPTION_VERSION = 'urlsniff_db_version';

	public static function table_name() {
		global $wpdb;
		return $wpdb->prefix . 'urlsniff_results';
	}

	public static function activate() {
		self::create_table();
		add_option( 'urlsniff_settings', self::default_settings() );
		wp_schedule_single_event( time() + 60, 'urlsniff_process_batch' );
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
		update_option( self::OPTION_VERSION, self::DB_VERSION, false );
	}

	public static function default_settings() {
		return array(
			'batch_size'      => 5,
			'timeout'         => 8,
			'check_external'  => 1,
			'check_images'    => 1,
			'keep_results'    => 1,
			'user_agent_label'=> 'UrlSniff/' . URLSNIFF_VERSION,
		);
	}

	public static function save_result( $post_id, $item, $check ) {
		global $wpdb;
		$url  = esc_url_raw( $item['url'], array( 'http', 'https' ) );
		$hash = hash( 'sha256', $item['type'] . '|' . $url );
		$now  = current_time( 'mysql', true );
		$table = self::table_name();
		$wpdb->query(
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
