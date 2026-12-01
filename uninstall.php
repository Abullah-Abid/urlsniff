<?php
/** Remove UrlSniff data only when the site administrator uninstalls the plugin. */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;
$wpdb->query( 'DROP TABLE IF EXISTS ' . $wpdb->prefix . 'urlsniff_results' );
delete_option( 'urlsniff_db_version' );
delete_option( 'urlsniff_settings' );
delete_option( 'urlsniff_scan_state' );
wp_clear_scheduled_hook( 'urlsniff_process_batch' );
