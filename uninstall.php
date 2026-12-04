<?php
/**
 * Remove UrlSniff data only when the site administrator uninstalls the plugin.
 *
 * @package UrlSniff
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'urlsniff_results' ) );
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'urlsniff_scan_history' ) );
delete_option( 'urlsniff_db_version' );
delete_option( 'urlsniff_settings' );
delete_option( 'urlsniff_schedule_error' );
delete_option( 'urlsniff_scan_state' );
delete_option( 'urlsniff_scan_lock' );
delete_option( 'urlsniff_deactivation_requested' );
// Remove short-lived DNS cache entries (transients and their timeouts).
$urlsniff_like         = $wpdb->esc_like( '_transient_urlsniff_dns_' ) . '%';
$urlsniff_like_timeout = $wpdb->esc_like( '_transient_timeout_urlsniff_dns_' ) . '%';
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $urlsniff_like, $urlsniff_like_timeout ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
wp_unschedule_hook( 'urlsniff_process_batch' );
wp_clear_scheduled_hook( 'urlsniff_scheduled_scan' );
