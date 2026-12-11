<?php
/**
 * Bootstraps the UrlSniff PHPUnit suite with the WordPress test library.
 *
 * @package UrlSniff
 */

// The WordPress test suite needs the Yoast PHPUnit Polyfills (installed by `composer install`).
// The variable name is dictated by the WordPress test library, which reads it with getenv().
if ( ! getenv( 'WP_TESTS_PHPUNIT_POLYFILLS_PATH' ) && ! defined( 'WP_TESTS_PHPUNIT_POLYFILLS_PATH' ) && is_dir( dirname( __DIR__ ) . '/vendor/yoast/phpunit-polyfills' ) ) {
	putenv( 'WP_TESTS_PHPUNIT_POLYFILLS_PATH=' . dirname( __DIR__ ) . '/vendor/yoast/phpunit-polyfills' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_putenv -- Test bootstrap only; sets the polyfills path before the WordPress test library loads.
}

$urlsniff_tests_dir = getenv( 'WP_TESTS_DIR' );
if ( ! $urlsniff_tests_dir ) {
	$urlsniff_tests_dir = '/tmp/wordpress-tests-lib';
}
if ( ! file_exists( $urlsniff_tests_dir . '/includes/functions.php' ) ) {
	echo "WordPress test library not found. Set WP_TESTS_DIR.\n";
	exit( 1 );
}
require_once $urlsniff_tests_dir . '/includes/functions.php';
tests_add_filter(
	'muplugins_loaded',
	static function () {
		require dirname( __DIR__ ) . '/urlsniff.php';
	}
);
// AJAX requests fire admin_init, which makes WordPress core ask api.wordpress.org about core, plugin and theme
// updates whenever the update transients are missing or stale. The test library rolls transients back after every
// test, so without this each AJAX test waited for real network requests (seconds each, and they fail offline).
// Which tests paid for them used to depend on test order, because DDL in an earlier test commits a fresh transient.
tests_add_filter(
	'pre_http_request',
	static function ( $preempt, $args, $url ) {
		unset( $args );
		$host = (string) wp_parse_url( $url, PHP_URL_HOST );
		if ( 'wordpress.org' === $host || str_ends_with( $host, '.wordpress.org' ) ) {
			return new WP_Error( 'urlsniff_tests_no_network', 'Outbound WordPress.org requests are disabled in the UrlSniff test suite.' );
		}
		return $preempt;
	},
	1,
	3
);
require $urlsniff_tests_dir . '/includes/bootstrap.php';
