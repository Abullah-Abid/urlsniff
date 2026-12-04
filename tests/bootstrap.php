<?php
/**
 * Bootstraps the UrlSniff PHPUnit suite with the WordPress test library.
 *
 * @package UrlSniff
 */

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
require $urlsniff_tests_dir . '/includes/bootstrap.php';
