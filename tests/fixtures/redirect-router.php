<?php
/**
 * Router for PHP's built-in web server, used by the real-socket redirect test.
 *
 * Logs every request ("METHOD Host Path") to the file named by the URLSNIFF_REDIRECT_LOG environment variable.
 * /start answers 302 with a relative Location (/final), /private answers 302 to a link-local metadata address,
 * and every other path answers 200.
 *
 * @package UrlSniff
 */

// phpcs:ignoreFile -- Test helper served by `php -S`, not shipped in the plugin package.

$log  = getenv( 'URLSNIFF_REDIRECT_LOG' );
$path = parse_url( $_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH );
if ( is_string( $log ) && '' !== $log ) {
	file_put_contents( $log, ( $_SERVER['REQUEST_METHOD'] ?? '' ) . ' ' . ( $_SERVER['HTTP_HOST'] ?? '' ) . ' ' . $path . "\n", FILE_APPEND | LOCK_EX );
}
if ( '/start' === $path ) {
	header( 'Location: /final', true, 302 );
	return true;
}
if ( '/private' === $path ) {
	header( 'Location: http://169.254.169.254/latest/meta-data/', true, 302 );
	return true;
}
header( 'Content-Type: text/plain' );
echo 'ok';
return true;
