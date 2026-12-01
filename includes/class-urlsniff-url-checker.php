<?php
/** Safe remote URL validation and bounded HTTP checks. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Url_Checker {
	const MAX_REDIRECTS = 5;

	public static function validate( $url ) {
		$url = trim( (string) $url );
		if ( '' === $url || strlen( $url ) > 2048 || ! wp_http_validate_url( $url ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'The URL is invalid.', 'urlsniff' ) );
		}
		$parts = wp_parse_url( $url );
		if ( empty( $parts['scheme'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'Only public HTTP and HTTPS URLs are supported.', 'urlsniff' ) );
		}
		$host = strtolower( rtrim( $parts['host'], '.' ) );
		if ( 'localhost' === $host || str_ends_with( $host, '.localhost' ) || str_ends_with( $host, '.local' ) || str_ends_with( $host, '.internal' ) ) {
			return new \WP_Error( 'urlsniff_private_host', __( 'Private network hosts are blocked.', 'urlsniff' ) );
		}
		$addresses = array();
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
			$addresses[] = $host;
		} else {
			$records = function_exists( 'dns_get_record' ) ? dns_get_record( $host, DNS_A | DNS_AAAA ) : array();
			foreach ( (array) $records as $record ) {
				if ( isset( $record['ip'] ) ) {
					$addresses[] = $record['ip'];
				} elseif ( isset( $record['ipv6'] ) ) {
					$addresses[] = $record['ipv6'];
				}
			}
			$resolved = gethostbynamel( $host );
			$addresses = array_merge( $addresses, is_array( $resolved ) ? $resolved : array() );
		}
		if ( empty( $addresses ) ) {
			return new \WP_Error( 'urlsniff_dns_failure', __( 'The host could not be resolved.', 'urlsniff' ) );
		}
		foreach ( array_unique( $addresses ) as $address ) {
			if ( ! filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				return new \WP_Error( 'urlsniff_private_host', __( 'Private or reserved network addresses are blocked.', 'urlsniff' ) );
			}
		}
		return esc_url_raw( $url, array( 'http', 'https' ) );
	}

	public static function check( $url, $settings = array() ) {
		$timeout = isset( $settings['timeout'] ) ? min( 15, max( 3, absint( $settings['timeout'] ) ) ) : 8;
		$current = $url;
		for ( $hop = 0; $hop <= self::MAX_REDIRECTS; $hop++ ) {
			$validated = self::validate( $current );
			if ( is_wp_error( $validated ) ) {
				return array( 'code' => 0, 'final_url' => $current, 'status' => 'blocked', 'error' => $validated->get_error_message() );
			}
			$response = wp_safe_remote_request(
				$validated,
				array(
					'method'              => 'GET',
					'timeout'             => $timeout,
					'redirection'         => 0,
					'limit_response_size' => 1024,
					'headers'             => array( 'Range' => 'bytes=0-0', 'User-Agent' => 'UrlSniff/' . URLSNIFF_VERSION . '; ' . home_url( '/' ) ),
					'reject_unsafe_urls'  => true,
				)
			);
			if ( is_wp_error( $response ) ) {
				return array( 'code' => 0, 'final_url' => $current, 'status' => 'error', 'error' => $response->get_error_message() );
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
				$location = wp_remote_retrieve_header( $response, 'location' );
				if ( ! $location || $hop === self::MAX_REDIRECTS ) {
					return array( 'code' => $code, 'final_url' => $current, 'status' => 'redirect_error', 'error' => __( 'Redirect limit reached or destination missing.', 'urlsniff' ) );
				}
				$current = \WP_Http::make_absolute_url( $location, $current );
				continue;
			}
			// Confirm only the most reliable missing-resource statuses; access blocks,
			// rate limits, and server failures are inconclusive rather than broken.
			$status = $code >= 200 && $code < 400 ? 'ok' : ( in_array( $code, array( 404, 410 ), true ) ? 'broken' : 'error' );
			return array( 'code' => $code, 'final_url' => $current, 'status' => $status, 'error' => '' );
		}
		return array( 'code' => 0, 'final_url' => $current, 'status' => 'error', 'error' => __( 'Unable to complete the request.', 'urlsniff' ) );
	}
}
