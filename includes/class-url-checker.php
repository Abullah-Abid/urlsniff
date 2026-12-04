<?php
/**
 * Safe remote URL validation and bounded HTTP checks.
 *
 * @package UrlSniff
 */

namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Validates destinations and checks URLs without following unvalidated redirects.
 *
 * @package UrlSniff
 */
final class Url_Checker {
	const MAX_REDIRECTS = 5;

	/**
	 * Validate an HTTP URL and its resolved addresses.
	 *
	 * @param string $url URL to validate.
	 * @param bool   $allow_internal Whether the configured site origin may be private.
	 * @return string|\WP_Error
	 */
	public static function validate( $url, $allow_internal = false ) {
		$url = trim( (string) $url );
		if ( '' === $url || strlen( $url ) > 2048 ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'The URL is invalid.', 'urlsniff' ) );
		}
		$parts = wp_parse_url( $url );
		if ( empty( $parts['scheme'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'Only public HTTP and HTTPS URLs are supported.', 'urlsniff' ) );
		}
		$host                 = strtolower( rtrim( $parts['host'], '.' ) );
		$trusted_local_origin = $allow_internal && Scanner::is_internal( $url ) && self::is_local_install_host( $host );
		if ( ! $trusted_local_origin && ( 'localhost' === $host || str_ends_with( $host, '.localhost' ) || str_ends_with( $host, '.local' ) || str_ends_with( $host, '.internal' ) ) ) {
			return new \WP_Error( 'urlsniff_private_host', __( 'Private network hosts are blocked.', 'urlsniff' ) );
		}
		if ( $trusted_local_origin ) {
			return esc_url_raw( $url, array( 'http', 'https' ) );
		}
		if ( ! wp_http_validate_url( $url ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'The URL is invalid.', 'urlsniff' ) );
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
			$resolved  = gethostbynamel( $host );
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

	/**
	 * Check a URL while validating every redirect destination.
	 *
	 * @param string $url URL to request.
	 * @param array  $settings Request settings.
	 * @param bool   $allow_internal Whether the configured site origin may be private.
	 * @return array
	 */
	public static function check( $url, $settings = array(), $allow_internal = false ) {
		$timeout = isset( $settings['timeout'] ) ? min( 15, max( 3, absint( $settings['timeout'] ) ) ) : 8;
		$current = $url;
		for ( $hop = 0; $hop <= self::MAX_REDIRECTS; $hop++ ) {
			$local_request = $allow_internal && Scanner::is_internal( $current ) && self::is_local_install_host( (string) wp_parse_url( $current, PHP_URL_HOST ) );
			$validated     = self::validate( $current, $local_request );
			if ( is_wp_error( $validated ) ) {
				return array(
					'code'      => 0,
					'final_url' => $current,
					'status'    => 'blocked',
					'error'     => $validated->get_error_message(),
				);
			}
			$request  = $local_request ? 'wp_remote_request' : 'wp_safe_remote_request';
			$response = $request(
				$validated,
				array(
					'method'              => 'GET',
					'timeout'             => $timeout,
					'redirection'         => 0,
					'limit_response_size' => 1024,
					'headers'             => array(
						'Range'      => 'bytes=0-0',
						'User-Agent' => 'UrlSniff/' . URLSNIFF_VERSION . '; ' . home_url( '/' ),
					),
					'reject_unsafe_urls'  => ! $local_request,
				)
			);
			if ( is_wp_error( $response ) ) {
				return array(
					'code'      => 0,
					'final_url' => $current,
					'status'    => 'error',
					'error'     => $response->get_error_message(),
				);
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
				$location = wp_remote_retrieve_header( $response, 'location' );
				if ( ! $location || self::MAX_REDIRECTS === $hop ) {
					return array(
						'code'      => $code,
						'final_url' => $current,
						'status'    => 'redirect_error',
						'error'     => __( 'Redirect limit reached or destination missing.', 'urlsniff' ),
					);
				}
				$current = \WP_Http::make_absolute_url( $location, $current );
				continue;
			}
			// Confirm only the most reliable missing-resource statuses; access blocks,
			// rate limits, and server failures are inconclusive rather than broken.
			$status = 200 <= $code && 400 > $code ? 'ok' : ( in_array( $code, array( 404, 410 ), true ) ? 'broken' : 'error' );
			return array(
				'code'      => $code,
				'final_url' => $current,
				'status'    => $status,
				'error'     => '',
			);
		}
		return array(
			'code'      => 0,
			'final_url' => $current,
			'status'    => 'error',
			'error'     => __( 'Unable to complete the request.', 'urlsniff' ),
		);
	}

	/**
	 * Determine whether a host belongs to a private local WordPress origin.
	 *
	 * @param string $host Host to inspect.
	 * @return bool
	 */
	private static function is_local_install_host( $host ) {
		$host = strtolower( rtrim( (string) $host, '.' ) );
		if ( 'localhost' === $host || str_ends_with( $host, '.localhost' ) ) {
			return true;
		}
		if ( filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$address = ip2long( $host );
			$ranges  = array( array( '10.0.0.0', '10.255.255.255' ), array( '172.16.0.0', '172.31.255.255' ), array( '192.168.0.0', '192.168.255.255' ), array( '127.0.0.0', '127.255.255.255' ) );
			foreach ( $ranges as $range ) {
				if ( $address >= ip2long( $range[0] ) && $address <= ip2long( $range[1] ) ) {
					return true;
				}
			}
			return false;
		}
		if ( ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return false;
		}
		$packed = inet_pton( $host );
		return false !== $packed && ( inet_pton( '::1' ) === $packed || 0xfc === ( ord( $packed[0] ) & 0xfe ) );
	}
}
