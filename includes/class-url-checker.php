<?php
/**
 * Safe remote URL validation and bounded HTTP checks.
 *
 * Security model (SSRF / DNS rebinding):
 *
 * 1. The hostname is syntax-checked (length, labels, numeric-IP tricks).
 * 2. The hostname is resolved ONCE by UrlSniff with a hard timeout (see Url_Checker::resolve_host()).
 * 3. Every resolved address (IPv4 and IPv6) must be a public address; one private address rejects the host.
 * 4. The HTTP request is forced onto the cURL transport and pinned to exactly those validated addresses with
 *    CURLOPT_RESOLVE, with proxies disabled. The pin is installed on the final hook before curl_exec() and every
 *    option is confirmed; if any option cannot be installed the handle is neutralised so curl_exec() fails before
 *    any DNS lookup or connection (fail closed). A request that reaches any other transport is refused before its
 *    socket opens.
 * 5. If pinning cannot be guaranteed (no cURL, HTTP proxy in use) the request is NOT sent (fail closed).
 * 6. After the response, the connected peer must be one of the validated addresses (secondary safeguard).
 * 7. Redirects are never followed automatically; every hop, including the first, runs steps 1-6 through the same
 *    code path, and the whole check (DNS, fallback DNS and every hop) shares one elapsed-time budget.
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
	const MAX_REDIRECTS       = 5;
	const MAX_URL_LENGTH      = 2048;
	const MAX_HOSTNAME_LENGTH = 253;
	const MAX_LABEL_LENGTH    = 63;
	const DNS_TIMEOUT         = 3;
	const DNS_CACHE_TTL       = 60;
	const DNS_CACHE_PREFIX    = 'urlsniff_dns_';

	/**
	 * Default elapsed-time budget, in seconds, for one complete check (all DNS lookups and redirect hops).
	 */
	const CHECK_TIME_BUDGET = 20;

	/**
	 * Minimum time, in seconds, that must remain before another DNS lookup or HTTP hop is started.
	 */
	const MIN_HOP_TIME = 1.0;

	/**
	 * Minimum time, in seconds, that must remain before a manual recheck starts the operating-system resolver. This
	 * is only a start condition: once started, that lookup takes as long as the operating system lets it.
	 */
	const NATIVE_DNS_MIN_TIME = 2.0;

	/**
	 * Oldest libcurl (7.59.0, as returned by curl_version()['version_number']) whose CURLOPT_RESOLVE accepts the
	 * several addresses and bracketed IPv6 addresses that UrlSniff pins. Older versions skip such an entry without
	 * an error and resolve the name themselves.
	 */
	const MIN_CURL_VERSION = 0x073B00;

	/**
	 * Environment variables cURL reads a proxy from.
	 */
	const PROXY_ENV = array( 'http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY' );

	/**
	 * Error code returned when a check runs out of its elapsed-time budget.
	 */
	const TIME_BUDGET_ERROR = 'urlsniff_time_budget';

	/**
	 * Set when a transport ignored the DNS pin; later pinned requests are refused for this process.
	 *
	 * @var bool
	 */
	private static $pinning_failed = false;

	/**
	 * Option setter used to configure cURL handles. Always curl_setopt() in production; the automated tests replace
	 * it through reflection to simulate an option that cannot be installed.
	 *
	 * @var callable|null
	 */
	private static $setopt = null;

	/**
	 * Version information used instead of curl_version(). Always null in production; the automated tests set it
	 * through reflection to simulate an older libcurl. It is deliberately not a filter.
	 *
	 * @var array|null
	 */
	private static $curl_version = null;

	/**
	 * IPv4 ranges that are never valid public destinations.
	 */
	const BLOCKED_IPV4 = array(
		'0.0.0.0/8',
		'10.0.0.0/8',
		'100.64.0.0/10',
		'127.0.0.0/8',
		'169.254.0.0/16',
		'172.16.0.0/12',
		'192.0.0.0/24',
		'192.0.2.0/24',
		'192.88.99.0/24',
		'192.168.0.0/16',
		'198.18.0.0/15',
		'198.51.100.0/24',
		'203.0.113.0/24',
		'224.0.0.0/4',
		'240.0.0.0/4',
	);

	/**
	 * IPv6 ranges inside global unicast space (2000::/3) that are not public destinations.
	 */
	const BLOCKED_IPV6 = array(
		'2001::/23',
		'2001:db8::/32',
		'2620:4f:8000::/48',
		'3fff::/20',
	);

	/**
	 * Hostname suffixes that always denote private naming.
	 */
	const PRIVATE_SUFFIXES = array( 'localhost', 'local', 'internal', 'localdomain', 'home.arpa' );

	/**
	 * Validate an HTTP URL and its resolved addresses.
	 *
	 * @param string $url URL to validate.
	 * @param bool   $allow_internal Whether the configured site origin may be private.
	 * @return string|\WP_Error
	 */
	public static function validate( $url, $allow_internal = false ) {
		$prepared = self::prepare( $url, $allow_internal );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		return $prepared['url'];
	}

	/**
	 * Validate a URL and resolve its host once, producing everything needed for a pinned request.
	 *
	 * @param string $url URL to validate.
	 * @param bool   $allow_internal Whether the configured site origin may be private.
	 * @param float  $dns_timeout DNS timeout in seconds.
	 * @param bool   $allow_native Whether the operating-system resolver may be used when UDP DNS is unusable.
	 * @return array|\WP_Error Array with url, request_url, host, port, pin (the only addresses the connection may
	 *                         use) and resolve (whether the pin must be installed with CURLOPT_RESOLVE).
	 */
	public static function prepare( $url, $allow_internal = false, $dns_timeout = self::DNS_TIMEOUT, $allow_native = true ) {
		$url = trim( (string) $url );
		if ( '' === $url || strlen( $url ) > self::MAX_URL_LENGTH || preg_match( '/[\x00-\x20\x7f]/', $url ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'The URL is invalid.', 'urlsniff' ) );
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'Only public HTTP and HTTPS URLs are supported.', 'urlsniff' ) );
		}
		$scheme = strtolower( $parts['scheme'] );
		$host   = self::validate_hostname( $parts['host'] );
		if ( is_wp_error( $host ) ) {
			return $host;
		}
		$port = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );
		if ( $port < 1 || $port > 65535 ) {
			return new \WP_Error( 'urlsniff_invalid_url', __( 'The URL port is invalid.', 'urlsniff' ) );
		}
		$clean_url    = esc_url_raw( $url, array( 'http', 'https' ) );
		$request_url  = self::ascii_host_url( $clean_url, $parts['host'], $host );
		$is_ip        = self::is_ip( $host );
		$trusted_home = $allow_internal && Scanner::is_internal( $url ) && self::is_local_install_host( $host );
		if ( $trusted_home ) {
			return array(
				'url'         => $clean_url,
				'request_url' => $request_url,
				'host'        => $host,
				'port'        => $port,
				'pin'         => $is_ip ? array( $host ) : array( '127.0.0.1', '::1' ),
				'resolve'     => ! $is_ip,
				'local'       => true,
			);
		}
		if ( ! $is_ip && self::has_private_suffix( $host ) ) {
			return new \WP_Error( 'urlsniff_private_host', __( 'Private network hosts are blocked.', 'urlsniff' ) );
		}
		/**
		 * Filters the destination ports UrlSniff may request.
		 *
		 * @param int[]  $ports Allowed ports.
		 * @param string $host Hostname.
		 * @param string $url Full URL.
		 */
		$allowed_ports = (array) apply_filters( 'urlsniff_allowed_ports', array( 80, 443, 8080 ), $host, $url );
		if ( ! in_array( $port, array_map( 'intval', $allowed_ports ), true ) ) {
			return new \WP_Error( 'urlsniff_blocked_port', __( 'The URL port is not allowed.', 'urlsniff' ) );
		}
		$addresses = $is_ip ? array( $host ) : self::resolve_host( $host, $dns_timeout, $allow_native );
		if ( is_wp_error( $addresses ) ) {
			return $addresses;
		}
		foreach ( $addresses as $address ) {
			if ( ! self::is_public_ip( $address ) ) {
				return new \WP_Error( 'urlsniff_private_host', __( 'Private or reserved network addresses are blocked.', 'urlsniff' ) );
			}
		}
		return array(
			'url'         => $clean_url,
			'request_url' => $request_url,
			'host'        => $host,
			'port'        => $port,
			'pin'         => $is_ip ? array( $host ) : $addresses,
			'resolve'     => ! $is_ip,
			'local'       => false,
		);
	}

	/**
	 * Validate and normalise a hostname or IP literal.
	 *
	 * Rejects over-long names, malformed labels and numeric shorthand (for example 2130706433, 0x7f.1 or
	 * 127.1) that some resolvers would interpret as an IPv4 address.
	 *
	 * @param string $host Host as returned by wp_parse_url() (IPv6 literals may be bracketed).
	 * @return string|\WP_Error Lower-case ASCII host, or the IP literal without brackets.
	 */
	public static function validate_hostname( $host ) {
		$error = new \WP_Error( 'urlsniff_invalid_host', __( 'The hostname is invalid.', 'urlsniff' ) );
		$host  = strtolower( trim( (string) $host ) );
		if ( '' === $host || strlen( $host ) > ( self::MAX_HOSTNAME_LENGTH * 4 ) ) {
			return $error;
		}
		if ( '[' === $host[0] ) {
			$inner = substr( $host, 1, -1 );
			return ']' === substr( $host, -1 ) && false !== filter_var( $inner, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? $inner : $error;
		}
		if ( '.' === substr( $host, -1 ) ) {
			$host = substr( $host, 0, -1 );
		}
		if ( '' === $host ) {
			return $error;
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6 ) ) {
			return $host;
		}
		if ( preg_match( '/[^\x20-\x7e]/', $host ) ) {
			if ( ! function_exists( 'idn_to_ascii' ) ) {
				return $error;
			}
			$ascii = idn_to_ascii( $host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46 );
			if ( ! is_string( $ascii ) || '' === $ascii ) {
				return $error;
			}
			$host = strtolower( $ascii );
		}
		if ( strlen( $host ) > self::MAX_HOSTNAME_LENGTH ) {
			return new \WP_Error( 'urlsniff_invalid_host', __( 'The hostname is too long.', 'urlsniff' ) );
		}
		$labels = explode( '.', $host );
		foreach ( $labels as $label ) {
			if ( '' === $label || strlen( $label ) > self::MAX_LABEL_LENGTH || ! preg_match( '/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/D', $label ) ) {
				return $error;
			}
		}
		if ( preg_match( '/^(?:[0-9]+|0x[0-9a-f]*)$/D', end( $labels ) ) ) {
			return $error;
		}
		return $host;
	}

	/**
	 * Determine whether an IP address is a public, routable destination.
	 *
	 * Handles IPv4, IPv6 and IPv6 forms that embed an IPv4 address (IPv4-mapped, NAT64, 6to4).
	 *
	 * @param string $ip IP address literal.
	 * @return bool True only for public addresses.
	 */
	public static function is_public_ip( $ip ) {
		if ( ! self::is_ip( $ip ) ) {
			return false;
		}
		$packed = inet_pton( $ip );
		if ( 4 === strlen( $packed ) ) {
			return ! self::in_any_cidr( $packed, self::BLOCKED_IPV4 );
		}
		if ( self::in_any_cidr( $packed, array( '::ffff:0:0/96', '64:ff9b::/96' ) ) ) {
			return self::is_public_ip( inet_ntop( substr( $packed, 12, 4 ) ) );
		}
		if ( self::in_any_cidr( $packed, array( '2002::/16' ) ) ) {
			return self::is_public_ip( inet_ntop( substr( $packed, 2, 4 ) ) ) && ! self::in_any_cidr( $packed, self::BLOCKED_IPV6 );
		}
		if ( ! self::in_any_cidr( $packed, array( '2000::/3' ) ) ) {
			return false;
		}
		return ! self::in_any_cidr( $packed, self::BLOCKED_IPV6 );
	}

	/**
	 * Check whether a string is a syntactically valid IPv4 or IPv6 literal.
	 *
	 * @param mixed $value Value to test.
	 * @return bool
	 */
	public static function is_ip( $value ) {
		return is_string( $value ) && '' !== $value && false === strpos( $value, '%' ) && false !== filter_var( $value, FILTER_VALIDATE_IP );
	}

	/**
	 * Check an address against several CIDR ranges.
	 *
	 * @param string   $packed Packed binary address.
	 * @param string[] $cidrs CIDR strings.
	 * @return bool
	 */
	private static function in_any_cidr( $packed, $cidrs ) {
		foreach ( $cidrs as $cidr ) {
			list( $base, $bits ) = explode( '/', $cidr );
			$base                = inet_pton( $base );
			$bits                = (int) $bits;
			if ( false === $base || strlen( $base ) !== strlen( $packed ) ) {
				continue;
			}
			$bytes = intdiv( $bits, 8 );
			$rest  = $bits % 8;
			if ( $bytes && 0 !== strncmp( $packed, $base, $bytes ) ) {
				continue;
			}
			if ( 0 === $rest ) {
				return true;
			}
			$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
			if ( ( ord( $packed[ $bytes ] ) & $mask ) === ( ord( $base[ $bytes ] ) & $mask ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check whether a hostname uses a reserved private suffix.
	 *
	 * @param string $host Normalised hostname.
	 * @return bool
	 */
	private static function has_private_suffix( $host ) {
		foreach ( self::PRIVATE_SUFFIXES as $suffix ) {
			if ( $host === $suffix || str_ends_with( $host, '.' . $suffix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Replace a non-ASCII host in a URL with its ASCII (punycode) form so cURL and the pin agree.
	 *
	 * @param string $url Clean URL.
	 * @param string $raw_host Host as found in the URL.
	 * @param string $ascii_host Normalised ASCII host.
	 * @return string
	 */
	private static function ascii_host_url( $url, $raw_host, $ascii_host ) {
		if ( strtolower( trim( $raw_host, '[]' ) ) === $ascii_host || self::is_ip( $ascii_host ) ) {
			return $url;
		}
		$position = strpos( $url, '//' );
		$start    = false === $position ? false : stripos( $url, $raw_host, $position + 2 );
		if ( false === $start ) {
			return $url;
		}
		return substr( $url, 0, $start ) . $ascii_host . substr( $url, $start + strlen( $raw_host ) );
	}

	/**
	 * Resolve a hostname to IP addresses with a hard timeout and a short-lived cache.
	 *
	 * The returned list is what the HTTP request is pinned to, so validation and connection always agree.
	 *
	 * @param string $host Normalised ASCII hostname.
	 * @param float  $timeout Time, in seconds, the UDP lookups may take. The operating-system fallback resolver, when
	 *                        allowed, is only started within this time; it cannot be stopped once started.
	 * @param bool   $allow_native Whether the operating-system resolver may be used when UDP DNS is unusable.
	 * @return string[]|\WP_Error
	 */
	public static function resolve_host( $host, $timeout = self::DNS_TIMEOUT, $allow_native = true ) {
		$timeout = min( 10.0, max( 0.1, (float) $timeout ) );
		$key     = self::DNS_CACHE_PREFIX . md5( $host );
		$cached  = get_transient( $key );
		if ( is_array( $cached ) && ! empty( $cached['ips'] ) && is_array( $cached['ips'] ) ) {
			return array_values( array_map( 'strval', $cached['ips'] ) );
		}
		/**
		 * Filters DNS resolution. Return an array of IP strings, a WP_Error, or null to use the built-in resolver.
		 *
		 * The returned addresses are still validated and pinned, so this cannot weaken SSRF protection.
		 *
		 * @param array|\WP_Error|null $result Pre-resolved result.
		 * @param string               $host Hostname.
		 * @param float                $timeout Time, in seconds, the lookup may take.
		 */
		$result = apply_filters( 'urlsniff_dns_resolver', null, $host, $timeout );
		if ( null === $result ) {
			$result = self::query_dns( $host, $timeout, $allow_native );
		}
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$result = is_array( $result ) ? $result : array();
		$ips    = array();
		foreach ( $result as $address ) {
			if ( self::is_ip( $address ) ) {
				$ips[] = $address;
			}
		}
		$ips = array_values( array_unique( $ips ) );
		if ( empty( $ips ) ) {
			return new \WP_Error( 'urlsniff_dns_failure', __( 'The host could not be resolved.', 'urlsniff' ) );
		}
		/**
		 * Filters how long (seconds) resolved addresses are cached. Use 0 to disable caching.
		 *
		 * @param int    $ttl Cache lifetime.
		 * @param string $host Hostname.
		 */
		$ttl = (int) apply_filters( 'urlsniff_dns_cache_ttl', self::DNS_CACHE_TTL, $host );
		if ( $ttl > 0 ) {
			set_transient( $key, array( 'ips' => $ips ), min( 300, $ttl ) );
		}
		return $ips;
	}

	/**
	 * Built-in resolver: UDP queries with a real timeout, falling back to the PHP resolver only when UDP is unusable.
	 *
	 * The UDP queries share one deadline. The native fallback (dns_get_record()/gethostbynamel()) cannot be
	 * time-limited: once started it takes as long as the operating system lets it. It is therefore never used when
	 * $allow_native is false (background batches), and otherwise only started while NATIVE_DNS_MIN_TIME seconds of
	 * the budget remain. That start condition does not limit how long the lookup itself takes.
	 *
	 * @param string $host ASCII hostname.
	 * @param float  $timeout Time budget, in seconds, for the UDP queries.
	 * @param bool   $allow_native Whether the operating-system resolver may be used when UDP DNS is unusable.
	 * @return string[]|\WP_Error
	 */
	private static function query_dns( $host, $timeout, $allow_native = true ) {
		$deadline = microtime( true ) + $timeout;
		$servers  = array_slice( self::nameservers(), 0, 2 );
		$result   = null;
		foreach ( $servers as $index => $server ) {
			$remaining = $deadline - microtime( true );
			if ( $remaining <= 0 ) {
				break;
			}
			// Share what is left between the servers that have not been tried yet.
			$result = self::query_udp( $host, $server, $remaining / ( count( $servers ) - $index ) );
			if ( is_array( $result ) || ( is_wp_error( $result ) && 'urlsniff_dns_nxdomain' === $result->get_error_code() ) ) {
				break;
			}
		}
		if ( null !== $result ) {
			return $result;
		}
		if ( ! $allow_native ) {
			return new \WP_Error( 'urlsniff_dns_unbounded', __( 'The DNS servers could not be queried with a time limit (no usable answer over UDP), and background scans do not use the operating system resolver because its lookups cannot be time-limited. Use Recheck to check this URL manually.', 'urlsniff' ) );
		}
		/**
		 * Filters the minimum remaining budget (seconds) required before the native resolver fallback is used.
		 *
		 * @param float  $minimum Minimum remaining time.
		 * @param string $host Hostname.
		 */
		$minimum = max( 0.0, (float) apply_filters( 'urlsniff_native_dns_min_time', self::NATIVE_DNS_MIN_TIME, $host ) );
		if ( $deadline - microtime( true ) < $minimum ) {
			return new \WP_Error( 'urlsniff_dns_timeout', __( 'The DNS lookup timed out.', 'urlsniff' ) );
		}
		return self::query_native( $host );
	}

	/**
	 * Read configured nameservers.
	 *
	 * @return string[]
	 */
	private static function nameservers() {
		/**
		 * Filters the nameservers used by the built-in resolver (array of IP literals).
		 *
		 * @param string[]|null $servers Nameservers or null to read /etc/resolv.conf.
		 */
		$servers = apply_filters( 'urlsniff_dns_nameservers', null );
		if ( null === $servers ) {
			$servers = array();
			if ( is_readable( '/etc/resolv.conf' ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads the local resolver configuration, not a remote URL.
				$config = file_get_contents( '/etc/resolv.conf', false, null, 0, 8192 );
				if ( is_string( $config ) && preg_match_all( '/^\s*nameserver\s+(\S+)/mi', $config, $matches ) ) {
					$servers = $matches[1];
				}
			}
		}
		return array_values(
			array_filter(
				(array) $servers,
				static function ( $server ) {
					return is_string( $server ) && false === strpos( $server, '%' ) && false !== filter_var( $server, FILTER_VALIDATE_IP );
				}
			)
		);
	}

	/**
	 * Resolve A and AAAA records over UDP using a non-blocking socket and an absolute deadline.
	 *
	 * @param string $host ASCII hostname.
	 * @param string $server Nameserver IP.
	 * @param float  $timeout Timeout in seconds.
	 * @return string[]|\WP_Error|null Null when UDP cannot be used (the caller falls back to the PHP resolver).
	 */
	public static function query_udp( $host, $server, $timeout ) {
		$port    = (int) apply_filters( 'urlsniff_dns_port', 53 );
		$address = false !== strpos( $server, ':' ) ? '[' . $server . ']' : $server;
		$socket  = @stream_socket_client( 'udp://' . $address . ':' . $port, $errno, $errstr, 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions -- A raw UDP socket gives a real DNS timeout; failure returns null and is handled by the caller.
		if ( ! $socket ) {
			return null;
		}
		stream_set_blocking( $socket, false );
		$ids = array(
			1  => random_int( 1, 32767 ),
			28 => random_int( 32768, 65535 ),
		);
		foreach ( $ids as $type => $id ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UDP socket write.
			if ( false === fwrite( $socket, self::build_query( $host, $type, $id ) ) ) {
				fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				return null;
			}
		}
		$pending  = array_flip( $ids );
		$ips      = array();
		$rcode    = 0;
		$deadline = microtime( true ) + $timeout;
		while ( $pending ) {
			$remaining = $deadline - microtime( true );
			if ( $remaining <= 0 ) {
				break;
			}
			$read   = array( $socket );
			$write  = null;
			$except = null;
			$ready  = stream_select( $read, $write, $except, (int) floor( $remaining ), (int) ( ( $remaining - floor( $remaining ) ) * 1000000 ) );
			if ( ! $ready ) {
				break;
			}
			$data = fread( $socket, 4096 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- UDP socket read.
			if ( ! is_string( $data ) || strlen( $data ) < 12 ) {
				continue;
			}
			$id = unpack( 'n', $data )[1];
			if ( ! isset( $pending[ $id ] ) ) {
				continue;
			}
			$parsed = self::parse_response( $data, $id, $host, $pending[ $id ] );
			if ( null === $parsed ) {
				continue;
			}
			if ( $parsed['truncated'] ) {
				fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				return null;
			}
			unset( $pending[ $id ] );
			$rcode = max( $rcode, $parsed['rcode'] );
			$ips   = array_merge( $ips, $parsed['ips'] );
		}
		fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$ips = array_values( array_unique( $ips ) );
		if ( $ips ) {
			return $ips;
		}
		if ( 3 === $rcode ) {
			return new \WP_Error( 'urlsniff_dns_nxdomain', __( 'The domain name does not exist.', 'urlsniff' ) );
		}
		if ( $pending ) {
			return new \WP_Error( 'urlsniff_dns_timeout', __( 'The DNS lookup timed out.', 'urlsniff' ) );
		}
		return new \WP_Error( 'urlsniff_dns_failure', __( 'The host could not be resolved.', 'urlsniff' ) );
	}

	/**
	 * Build a DNS query packet.
	 *
	 * @param string $host ASCII hostname.
	 * @param int    $type Record type (1 = A, 28 = AAAA).
	 * @param int    $id Transaction identifier.
	 * @return string
	 */
	public static function build_query( $host, $type, $id ) {
		$packet = pack( 'nnnnnn', $id, 0x0100, 1, 0, 0, 0 );
		foreach ( explode( '.', $host ) as $label ) {
			$packet .= chr( strlen( $label ) ) . $label;
		}
		return $packet . "\0" . pack( 'nn', $type, 1 );
	}

	/**
	 * Parse a DNS response, returning null for anything that is not a well-formed answer to our question.
	 *
	 * @param string $data Raw response.
	 * @param int    $id Expected transaction identifier.
	 * @param string $host Expected question name.
	 * @param int    $type Expected question type.
	 * @return array|null Array with rcode, truncated and ips, or null when invalid.
	 */
	public static function parse_response( $data, $id, $host, $type ) {
		if ( strlen( $data ) < 12 ) {
			return null;
		}
		$header = unpack( 'nid/nflags/nqd/nan', $data );
		if ( $header['id'] !== $id || ! ( $header['flags'] & 0x8000 ) || 1 !== $header['qd'] ) {
			return null;
		}
		$offset = 12;
		$qname  = self::read_name( $data, $offset );
		if ( null === $qname || strlen( $data ) < $offset + 4 ) {
			return null;
		}
		$question = unpack( 'ntype/nclass', substr( $data, $offset, 4 ) );
		$offset  += 4;
		if ( strtolower( $qname ) !== $host || $question['type'] !== $type || 1 !== $question['class'] ) {
			return null;
		}
		$result = array(
			'rcode'     => $header['flags'] & 0x000F,
			'truncated' => (bool) ( $header['flags'] & 0x0200 ),
			'ips'       => array(),
		);
		$count  = min( $header['an'], 64 );
		for ( $i = 0; $i < $count; $i++ ) {
			if ( null === self::read_name( $data, $offset ) || strlen( $data ) < $offset + 10 ) {
				return $result;
			}
			$record  = unpack( 'ntype/nclass/Nttl/nlength', substr( $data, $offset, 10 ) );
			$offset += 10;
			if ( strlen( $data ) < $offset + $record['length'] ) {
				return $result;
			}
			$rdata   = substr( $data, $offset, $record['length'] );
			$offset += $record['length'];
			if ( 1 === $record['class'] && ( ( 1 === $record['type'] && 4 === $record['length'] ) || ( 28 === $record['type'] && 16 === $record['length'] ) ) ) {
				$result['ips'][] = inet_ntop( $rdata );
			}
		}
		return $result;
	}

	/**
	 * Read a (possibly compressed) DNS name, advancing the offset past it.
	 *
	 * @param string $data Packet.
	 * @param int    $offset Current offset (by reference).
	 * @return string|null
	 */
	private static function read_name( $data, &$offset ) {
		$length = strlen( $data );
		$labels = array();
		$cursor = $offset;
		$jumped = false;
		$jumps  = 0;
		while ( true ) {
			if ( $cursor >= $length ) {
				return null;
			}
			$size = ord( $data[ $cursor ] );
			if ( 0 === $size ) {
				if ( ! $jumped ) {
					$offset = $cursor + 1;
				}
				return implode( '.', $labels );
			}
			if ( 0xC0 === ( $size & 0xC0 ) ) {
				if ( $cursor + 1 >= $length || ++$jumps > 16 ) {
					return null;
				}
				$pointer = ( ( $size & 0x3F ) << 8 ) | ord( $data[ $cursor + 1 ] );
				if ( ! $jumped ) {
					$offset = $cursor + 2;
				}
				$jumped = true;
				$cursor = $pointer;
				continue;
			}
			if ( $size > 63 || $cursor + 1 + $size > $length ) {
				return null;
			}
			$labels[] = substr( $data, $cursor + 1, $size );
			$cursor  += 1 + $size;
		}
	}

	/**
	 * Fallback resolver using PHP's native functions (not interruptible; used only when UDP is unusable).
	 *
	 * @param string $host ASCII hostname.
	 * @return string[]|\WP_Error
	 */
	private static function query_native( $host ) {
		$ips = array();
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Converts resolver warnings into a handled failure.
		set_error_handler( static fn() => true );
		try {
			$records = function_exists( 'dns_get_record' ) ? dns_get_record( $host . '.', DNS_A | DNS_AAAA ) : array();
			foreach ( (array) $records as $record ) {
				if ( isset( $record['ip'] ) ) {
					$ips[] = $record['ip'];
				} elseif ( isset( $record['ipv6'] ) ) {
					$ips[] = $record['ipv6'];
				}
			}
			if ( empty( $ips ) ) {
				$resolved = gethostbynamel( $host . '.' );
				$ips      = is_array( $resolved ) ? $resolved : array();
			}
		} finally {
			restore_error_handler();
		}
		if ( empty( $ips ) ) {
			return new \WP_Error( 'urlsniff_dns_failure', __( 'The host could not be resolved.', 'urlsniff' ) );
		}
		return $ips;
	}

	/**
	 * Default elapsed-time budget for one check, in seconds.
	 *
	 * @return float
	 */
	public static function check_time_budget() {
		/**
		 * Filters the elapsed-time budget (seconds) shared by every DNS lookup and redirect hop of one check.
		 *
		 * @param float $budget Budget in seconds.
		 */
		return min( 60.0, max( self::MIN_HOP_TIME, (float) apply_filters( 'urlsniff_check_time_budget', (float) self::CHECK_TIME_BUDGET ) ) );
	}

	/**
	 * Check a URL while validating every redirect destination.
	 *
	 * Every hop (the first request and each redirect) goes through the same prepare() + send() path, and all hops
	 * share one deadline: `$settings['deadline']` (a microtime(true) timestamp) when the caller has one, otherwise
	 * now + check_time_budget(). When the remaining time is too short for another DNS lookup or request the check
	 * stops without sending anything further and returns a result flagged `deferred`.
	 *
	 * @param string $url URL to request.
	 * @param array  $settings Request settings: timeout, optional deadline, and native_dns (false forbids the
	 *                         operating-system resolver, which cannot be time-limited; background batches pass false).
	 * @param bool   $allow_internal Whether the configured site origin may be private.
	 * @return array
	 */
	public static function check( $url, $settings = array(), $allow_internal = false ) {
		$allow_native = ! isset( $settings['native_dns'] ) || false !== $settings['native_dns'];
		$timeout      = isset( $settings['timeout'] ) ? min( 15, max( 3, absint( $settings['timeout'] ) ) ) : 8;
		$deadline     = microtime( true ) + self::check_time_budget();
		if ( isset( $settings['deadline'] ) && is_numeric( $settings['deadline'] ) ) {
			$deadline = min( $deadline, (float) $settings['deadline'] );
		}
		$current = $url;
		for ( $hop = 0; $hop <= self::MAX_REDIRECTS; $hop++ ) {
			$remaining = $deadline - microtime( true );
			if ( $remaining < self::MIN_HOP_TIME ) {
				return self::failure( $current, self::budget_error() );
			}
			$local_request = $allow_internal && Scanner::is_internal( $current ) && self::is_local_install_host( trim( (string) wp_parse_url( $current, PHP_URL_HOST ), '[]' ) );
			$dns_budget    = min( (float) self::DNS_TIMEOUT, $remaining );
			$prepared      = self::prepare( $current, $local_request, $dns_budget, $allow_native );
			if ( is_wp_error( $prepared ) ) {
				// A lookup cut short by the shared budget is a budget problem, not evidence about the host.
				if ( 'urlsniff_dns_timeout' === $prepared->get_error_code() && $dns_budget < self::DNS_TIMEOUT ) {
					return self::failure( $current, self::budget_error() );
				}
				return self::failure( $current, $prepared );
			}
			$remaining = $deadline - microtime( true );
			if ( $remaining < self::MIN_HOP_TIME ) {
				return self::failure( $current, self::budget_error() );
			}
			$request_timeout = min( (float) $timeout, $remaining );
			$response        = self::send( $prepared, $request_timeout );
			if ( is_wp_error( $response ) ) {
				if ( $request_timeout < $timeout && $deadline - microtime( true ) < self::MIN_HOP_TIME && ! in_array( $response->get_error_code(), array( 'urlsniff_pinning_unavailable', 'urlsniff_unexpected_peer' ), true ) ) {
					return self::failure( $current, self::budget_error() );
				}
				return self::failure( $current, $response );
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
				$location = wp_remote_retrieve_header( $response, 'location' );
				if ( is_array( $location ) ) {
					// Repeated Location headers come back as an array; follow the first one.
					$location = reset( $location );
				}
				$location = is_string( $location ) ? trim( $location ) : '';
				if ( '' === $location || self::MAX_REDIRECTS === $hop ) {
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
	 * Convert a validation or transport error into a check result.
	 *
	 * @param string    $url URL being checked.
	 * @param \WP_Error $error Error.
	 * @return array
	 */
	private static function failure( $url, $error ) {
		$code = $error->get_error_code();
		if ( 'urlsniff_dns_nxdomain' === $code ) {
			$status = 'broken';
		} elseif ( in_array( $code, array( 'urlsniff_invalid_url', 'urlsniff_invalid_host', 'urlsniff_private_host', 'urlsniff_blocked_port', 'urlsniff_pinning_unavailable', 'urlsniff_unexpected_peer' ), true ) ) {
			$status = 'blocked';
		} else {
			$status = 'error';
		}
		$result = array(
			'code'      => 0,
			'final_url' => $url,
			'status'    => $status,
			'error'     => $error->get_error_message(),
		);
		if ( self::TIME_BUDGET_ERROR === $code ) {
			$result['deferred'] = true;
		}
		return $result;
	}

	/**
	 * Error used when a check runs out of time before its next DNS lookup or request.
	 *
	 * @return \WP_Error
	 */
	private static function budget_error() {
		return new \WP_Error( self::TIME_BUDGET_ERROR, __( 'The check did not finish within UrlSniff\'s time limit, so it was stopped before sending another request.', 'urlsniff' ) );
	}

	/**
	 * Send one GET request through the guarded, DNS-pinned path.
	 *
	 * Every request UrlSniff makes (the first hop and each redirect) uses this method. The request may reach the
	 * network only when all of these hold, in this order:
	 *
	 * 1. pinning_supported(): cURL with CURLOPT_RESOLVE is available and no HTTP proxy applies.
	 * 2. requests.before_request: the transport is forced to cURL; a proxy added by other code aborts the request.
	 * 3. curl.before_send, the last hook before curl_exec(): the handle is confirmed to be this request's handle and
	 *    to target the validated host and port, then the pin and connection limits are installed and every option
	 *    is confirmed. Any failure neutralises the handle, so curl_exec() fails before any DNS lookup or connection.
	 * 4. Any other transport is refused before its socket opens.
	 *
	 * After the response, the connected peer must be one of the validated addresses (secondary safeguard).
	 *
	 * @param array $prepared Result of prepare().
	 * @param float $timeout Request timeout in seconds.
	 * @return array|\WP_Error
	 */
	private static function send( $prepared, $timeout ) {
		$supported = self::pinning_supported( $prepared['request_url'] );
		if ( is_wp_error( $supported ) ) {
			return $supported;
		}
		$token = wp_generate_uuid4();
		$args  = array(
			'method'              => 'GET',
			'timeout'             => max( 0.5, (float) $timeout ),
			'redirection'         => 0,
			'limit_response_size' => 1024,
			'headers'             => array(
				'Range'      => 'bytes=0-0',
				'User-Agent' => 'UrlSniff/' . URLSNIFF_VERSION . '; ' . home_url( '/' ),
			),
			// UrlSniff validates and pins the destination itself; core's check would add an untimed second DNS lookup.
			'reject_unsafe_urls'  => false,
			// Identifies this request to the guards below. It is a request argument, never a header, so it is not sent.
			'urlsniff_guard'      => $token,
		);

		$guard            = new \stdClass();
		$guard->in_flight = true;
		$guard->handle    = null;
		$guard->pinned    = false;
		$guard->error     = null;
		$guard->real_send = false;

		$fail = static function ( $message ) use ( $guard ) {
			if ( null === $guard->error ) {
				$guard->error = new \WP_Error( 'urlsniff_pinning_unavailable', $message );
			}
		};

		// Step 2: force the cURL transport and refuse proxies for this request.
		$before_request = static function ( &$url, &$headers, &$data, &$type, &$options ) use ( $guard, $prepared, $fail ) {
			unset( $headers, $data, $type );
			if ( ! $guard->in_flight || ! is_array( $options ) || ! is_string( $url ) || ! self::url_targets( $url, $prepared['host'], $prepared['port'] ) ) {
				return;
			}
			$options['transport'] = \WpOrg\Requests\Transport\Curl::class;
			if ( ! empty( $options['proxy'] ) ) {
				$fail( self::requirement_message( 'proxy' ) );
			}
		};

		// Identify the cURL handle WordPress creates for this request (matched by the guard token).
		$identify = static function ( $handle, $request = null ) use ( $guard, $token ) {
			if ( $guard->in_flight && is_array( $request ) && isset( $request['urlsniff_guard'] ) && is_string( $request['urlsniff_guard'] ) && hash_equals( $token, $request['urlsniff_guard'] ) ) {
				$guard->handle = $handle;
			}
		};

		// Step 3: on the last hook before curl_exec(), install and confirm the pin or neutralise the handle.
		$before_send = static function ( $handle ) use ( $guard, $prepared, $fail ) {
			if ( ! $guard->in_flight ) {
				return;
			}
			if ( null === $guard->handle ) {
				// A cURL request is about to run while this one is in flight, but this request's handle was never
				// identified. Refuse rather than risk sending it unpinned.
				$fail( __( 'UrlSniff could not confirm which HTTP request it was sending, so the request was not sent.', 'urlsniff' ) );
				self::neutralise( $handle );
				return;
			}
			if ( $handle !== $guard->handle ) {
				return;
			}
			if ( null === $guard->error ) {
				$installed = self::install_pin( $handle, $prepared['host'], $prepared['port'], $prepared['pin'], ! empty( $prepared['resolve'] ) );
				if ( is_wp_error( $installed ) ) {
					$fail( $installed->get_error_message() );
				} else {
					$guard->pinned = true;
				}
			}
			if ( null !== $guard->error ) {
				$guard->pinned = false;
				self::neutralise( $handle );
			}
		};

		// Step 4: any non-cURL transport would connect without the pin; make its socket address unusable.
		$block_socket = static function ( &$remote_socket ) use ( $guard, $fail ) {
			if ( ! $guard->in_flight ) {
				return;
			}
			$fail( self::requirement_message( 'curl' ) );
			$remote_socket = 'urlsniff-blocked://0';
		};

		// Runs last: if nobody short-circuited the request, a real transport will send it.
		$observe = static function ( $preempt ) use ( $guard ) {
			$guard->real_send = false === $preempt;
			return $preempt;
		};

		add_action( 'requests-requests.before_request', $before_request, PHP_INT_MAX, 5 );
		add_action( 'http_api_curl', $identify, PHP_INT_MAX, 2 );
		add_action( 'requests-curl.before_send', $before_send, PHP_INT_MAX, 1 );
		add_action( 'requests-fsockopen.remote_socket', $block_socket, PHP_INT_MAX, 1 );
		add_filter( 'pre_http_request', $observe, PHP_INT_MAX );
		try {
			$response = wp_remote_request( $prepared['request_url'], $args );
		} finally {
			$guard->in_flight = false;
			remove_action( 'requests-requests.before_request', $before_request, PHP_INT_MAX );
			remove_action( 'http_api_curl', $identify, PHP_INT_MAX );
			remove_action( 'requests-curl.before_send', $before_send, PHP_INT_MAX );
			remove_action( 'requests-fsockopen.remote_socket', $block_socket, PHP_INT_MAX );
			remove_filter( 'pre_http_request', $observe, PHP_INT_MAX );
		}
		if ( null !== $guard->error ) {
			return $guard->error;
		}
		if ( ! $guard->real_send ) {
			// Another filter answered without any transport running, so UrlSniff sent nothing.
			return $response;
		}
		if ( ! $guard->pinned || ! $guard->handle instanceof \CurlHandle ) {
			// Secondary safeguard: a transport ran without the confirmed pin. Discard and refuse further requests.
			self::$pinning_failed = true;
			return new \WP_Error( 'urlsniff_pinning_unavailable', __( 'The HTTP transport did not allow DNS pinning, so the result was discarded and further requests are blocked.', 'urlsniff' ) );
		}
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		// Secondary safeguard: confirm the socket really connected to one of the validated addresses.
		try {
			$peer = curl_getinfo( $guard->handle, CURLINFO_PRIMARY_IP ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- Read-only check of the connected peer on the handle WordPress exposes via http_api_curl.
		} catch ( \Throwable $e ) {
			$peer = '';
		}
		if ( ! is_string( $peer ) || ! self::ip_in_list( $peer, $prepared['pin'] ) ) {
			return new \WP_Error( 'urlsniff_unexpected_peer', __( 'The connection did not use the validated address, so the result was discarded.', 'urlsniff' ) );
		}
		return $response;
	}

	/**
	 * Install the DNS pin and connection limits on a cURL handle and confirm every option.
	 *
	 * The handle must already target the validated host and port. Nothing is installed unless all inputs are
	 * valid, and the result is an error as soon as any option is refused, so the caller can neutralise the handle.
	 *
	 * @param \CurlHandle $handle cURL handle.
	 * @param string      $host Validated host (hostname, or an IP literal when $resolve is false).
	 * @param int         $port Validated port.
	 * @param string[]    $ips Validated addresses the connection may use.
	 * @param bool        $resolve Whether to install CURLOPT_RESOLVE (false for IP-literal URLs).
	 * @return true|\WP_Error
	 */
	public static function install_pin( $handle, $host, $port, $ips, $resolve = true ) {
		if ( ! $handle instanceof \CurlHandle ) {
			return self::pin_error( __( 'no cURL handle', 'urlsniff' ) );
		}
		$host  = strtolower( trim( (string) $host, '[]' ) );
		$port  = (int) $port;
		$ips   = array_values( (array) $ips );
		$valid = array_filter( $ips, array( self::class, 'is_ip' ) );
		if ( $port < 1 || $port > 65535 || ! $ips || count( $valid ) !== count( $ips ) ) {
			return self::pin_error( __( 'invalid pinned address', 'urlsniff' ) );
		}
		if ( $resolve ? ( self::is_ip( $host ) || self::validate_hostname( $host ) !== $host ) : ( ! self::is_ip( $host ) || ! self::ip_in_list( $host, $ips ) ) ) {
			return self::pin_error( __( 'invalid pinned host', 'urlsniff' ) );
		}
		try {
			$target = curl_getinfo( $handle, CURLINFO_EFFECTIVE_URL ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- Reads the URL the handle is about to request.
		} catch ( \Throwable $e ) {
			$target = '';
		}
		if ( ! is_string( $target ) || ! self::url_targets( $target, $host, $port ) ) {
			return self::pin_error( __( 'the request does not target the validated host', 'urlsniff' ) );
		}
		$options = array();
		if ( $resolve ) {
			$addresses = array_map(
				static function ( $ip ) {
					return false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip;
				},
				$ips
			);
			$options[] = array( CURLOPT_RESOLVE, array( $host . ':' . $port . ':' . implode( ',', $addresses ) ) );
		}
		// A direct connection is required: an empty proxy also overrides proxy environment variables.
		$options[] = array( CURLOPT_PROXY, '' );
		if ( defined( 'CURLOPT_CONNECT_TO' ) ) {
			$options[] = array( CURLOPT_CONNECT_TO, array() );
		}
		$options[] = array( CURLOPT_FOLLOWLOCATION, false );
		$options[] = array( CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS );
		$options[] = array( CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS );
		$setopt    = self::$setopt ?? 'curl_setopt';
		foreach ( $options as $option ) {
			try {
				$applied = call_user_func( $setopt, $handle, $option[0], $option[1] );
			} catch ( \Throwable $e ) {
				$applied = false;
			}
			if ( true !== $applied ) {
				return self::pin_error( __( 'a required cURL option was refused', 'urlsniff' ) );
			}
		}
		return true;
	}

	/**
	 * Backward-compatible wrapper around install_pin().
	 *
	 * @param \CurlHandle $handle cURL handle.
	 * @param string      $host Host being requested.
	 * @param int         $port Port being requested.
	 * @param string[]    $ips Validated addresses to connect to.
	 * @return bool Whether the pin was installed and confirmed.
	 */
	public static function pin_handle( $handle, $host, $port, $ips ) {
		return true === self::install_pin( $handle, $host, $port, $ips, ! self::is_ip( trim( (string) $host, '[]' ) ) );
	}

	/**
	 * Build the error returned when a pin cannot be installed.
	 *
	 * @param string $detail Short reason.
	 * @return \WP_Error
	 */
	private static function pin_error( $detail ) {
		/* translators: %s: short technical reason. */
		return new \WP_Error( 'urlsniff_pinning_unavailable', sprintf( __( 'DNS pinning could not be confirmed (%s), so the request was not sent.', 'urlsniff' ), $detail ) );
	}

	/**
	 * Make a cURL handle fail before any DNS lookup or connection.
	 *
	 * Disabling every protocol and replacing the URL makes curl_exec() reject the request while parsing it. Uses
	 * curl_setopt() directly (never the replaceable setter) because this is the safety net.
	 *
	 * @param mixed $handle cURL handle.
	 * @return void
	 * @throws \WpOrg\Requests\Exception Only if the handle cannot be neutralised at all (last resort).
	 */
	private static function neutralise( $handle ) {
		$neutralised = false;
		if ( $handle instanceof \CurlHandle ) {
			$blockers = array(
				CURLOPT_PROTOCOLS => 0,
				CURLOPT_URL       => 'urlsniff-blocked:',
			);
			foreach ( $blockers as $option => $value ) {
				try {
					$neutralised = curl_setopt( $handle, $option, $value ) || $neutralised; // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Blocks an unpinned request before it is sent.
				} catch ( \Throwable $e ) {
					unset( $e );
				}
			}
		}
		if ( ! $neutralised ) {
			// Last resort: abort the transport. WordPress converts this into a WP_Error before anything is sent.
			throw new \WpOrg\Requests\Exception( 'UrlSniff refused to send an unpinned request.', 'urlsniff_pinning' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal exception, converted to a WP_Error by WordPress.
		}
	}

	/**
	 * Whether a URL targets the given host and port.
	 *
	 * @param string $url URL.
	 * @param string $host Expected host (hostname or IP literal).
	 * @param int    $port Expected port.
	 * @return bool
	 */
	private static function url_targets( $url, $host, $port ) {
		$parts = wp_parse_url( (string) $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
			return false;
		}
		$scheme = strtolower( $parts['scheme'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return false;
		}
		$url_port = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );
		if ( (int) $port !== $url_port ) {
			return false;
		}
		$url_host = strtolower( rtrim( trim( $parts['host'], '[]' ), '.' ) );
		$expected = strtolower( rtrim( trim( (string) $host, '[]' ), '.' ) );
		if ( self::is_ip( $url_host ) || self::is_ip( $expected ) ) {
			return self::is_ip( $url_host ) && self::ip_in_list( $url_host, array( $expected ) );
		}
		return '' !== $url_host && $url_host === $expected;
	}

	/**
	 * Confirm this server can guarantee DNS pinning; otherwise the request must not be sent.
	 *
	 * @param string $url Request URL.
	 * @return true|\WP_Error
	 */
	private static function pinning_supported( $url ) {
		$issue = self::transport_issue( $url );
		if ( '' === $issue && self::$pinning_failed ) {
			$issue = __( 'An earlier request ignored DNS pinning, so UrlSniff stopped sending requests for the rest of this run.', 'urlsniff' );
		}
		/**
		 * Filters whether DNS pinning is available. Intended for tests and hosts with unusual transports.
		 * It can only switch pinning off; it cannot enable requests when the requirements are not met.
		 *
		 * @param bool $available Whether pinning is available.
		 */
		if ( '' === $issue && ! apply_filters( 'urlsniff_pinning_available', true ) ) {
			$issue = self::requirement_message( 'curl' );
		}
		return '' === $issue ? true : new \WP_Error( 'urlsniff_pinning_unavailable', $issue );
	}

	/**
	 * Describe why this server cannot send DNS-pinned requests, or return an empty string when it can.
	 *
	 * Shared by the request path and the dashboard dependency notice, so both always say the same thing.
	 *
	 * @param string $url Optional URL; without one the check covers any HTTPS destination.
	 * @return string
	 */
	public static function transport_issue( $url = '' ) {
		if ( ! function_exists( 'curl_init' ) || ! function_exists( 'curl_exec' ) || ! function_exists( 'curl_version' ) || ! defined( 'CURLOPT_RESOLVE' ) || ! class_exists( '\WpOrg\Requests\Transport\Curl' ) ) {
			return self::requirement_message( 'curl' );
		}
		$version = self::$curl_version ?? curl_version();
		if ( ! is_array( $version ) || ! isset( $version['version_number'] ) || (int) $version['version_number'] < self::MIN_CURL_VERSION ) {
			return self::requirement_message( 'curl_version' );
		}
		$https = '' === $url || 0 === stripos( (string) $url, 'https://' );
		if ( ! \WpOrg\Requests\Transport\Curl::test( $https ? array( 'ssl' => true ) : array() ) ) {
			return self::requirement_message( 'curl' );
		}
		if ( class_exists( '\WP_HTTP_Proxy' ) ) {
			$proxy = new \WP_HTTP_Proxy();
			if ( $proxy->is_enabled() && ( '' === $url || $proxy->send_through_proxy( $url ) ) ) {
				return self::requirement_message( 'proxy' );
			}
		}
		return '';
	}

	/**
	 * Server conditions that do not block checks but change how some of them end, as buyer-facing messages.
	 *
	 * @return string[]
	 */
	public static function environment_issues() {
		$issues = array();
		foreach ( self::PROXY_ENV as $name ) {
			$value = getenv( $name );
			if ( is_string( $value ) && '' !== trim( $value ) ) {
				$issues[] = self::requirement_message( 'env_proxy' );
				break;
			}
		}
		if ( ! self::nameservers() && ! has_filter( 'urlsniff_dns_resolver' ) ) {
			$issues[] = self::requirement_message( 'dns' );
		}
		$limit = (int) ini_get( 'max_execution_time' );
		if ( $limit > 0 && $limit < Scanner::MIN_WORKER_TIME ) {
			$issues[] = self::requirement_message( 'exec_time' );
		}
		return $issues;
	}

	/**
	 * Buyer-facing text for an unmet hosting requirement. The user guide and readme use the same wording.
	 *
	 * @param string $requirement Requirement key: curl, curl_version, proxy, env_proxy, dns or exec_time.
	 * @return string
	 */
	public static function requirement_message( $requirement ) {
		if ( 'curl_version' === $requirement ) {
			return __( 'UrlSniff needs libcurl (the library behind PHP cURL) version 7.59.0 or newer. Older versions can silently ignore the address pinning that keeps checks away from private networks, so until cURL is updated every check is shown as Blocked and no request is sent. Ask your host to update cURL.', 'urlsniff' );
		}
		if ( 'env_proxy' === $requirement ) {
			return __( 'The server environment defines an HTTP proxy (HTTP_PROXY, HTTPS_PROXY or ALL_PROXY). UrlSniff does not use it and connects directly, so each check connects only to the addresses it validated. If your host allows outbound connections only through that proxy, checks fail with a connection Error. Ask your host for direct outbound HTTP/HTTPS access.', 'urlsniff' );
		}
		if ( 'exec_time' === $requirement ) {
			/* translators: 1: PHP max_execution_time in seconds, 2: minimum seconds UrlSniff needs. */
			return sprintf( __( 'PHP\'s max_execution_time is %1$d seconds. Background scans need at least %2$d seconds (30 or more is recommended) because WordPress and cron startup use part of it; with less, a scan is stopped with an error and the results saved so far are kept. Ask your host to raise it.', 'urlsniff' ), (int) ini_get( 'max_execution_time' ), Scanner::MIN_WORKER_TIME );
		}
		if ( 'dns' === $requirement ) {
			return __( 'UrlSniff could not read this server\'s DNS settings (/etc/resolv.conf). Background scans only use DNS lookups that UrlSniff can time-limit, so they record hostname checks as Error. Use Recheck to check a URL manually, or ask your host to make /etc/resolv.conf readable.', 'urlsniff' );
		}
		if ( 'proxy' === $requirement ) {
			return __( 'WordPress is configured to send requests through an HTTP proxy (WP_PROXY_HOST). UrlSniff needs a direct outbound connection so each check connects only to the addresses it validated. Checks that would use the proxy are shown as Blocked and are not sent. Ask your host for direct outbound HTTP/HTTPS access.', 'urlsniff' );
		}
		return __( 'UrlSniff needs the PHP cURL extension (with SSL support for HTTPS links) to check links safely. Until it is available, every check is shown as Blocked and no request is sent. Ask your host to enable PHP cURL.', 'urlsniff' );
	}

	/**
	 * Check whether an address is in a list, comparing normalised binary forms.
	 *
	 * @param string   $ip Address.
	 * @param string[] $addresses Addresses.
	 * @return bool
	 */
	private static function ip_in_list( $ip, $addresses ) {
		if ( ! self::is_ip( $ip ) ) {
			return false;
		}
		$packed = inet_pton( $ip );
		foreach ( $addresses as $candidate ) {
			if ( self::is_ip( $candidate ) && inet_pton( $candidate ) === $packed ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Determine whether a host belongs to a private local WordPress origin.
	 *
	 * @param string $host Host to inspect.
	 * @return bool
	 */
	private static function is_local_install_host( $host ) {
		$host = strtolower( rtrim( trim( (string) $host, '[]' ), '.' ) );
		if ( 'localhost' === $host || str_ends_with( $host, '.localhost' ) ) {
			return true;
		}
		if ( filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return self::in_any_cidr( inet_pton( $host ), array( '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8' ) );
		}
		if ( ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return false;
		}
		$packed = inet_pton( $host );
		return false !== $packed && ( inet_pton( '::1' ) === $packed || 0xfc === ( ord( $packed[0] ) & 0xfe ) );
	}
}
