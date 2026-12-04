<?php
/**
 * Safe remote URL validation and bounded HTTP checks.
 *
 * Security model (SSRF / DNS rebinding):
 *
 * 1. The hostname is syntax-checked (length, labels, numeric-IP tricks).
 * 2. The hostname is resolved ONCE by UrlSniff with a hard timeout (see Url_Checker::resolve_host()).
 * 3. Every resolved address (IPv4 and IPv6) must be a public address; one private address rejects the host.
 * 4. The HTTP request is pinned to exactly those validated addresses with CURLOPT_RESOLVE, so the HTTP
 *    transport never performs its own, possibly different, DNS lookup (no time-of-check/time-of-use gap).
 * 5. If pinning cannot be guaranteed (no cURL, HTTP proxy in use) the request is NOT sent (fail closed).
 * 6. Redirects are never followed automatically; each hop repeats steps 1-5.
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
	 * Set when a transport ignored the DNS pin; later pinned requests are refused for this process.
	 *
	 * @var bool
	 */
	private static $pinning_failed = false;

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
	 * @param int    $dns_timeout DNS timeout in seconds.
	 * @return array|\WP_Error Array with url, request_url, host, port and pin (validated IPs to connect to).
	 */
	public static function prepare( $url, $allow_internal = false, $dns_timeout = self::DNS_TIMEOUT ) {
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
				'pin'         => $is_ip ? array() : array( '127.0.0.1', '::1' ),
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
		$addresses = $is_ip ? array( $host ) : self::resolve_host( $host, $dns_timeout );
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
			'pin'         => $is_ip ? array() : $addresses,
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
	 * @param int    $timeout Timeout in seconds.
	 * @return string[]|\WP_Error
	 */
	public static function resolve_host( $host, $timeout = self::DNS_TIMEOUT ) {
		$timeout = min( 10, max( 1, (int) $timeout ) );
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
		 * @param int                  $timeout Timeout in seconds.
		 */
		$result = apply_filters( 'urlsniff_dns_resolver', null, $host, $timeout );
		if ( null === $result ) {
			$result = self::query_dns( $host, $timeout );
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
	 * @param string $host ASCII hostname.
	 * @param int    $timeout Timeout in seconds.
	 * @return string[]|\WP_Error
	 */
	private static function query_dns( $host, $timeout ) {
		$servers = self::nameservers();
		$budget  = $servers ? $timeout / min( 2, count( $servers ) ) : $timeout;
		$result  = null;
		foreach ( array_slice( $servers, 0, 2 ) as $server ) {
			$result = self::query_udp( $host, $server, $budget );
			if ( is_array( $result ) || ( is_wp_error( $result ) && 'urlsniff_dns_nxdomain' === $result->get_error_code() ) ) {
				break;
			}
		}
		if ( null !== $result ) {
			return $result;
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
			$local_request = $allow_internal && Scanner::is_internal( $current ) && self::is_local_install_host( trim( (string) wp_parse_url( $current, PHP_URL_HOST ), '[]' ) );
			$prepared      = self::prepare( $current, $local_request, min( $timeout, self::DNS_TIMEOUT ) );
			if ( is_wp_error( $prepared ) ) {
				return self::failure( $current, $prepared );
			}
			$response = self::send( $prepared, $timeout );
			if ( is_wp_error( $response ) ) {
				return self::failure( $current, $response );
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
		return array(
			'code'      => 0,
			'final_url' => $url,
			'status'    => $status,
			'error'     => $error->get_error_message(),
		);
	}

	/**
	 * Send one GET request, pinned to the addresses that were validated.
	 *
	 * @param array $prepared Result of prepare().
	 * @param int   $timeout Request timeout in seconds.
	 * @return array|\WP_Error
	 */
	private static function send( $prepared, $timeout ) {
		$args = array(
			'method'              => 'GET',
			'timeout'             => $timeout,
			'redirection'         => 0,
			'limit_response_size' => 1024,
			'headers'             => array(
				'Range'      => 'bytes=0-0',
				'User-Agent' => 'UrlSniff/' . URLSNIFF_VERSION . '; ' . home_url( '/' ),
			),
			// UrlSniff validates and pins the destination itself; core's check would add an untimed second DNS lookup.
			'reject_unsafe_urls'  => false,
		);
		if ( empty( $prepared['pin'] ) ) {
			return wp_remote_request( $prepared['request_url'], $args );
		}
		$supported = self::pinning_supported( $prepared['request_url'] );
		if ( is_wp_error( $supported ) ) {
			return $supported;
		}
		$state            = new \stdClass();
		$state->ch        = null;
		$state->real_send = false;
		$apply            = static function ( $handle ) use ( $prepared, $state ) {
			$state->ch = $handle;
			self::pin_handle( $handle, $prepared['host'], $prepared['port'], $prepared['pin'] );
		};
		// Runs last: if nobody short-circuited the request, a real transport will send it.
		$observe   = static function ( $preempt ) use ( $state ) {
			$state->real_send = false === $preempt;
			return $preempt;
		};
		$only_curl = static function () {
			return array( 'curl' );
		};
		add_action( 'http_api_curl', $apply, PHP_INT_MAX, 1 );
		add_filter( 'pre_http_request', $observe, PHP_INT_MAX );
		add_filter( 'http_api_transports', $only_curl, PHP_INT_MAX );
		try {
			$response = wp_remote_request( $prepared['request_url'], $args );
		} finally {
			remove_action( 'http_api_curl', $apply, PHP_INT_MAX );
			remove_filter( 'pre_http_request', $observe, PHP_INT_MAX );
			remove_filter( 'http_api_transports', $only_curl, PHP_INT_MAX );
		}
		if ( $state->real_send && ! $state->ch instanceof \CurlHandle ) {
			// A request went out through a transport that did not apply the pin: discard it and refuse further requests.
			self::$pinning_failed = true;
			return new \WP_Error( 'urlsniff_pinning_unavailable', __( 'The HTTP transport did not allow DNS pinning, so the result was discarded and further requests are blocked.', 'urlsniff' ) );
		}
		if ( is_wp_error( $response ) || ! $state->ch instanceof \CurlHandle ) {
			return $response;
		}
		// Defence in depth: confirm the socket really connected to one of the validated addresses.
		try {
			$peer = curl_getinfo( $state->ch, CURLINFO_PRIMARY_IP ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- Read-only check of the connected peer on the handle WordPress exposes via http_api_curl.
		} catch ( \Throwable $e ) {
			$peer = '';
		}
		if ( is_string( $peer ) && '' !== $peer && ! self::ip_in_list( $peer, $prepared['pin'] ) ) {
			return new \WP_Error( 'urlsniff_unexpected_peer', __( 'The connection did not use the validated address, so the result was discarded.', 'urlsniff' ) );
		}
		return $response;
	}

	/**
	 * Apply DNS pinning and protocol limits to a cURL handle.
	 *
	 * @param \CurlHandle $handle cURL handle.
	 * @param string      $host Host being requested.
	 * @param int         $port Port being requested.
	 * @param string[]    $ips Validated addresses to connect to.
	 * @return void
	 */
	public static function pin_handle( $handle, $host, $port, $ips ) {
		$addresses = array_map(
			static function ( $ip ) {
				return false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip;
			},
			$ips
		);
		curl_setopt( $handle, CURLOPT_RESOLVE, array( $host . ':' . (int) $port . ':' . implode( ',', $addresses ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Required for DNS pinning.
		curl_setopt( $handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
		curl_setopt( $handle, CURLOPT_FOLLOWLOCATION, false ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
	}

	/**
	 * Confirm this server can guarantee DNS pinning; otherwise the request must not be sent.
	 *
	 * Uses the Requests library bundled with WordPress 6.2+ (the transport behind the WordPress HTTP API), so it
	 * works with both the legacy WP_Http_Curl transport (WordPress < 6.4) and the Requests cURL transport.
	 *
	 * @param string $url Request URL.
	 * @return true|\WP_Error
	 */
	private static function pinning_supported( $url ) {
		$error     = new \WP_Error( 'urlsniff_pinning_unavailable', __( 'Safe DNS pinning is unavailable on this server (cURL is required and HTTP proxies are not supported), so the request was not sent.', 'urlsniff' ) );
		$available = ! self::$pinning_failed && function_exists( 'curl_init' ) && defined( 'CURLOPT_RESOLVE' ) && class_exists( '\WpOrg\Requests\Transport\Curl' ) && \WpOrg\Requests\Transport\Curl::test();
		if ( $available && class_exists( '\WP_HTTP_Proxy' ) ) {
			$proxy = new \WP_HTTP_Proxy();
			/**
			 * Filters whether UrlSniff may send requests through the configured HTTP proxy.
			 * A proxy resolves DNS itself, so pinning is impossible; the default is false (fail closed).
			 *
			 * @param bool $allow Whether to allow proxied requests.
			 */
			if ( $proxy->is_enabled() && $proxy->send_through_proxy( $url ) && ! apply_filters( 'urlsniff_allow_proxied_requests', false ) ) {
				$available = false;
			}
		}
		/**
		 * Filters whether DNS pinning is available. Intended for tests and hosts with unusual transports.
		 * Returning true cannot force pinning: a transport that does not apply the pin is still detected and discarded.
		 *
		 * @param bool $available Whether pinning is available.
		 */
		return apply_filters( 'urlsniff_pinning_available', $available ) ? true : $error;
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
