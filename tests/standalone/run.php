<?php
/**
 * Dependency-free SSRF test runner for UrlSniff\Url_Checker (no WordPress or PHPUnit required).
 *
 * Usage: php tests/standalone/run.php
 *
 * It stubs the few WordPress functions the checker needs, starts a fake DNS server and a local HTTP
 * server, and exercises the real resolver, parser, validator and cURL pinning code.
 *
 * @package UrlSniff
 */

// phpcs:ignoreFile -- Test harness, not shipped in the plugin package.

define( 'ABSPATH', __DIR__ . '/' );
define( 'URLSNIFF_VERSION', 'test' );

$GLOBALS['filters']    = array();
$GLOBALS['transients'] = array();

class WP_Error {
	private $code;
	private $message;
	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->message;
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function __( $text ) {
	return $text;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function esc_url_raw( $url ) {
	return $url;
}
function home_url() {
	return 'http://home.example/';
}
function add_filter_stub( $name, $callback ) {
	$GLOBALS['filters'][ $name ] = $callback;
}
function apply_filters( $name, $value, ...$args ) {
	return isset( $GLOBALS['filters'][ $name ] ) ? $GLOBALS['filters'][ $name ]( $value, ...$args ) : $value;
}
function get_transient( $key ) {
	$item = $GLOBALS['transients'][ $key ] ?? null;
	return $item && $item[1] > time() ? $item[0] : false;
}
function set_transient( $key, $value, $ttl ) {
	$GLOBALS['transients'][ $key ] = array( $value, time() + $ttl );
	return true;
}
// Url_Checker only calls Scanner::is_internal() for the trusted local-origin exception.
eval( 'namespace UrlSniff; final class Scanner { public static function is_internal( $url ) { return 0 === strpos( $url, "http://localhost/" ); } }' );

// Stand-in for the WordPress Requests cURL transport, which transport_issue() consults.
eval( 'namespace WpOrg\Requests\Transport; final class Curl { public static function test( $capabilities = array() ) { return true; } }' );

require dirname( __DIR__, 2 ) . '/includes/class-url-checker.php';

use UrlSniff\Url_Checker;

$passed = 0;
$failed = 0;
function check( $label, $condition ) {
	global $passed, $failed;
	if ( $condition ) {
		++$passed;
		echo "  ok   $label\n";
	} else {
		++$failed;
		echo "  FAIL $label\n";
	}
}
function code( $value ) {
	return is_wp_error( $value ) ? $value->get_error_code() : 'none';
}

// ---------------------------------------------------------------- IP classification.
echo "IP classification\n";
$blocked = array(
	'0.0.0.0', '0.1.2.3', '10.1.2.3', '100.64.0.1', '100.127.255.254', '127.0.0.1', '127.255.255.254', '169.254.169.254', '172.16.0.1', '172.31.255.255',
	'192.0.0.1', '192.0.2.1', '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.1', '203.0.113.9', '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',
	'::', '::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '64:ff9b::a00:1', '64:ff9b:1::1', '100::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1', 'ff02::1',
	'2001:db8::1', '2001::1', '2001:1::1', '3fff::1', '2002:7f00:1::', '2002:a00:1::1', '2002:c0a8:101::1', '1::1', '4000::1', '::2', '2620:4f:8000::1',
	'not-an-ip', '', '1.2.3', '1.2.3.4.5', '999.1.1.1', 'fe80::1%eth0', '0177.0.0.1', '2130706433',
);
foreach ( $blocked as $ip ) {
	check( "blocks '$ip'", false === Url_Checker::is_public_ip( $ip ) );
}
$allowed = array( '8.8.8.8', '93.184.216.34', '1.1.1.1', '172.15.255.255', '172.32.0.1', '100.63.255.255', '100.128.0.1', '198.17.255.255', '198.20.0.1', '2606:4700:4700::1111', '2a00:1450:4001::200e', '::ffff:8.8.8.8', '64:ff9b::808:808', '2002:808:808::1', '2001:4860:4860::8888' );
foreach ( $allowed as $ip ) {
	check( "allows '$ip'", true === Url_Checker::is_public_ip( $ip ) );
}

// ---------------------------------------------------------------- Hostname validation.
echo "Hostname validation\n";
$bad_hosts = array(
	'', '.', '..', 'a..b', '-bad.example.com', 'bad-.example.com', 'exa mple.com', "exa\nmple.com", 'ex$ample.com', 'example.com/path', 'user@example.com',
	str_repeat( 'a', 64 ) . '.example.com',
	implode( '.', array_fill( 0, 40, 'abcdefg' ) ),
	'127.1', '0x7f.1', '2130706433', '0177.0.0.1', '1.2.3.4.5', 'example.123', 'foo.0x41', '[::1', '[zzzz]', '[1.2.3.4]',
);
foreach ( $bad_hosts as $host ) {
	check( 'rejects ' . json_encode( strlen( $host ) > 40 ? substr( $host, 0, 20 ) . '…(' . strlen( $host ) . ')' : $host ), is_wp_error( Url_Checker::validate_hostname( $host ) ) );
}
check( 'accepts 253-char name', ! is_wp_error( Url_Checker::validate_hostname( implode( '.', array( str_repeat( 'a', 63 ), str_repeat( 'b', 63 ), str_repeat( 'c', 63 ), str_repeat( 'd', 61 ) ) ) ) ) );
check( 'rejects 254-char name', is_wp_error( Url_Checker::validate_hostname( implode( '.', array( str_repeat( 'a', 63 ), str_repeat( 'b', 63 ), str_repeat( 'c', 63 ), str_repeat( 'd', 62 ) ) ) ) ) );
check( 'lowercases and strips one trailing dot', 'example.com' === Url_Checker::validate_hostname( 'ExAmPle.COM.' ) );
check( 'accepts underscore label', 'my_bucket.example.com' === Url_Checker::validate_hostname( 'my_bucket.example.com' ) );
check( 'accepts xn-- punycode', 'xn--mnchen-3ya.de' === Url_Checker::validate_hostname( 'xn--mnchen-3ya.de' ) );
check( 'converts IDN to punycode', ! function_exists( 'idn_to_ascii' ) || 'xn--mnchen-3ya.de' === Url_Checker::validate_hostname( 'münchen.de' ) );
check( 'accepts bracketed IPv6 and unwraps it', '2606:4700:4700::1111' === Url_Checker::validate_hostname( '[2606:4700:4700::1111]' ) );
check( 'accepts IPv4 literal', '8.8.8.8' === Url_Checker::validate_hostname( '8.8.8.8' ) );
check( 'accepts all-numeric non-final label', ! is_wp_error( Url_Checker::validate_hostname( '123.example.com' ) ) );

// ---------------------------------------------------------------- DNS packet parser.
echo "DNS parser\n";
$query    = Url_Checker::build_query( 'a.test', 1, 0x1234 );
$question = substr( $query, 12 );
$good     = pack( 'nnnnnn', 0x1234, 0x8180, 1, 1, 0, 0 ) . $question . "\xC0\x0C" . pack( 'nnNn', 1, 1, 60, 4 ) . inet_pton( '8.8.8.8' );
$parsed   = Url_Checker::parse_response( $good, 0x1234, 'a.test', 1 );
check( 'parses a valid A answer', is_array( $parsed ) && array( '8.8.8.8' ) === $parsed['ips'] && 0 === $parsed['rcode'] );
check( 'rejects wrong transaction id', null === Url_Checker::parse_response( $good, 0x1235, 'a.test', 1 ) );
check( 'rejects wrong question name', null === Url_Checker::parse_response( $good, 0x1234, 'b.test', 1 ) );
check( 'rejects wrong question type', null === Url_Checker::parse_response( $good, 0x1234, 'a.test', 28 ) );
check( 'rejects a query packet (QR bit unset)', null === Url_Checker::parse_response( pack( 'nnnnnn', 0x1234, 0x0100, 1, 0, 0, 0 ) . $question, 0x1234, 'a.test', 1 ) );
check( 'tolerates truncated answers without crashing', is_array( Url_Checker::parse_response( substr( $good, 0, -2 ), 0x1234, 'a.test', 1 ) ) );
check( 'rejects garbage', null === Url_Checker::parse_response( 'xx', 1, 'a.test', 1 ) );
$self_pointer = pack( 'nnnnnn', 0x1234, 0x8180, 1, 1, 0, 0 ) . $question . "\xC0" . chr( 12 + strlen( $question ) ) . pack( 'nnNn', 1, 1, 60, 4 ) . inet_pton( '8.8.8.8' );
check( 'compression loop does not hang', is_array( Url_Checker::parse_response( $self_pointer, 0x1234, 'a.test', 1 ) ) );
$nx = pack( 'nnnnnn', 0x1234, 0x8183, 1, 0, 0, 0 ) . $question;
$nx_parsed = Url_Checker::parse_response( $nx, 0x1234, 'a.test', 1 );
check( 'reports NXDOMAIN rcode', is_array( $nx_parsed ) && 3 === $nx_parsed['rcode'] );
$tc = pack( 'nnnnnn', 0x1234, 0x8380, 1, 0, 0, 0 ) . $question;
check( 'reports truncation', Url_Checker::parse_response( $tc, 0x1234, 'a.test', 1 )['truncated'] );

// ---------------------------------------------------------------- Fake DNS server + resolver.
echo "Resolver against fake DNS server (real UDP)\n";
$probe = stream_socket_server( 'udp://127.0.0.1:0', $e1, $e2, STREAM_SERVER_BIND );
$port  = (int) substr( strrchr( stream_socket_get_name( $probe, false ), ':' ), 1 );
fclose( $probe );
$dns = proc_open( array( PHP_BINARY, __DIR__ . '/fake-dns-server.php', (string) $port ), array( array( 'pipe', 'r' ), array( 'pipe', 'w' ), array( 'pipe', 'w' ) ), $pipes );
usleep( 400000 );
add_filter_stub( 'urlsniff_dns_nameservers', fn() => array( '127.0.0.1' ) );
add_filter_stub( 'urlsniff_dns_port', fn() => $port );
add_filter_stub( 'urlsniff_dns_cache_ttl', fn( $ttl ) => 0 );
// The two stubs above share one registry slot per hook name, which is exactly what we need here.

$r = Url_Checker::query_udp( 'ok.test', '127.0.0.1', 2 );
check( 'resolves A + AAAA', is_array( $r ) && in_array( '93.184.216.34', $r, true ) && in_array( '2606:2800:220:1:248:1893:25c8:1946', $r, true ) );
$r = Url_Checker::query_udp( 'cname.test', '127.0.0.1', 2 );
check( 'follows CNAME answers (final A returned)', is_array( $r ) && in_array( '93.184.216.35', $r, true ) );
check( 'NXDOMAIN is reported', 'urlsniff_dns_nxdomain' === code( Url_Checker::query_udp( 'nx.test', '127.0.0.1', 2 ) ) );
$start = microtime( true );
$r     = Url_Checker::query_udp( 'silent.test', '127.0.0.1', 1 );
$took  = microtime( true ) - $start;
check( 'silent server => timeout error', 'urlsniff_dns_timeout' === code( $r ) );
check( sprintf( 'timeout is enforced (%.2fs for a 1s budget)', $took ), $took >= 0.9 && $took < 1.6 );
$start = microtime( true );
$r     = Url_Checker::query_udp( 'badid.test', '127.0.0.1', 1 );
check( 'spoofed/mismatched transaction id is ignored => timeout', 'urlsniff_dns_timeout' === code( $r ) && ( microtime( true ) - $start ) < 1.6 );
check( 'truncated reply => null (caller falls back)', null === Url_Checker::query_udp( 'trunc.test', '127.0.0.1', 2 ) );
check( 'unusable nameserver => null or error, never a hang', ( function () {
	$s = microtime( true );
	$r = Url_Checker::query_udp( 'ok.test', '127.0.0.1', 1 );
	return microtime( true ) - $s < 2 && null !== $r;
} )() );

// ---------------------------------------------------------------- Full validation flow.
echo "prepare()/validate() end-to-end\n";
$p = Url_Checker::prepare( 'https://ok.test/page?x=1' );
check( 'public host passes and returns the validated IPs to pin', is_array( $p ) && in_array( '93.184.216.34', $p['pin'], true ) && 443 === $p['port'] && 'ok.test' === $p['host'] );
check( 'host resolving to private IPv4 is blocked', 'urlsniff_private_host' === code( Url_Checker::prepare( 'http://private.test/' ) ) );
check( 'ONE private address among public ones blocks the host (A)', 'urlsniff_private_host' === code( Url_Checker::prepare( 'http://mixed.test/' ) ) );
check( 'ONE private address among public ones blocks the host (AAAA)', 'urlsniff_private_host' === code( Url_Checker::prepare( 'http://v6private.test/' ) ) );
check( 'IPv4-mapped IPv6 answer pointing at loopback is blocked', 'urlsniff_private_host' === code( Url_Checker::prepare( 'http://mapped.test/' ) ) );
check( 'NXDOMAIN reported as urlsniff_dns_nxdomain', 'urlsniff_dns_nxdomain' === code( Url_Checker::prepare( 'http://nx.test/' ) ) );
$start = microtime( true );
check( 'DNS timeout fails closed', 'urlsniff_dns_timeout' === code( Url_Checker::prepare( 'http://silent.test/', false, 1 ) ) );
check( 'DNS timeout respects the budget', microtime( true ) - $start < 1.6 );
// Shared DNS deadline: two silent servers split one fractional budget, and the native fallback is skipped.
add_filter_stub( 'urlsniff_dns_nameservers', fn() => array( '127.0.0.1', '127.0.0.1' ) );
$start = microtime( true );
$r     = Url_Checker::resolve_host( 'silent.test', 0.6 );
$took  = microtime( true ) - $start;
check( 'two silent servers share one fractional budget => timeout', 'urlsniff_dns_timeout' === code( $r ) );
check( sprintf( 'shared DNS deadline holds (%.2fs for a 0.6s budget)', $took ), $took < 1.0 );
$native_called = false;
add_filter_stub( 'urlsniff_native_dns_min_time', function ( $min ) use ( &$native_called ) {
	$native_called = true;
	return $min;
} );
// A truncated UDP reply makes UDP unusable, which is when the native resolver would be the fallback.
$r = Url_Checker::resolve_host( 'trunc.test', 0.5 );
check( 'native fallback is not started when less than its minimum budget remains', 'urlsniff_dns_timeout' === code( $r ) && $native_called );
add_filter_stub( 'urlsniff_native_dns_min_time', fn( $min ) => 0.0 );
$r = Url_Checker::resolve_host( 'trunc.test', 0.5 );
check( 'native fallback runs when enough budget remains (control)', 'urlsniff_dns_timeout' !== code( $r ) );
add_filter_stub( 'urlsniff_native_dns_min_time', fn( $min ) => $min );
add_filter_stub( 'urlsniff_dns_nameservers', fn() => array( '127.0.0.1' ) );
foreach ( array( 'http://127.0.0.1/', 'http://[::1]/', 'http://169.254.169.254/latest/meta-data/', 'http://[::ffff:127.0.0.1]/', 'http://[fd00::1]/', 'http://10.0.0.1:80/', 'http://0.0.0.0/' ) as $url ) {
	check( "blocks literal $url", 'urlsniff_private_host' === code( Url_Checker::prepare( $url ) ) );
}
foreach ( array( 'http://2130706433/', 'http://0x7f.0.0.1/', 'http://127.1/', 'http://0177.0.0.1/', 'http://localhost/', 'http://foo.localhost/', 'http://printer.local/', 'http://db.internal/', 'file:///etc/passwd', 'gopher://example.com/', 'ftp://example.com/', 'http://user:pass@ok.test/', 'http://ok.test:22/', 'http://ok.test:65536/', 'http:///nohost', 'javascript:alert(1)', "http://ok.test/\r\nHost: evil", 'http://ok.test/a b' ) as $url ) {
	check( 'rejects ' . json_encode( $url ), is_wp_error( Url_Checker::prepare( $url ) ) );
}
check( 'allows a public IPv4 literal', ! is_wp_error( Url_Checker::prepare( 'http://93.184.216.34/' ) ) );
check( 'allows a public IPv6 literal', ! is_wp_error( Url_Checker::prepare( 'https://[2606:4700:4700::1111]/' ) ) );
check( 'allows port 8080', ! is_wp_error( Url_Checker::prepare( 'http://ok.test:8080/' ) ) );
check( 'rejects >2048-char URL', is_wp_error( Url_Checker::prepare( 'http://ok.test/' . str_repeat( 'a', 2100 ) ) ) );
check( 'rejects >253-char hostname', is_wp_error( Url_Checker::prepare( 'http://' . implode( '.', array_fill( 0, 40, 'abcdefg' ) ) . '/' ) ) );
check( 'validate() returns the URL string for public hosts', 'http://ok.test/x' === Url_Checker::validate( 'http://ok.test/x' ) );
$local = Url_Checker::prepare( 'http://localhost/page', true );
check( 'configured local origin is allowed and pinned to loopback only', is_array( $local ) && array( '127.0.0.1', '::1' ) === $local['pin'] );
check( 'local exception is off unless requested', is_wp_error( Url_Checker::prepare( 'http://localhost/page', false ) ) );

// ---------------------------------------------------------------- DNS rebinding / consistency.
echo "DNS rebinding and caching\n";
$GLOBALS['filters']['urlsniff_dns_cache_ttl'] = fn( $ttl ) => 60;
$GLOBALS['transients']                         = array();
$calls                                         = 0;
$GLOBALS['filters']['urlsniff_dns_resolver']   = function () use ( &$calls ) {
	// First lookup returns a public address, any later lookup would return an internal one (rebinding).
	return 0 === $calls++ ? array( '93.184.216.34' ) : array( '169.254.169.254' );
};
$first  = Url_Checker::prepare( 'http://rebind.test/' );
$second = Url_Checker::prepare( 'http://rebind.test/' );
check( 'first lookup is validated and pinned', is_array( $first ) && array( '93.184.216.34' ) === $first['pin'] );
check( 'cached answer keeps validation and pin identical (no second lookup)', is_array( $second ) && array( '93.184.216.34' ) === $second['pin'] && 1 === $calls );
$GLOBALS['transients'] = array();
$third                 = Url_Checker::prepare( 'http://rebind.test/' );
check( 'after cache expiry a rebound private answer is blocked', 'urlsniff_private_host' === code( $third ) );
$GLOBALS['filters']['urlsniff_dns_resolver'] = fn() => new WP_Error( 'urlsniff_dns_timeout', 'x' );
$GLOBALS['transients']                       = array();
check( 'failures are never cached', 'urlsniff_dns_timeout' === code( Url_Checker::prepare( 'http://fail.test/' ) ) && array() === $GLOBALS['transients'] );
$GLOBALS['filters']['urlsniff_dns_resolver'] = fn() => array( 'garbage', '', '8.8.8.8' );
check( 'non-IP resolver output is discarded', array( '8.8.8.8' ) === Url_Checker::resolve_host( 'junk.test' ) );
$GLOBALS['filters']['urlsniff_dns_resolver'] = fn() => array();
$GLOBALS['transients']                       = array();
check( 'empty resolver output => dns failure', 'urlsniff_dns_failure' === code( Url_Checker::resolve_host( 'empty.test' ) ) );
unset( $GLOBALS['filters']['urlsniff_dns_resolver'] );

// ---------------------------------------------------------------- Real cURL pinning.
echo "cURL pinning against a local HTTP server (real sockets)\n";
$probe = stream_socket_server( 'tcp://127.0.0.1:0' );
$hport = (int) substr( strrchr( stream_socket_get_name( $probe, false ), ':' ), 1 );
fclose( $probe );
$http = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $hport, __DIR__ . '/http-echo.php' ), array( array( 'pipe', 'r' ), array( 'pipe', 'w' ), array( 'pipe', 'w' ) ), $hpipes );
usleep( 600000 );
$fetch = function ( $url, $pin ) {
	$ch = curl_init( $url );
	curl_setopt_array( $ch, array( CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5, CURLOPT_CONNECTTIMEOUT => 3 ) );
	if ( $pin ) {
		Url_Checker::pin_handle( $ch, $pin[0], $pin[1], $pin[2] );
	}
	$body = curl_exec( $ch );
	$info = array( 'body' => $body, 'peer' => curl_getinfo( $ch, CURLINFO_PRIMARY_IP ), 'errno' => curl_errno( $ch ) );
	return $info;
};
$without = $fetch( "http://pinned.invalid:$hport/", null );
check( 'without pinning, an unresolvable name fails (control)', false === $without['body'] );
$with = $fetch( "http://pinned.invalid:$hport/", array( 'pinned.invalid', $hport, array( '127.0.0.1' ) ) );
check( 'with pinning, curl connects to the pinned address and keeps the original Host header', 'host=pinned.invalid:' . $hport === $with['body'] );
check( 'CURLINFO_PRIMARY_IP reports the pinned address', '127.0.0.1' === $with['peer'] );
$wrong_port = $fetch( "http://pinned.invalid:$hport/", array( 'pinned.invalid', $hport + 1, array( '127.0.0.1' ) ) );
check( 'pin is port-specific (wrong port => no pin => fails)', false === $wrong_port['body'] );
$multi = $fetch( "http://pinned.invalid:$hport/", array( 'pinned.invalid', $hport, array( '2001:db8::1', '127.0.0.1' ) ) );
check( 'multiple addresses (v6 first, unreachable) fall back within the pinned set', 'host=pinned.invalid:' . $hport === $multi['body'] );

// Background batches must never start the operating-system resolver, which cannot be time-limited.
add_filter_stub( 'urlsniff_native_dns_min_time', fn( $min ) => 0.0 );
$r = Url_Checker::resolve_host( 'trunc.test', 2, false );
check( 'allow_native=false: unusable UDP DNS gives an error, never a native lookup', 'urlsniff_dns_unbounded' === code( $r ) );
$r = Url_Checker::prepare( 'http://trunc.test/', false, 2, false );
check( 'prepare() passes allow_native=false down to the resolver', 'urlsniff_dns_unbounded' === code( $r ) );
add_filter_stub( 'urlsniff_native_dns_min_time', fn( $min ) => $min );
// libcurl 7.59.0 is the oldest version whose CURLOPT_RESOLVE accepts several (and bracketed IPv6) addresses.
$ver = new ReflectionProperty( Url_Checker::class, 'curl_version' );
$ver->setAccessible( true );
foreach ( array( 0x073A00 => false, 0x073B00 => true, 0x080000 => true, 0x070000 => false ) as $number => $accepted ) {
	$ver->setValue( null, array( 'version_number' => $number ) );
	check( sprintf( 'libcurl %06x is %s', $number, $accepted ? 'accepted' : 'refused before any request' ), $accepted ? '' === Url_Checker::transport_issue( 'http://x.test/' ) : Url_Checker::requirement_message( 'curl_version' ) === Url_Checker::transport_issue( 'http://x.test/' ) );
}
$ver->setValue( null, array() );
check( 'a missing libcurl version number is refused', Url_Checker::requirement_message( 'curl_version' ) === Url_Checker::transport_issue( 'http://x.test/' ) );
$ver->setValue( null, null );
check( 'the running libcurl is accepted (test host requirement)', '' === Url_Checker::transport_issue( 'http://x.test/' ) );

// install_pin(): every option must be applied and confirmed, otherwise nothing is pinned.
$handle = function ( $url ) {
	$ch = curl_init( $url );
	curl_setopt_array( $ch, array( CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5, CURLOPT_CONNECTTIMEOUT => 3 ) );
	return $ch;
};
$ch = $handle( "http://pinned.invalid:$hport/" );
check( 'install_pin confirms a valid pin', true === Url_Checker::install_pin( $ch, 'pinned.invalid', $hport, array( '127.0.0.1' ) ) );
check( 'confirmed pin connects to the pinned address', 'host=pinned.invalid:' . $hport === curl_exec( $ch ) );
check( 'install_pin rejects a host the handle does not target', is_wp_error( Url_Checker::install_pin( $handle( "http://other.invalid:$hport/" ), 'pinned.invalid', $hport, array( '127.0.0.1' ) ) ) );
check( 'install_pin rejects a non-IP pinned address', is_wp_error( Url_Checker::install_pin( $handle( "http://pinned.invalid:$hport/" ), 'pinned.invalid', $hport, array( 'evil.example' ) ) ) );
check( 'install_pin rejects an empty address list', is_wp_error( Url_Checker::install_pin( $handle( "http://pinned.invalid:$hport/" ), 'pinned.invalid', $hport, array() ) ) );
check( 'install_pin rejects a non-handle', is_wp_error( Url_Checker::install_pin( null, 'pinned.invalid', $hport, array( '127.0.0.1' ) ) ) );
check( 'install_pin for an IP literal requires the IP in the pin list', is_wp_error( Url_Checker::install_pin( $handle( "http://127.0.0.1:$hport/" ), '127.0.0.1', $hport, array( '127.0.0.2' ), false ) ) );
$seam = new ReflectionProperty( Url_Checker::class, 'setopt' );
$seam->setAccessible( true );
foreach ( array( 'refused' => fn( $h, $o, $v ) => CURLOPT_RESOLVE === $o ? false : curl_setopt( $h, $o, $v ), 'threw' => function ( $h, $o, $v ) {
	if ( CURLOPT_PROXY === $o ) {
		throw new ValueError( 'simulated' );
	}
	return curl_setopt( $h, $o, $v );
} ) as $label => $fake ) {
	$seam->setValue( null, $fake );
	$r = Url_Checker::install_pin( $handle( "http://pinned.invalid:$hport/" ), 'pinned.invalid', $hport, array( '127.0.0.1' ) );
	check( "install_pin fails when a cURL option is $label", is_wp_error( $r ) && false !== strpos( $r->get_error_message(), 'was not sent' ) );
}
$seam->setValue( null, null );
// neutralise(): a handle that could not be pinned never opens a connection.
$neutralise = new ReflectionMethod( Url_Checker::class, 'neutralise' );
$neutralise->setAccessible( true );
$ch = $handle( "http://127.0.0.1:$hport/" );
$neutralise->invoke( null, $ch );
$body = curl_exec( $ch );
check( 'neutralised handle sends nothing (no body, no peer, no connection)', false === $body && '' === (string) curl_getinfo( $ch, CURLINFO_PRIMARY_IP ) && 0 === curl_getinfo( $ch, CURLINFO_NUM_CONNECTS ) );

// ---------------------------------------------------------------- Clean up.
foreach ( array( $dns, $http ) as $process ) {
	proc_terminate( $process );
	proc_close( $process );
}
echo "\n$passed passed, $failed failed\n";
exit( $failed ? 1 : 0 );
