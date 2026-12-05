<?php
/**
 * Minimal fake DNS server for the standalone SSRF tests. Usage: php fake-dns-server.php PORT
 *
 * @package UrlSniff
 */

// phpcs:ignoreFile -- Test helper, not shipped in the plugin package.

$port   = (int) ( $argv[1] ?? 0 );
$socket = stream_socket_server( 'udp://127.0.0.1:' . $port, $errno, $errstr, STREAM_SERVER_BIND );
if ( ! $socket ) {
	fwrite( STDERR, "bind failed: $errstr\n" );
	exit( 1 );
}
$zones = array(
	'ok.test'        => array( 'A' => array( '93.184.216.34' ), 'AAAA' => array( '2606:2800:220:1:248:1893:25c8:1946' ) ),
	'private.test'   => array( 'A' => array( '10.0.0.5' ) ),
	'mixed.test'     => array( 'A' => array( '93.184.216.34', '192.168.1.10' ) ),
	'v6private.test' => array( 'A' => array( '93.184.216.34' ), 'AAAA' => array( 'fd00::1' ) ),
	'mapped.test'    => array( 'AAAA' => array( '::ffff:127.0.0.1' ) ),
	'cname.test'     => array( 'CNAME' => 'ok.test', 'A' => array( '93.184.216.35' ) ),
	'trunc.test'     => array( 'TC' => true ),
	'nx.test'        => null,
);
while ( true ) {
	$data = stream_socket_recvfrom( $socket, 512, 0, $peer );
	if ( false === $data || strlen( $data ) < 17 ) {
		continue;
	}
	$id = unpack( 'n', $data )[1];
	$o  = 12;
	$labels = array();
	while ( 0 !== ord( $data[ $o ] ) ) {
		$len      = ord( $data[ $o ] );
		$labels[] = substr( $data, $o + 1, $len );
		$o       += $len + 1;
	}
	$question = substr( $data, 12, $o + 1 + 4 - 12 );
	$qtype    = unpack( 'n', substr( $data, $o + 1, 2 ) )[1];
	$name     = strtolower( implode( '.', $labels ) );
	if ( 'silent.test' === $name ) {
		continue;
	}
	$rid = $id;
	if ( 'badid.test' === $name ) {
		$rid = ( $id + 1 ) & 0xFFFF;
	}
	$answers = '';
	$count   = 0;
	$rcode   = 0;
	$flags   = 0x8180;
	if ( ! array_key_exists( $name, $zones ) || null === $zones[ $name ] ) {
		$rcode = 3;
	} elseif ( ! empty( $zones[ $name ]['TC'] ) ) {
		$flags |= 0x0200;
	} else {
		$zone = $zones[ $name ];
		if ( isset( $zone['CNAME'] ) ) {
			$target = '';
			foreach ( explode( '.', $zone['CNAME'] ) as $l ) {
				$target .= chr( strlen( $l ) ) . $l;
			}
			$target  .= "\0";
			$answers .= "\xC0\x0C" . pack( 'nnNn', 5, 1, 60, strlen( $target ) ) . $target;
			++$count;
		}
		$type_name = 1 === $qtype ? 'A' : 'AAAA';
		foreach ( $zone[ $type_name ] ?? array() as $ip ) {
			$raw      = inet_pton( $ip );
			$answers .= "\xC0\x0C" . pack( 'nnNn', $qtype, 1, 60, strlen( $raw ) ) . $raw;
			++$count;
		}
	}
	$response = pack( 'nnnnnn', $rid, $flags | $rcode, 1, $count, 0, 0 ) . $question . $answers;
	stream_socket_sendto( $socket, $response, 0, $peer );
}
