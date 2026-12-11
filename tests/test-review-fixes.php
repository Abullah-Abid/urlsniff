<?php
/**
 * Regression tests for the UrlSniff 1.2.0 review fixes: DNS pinning before network I/O, permalink-relative URL
 * resolution, missing PHP DOM, first-batch enqueue failures, elapsed-time budgets and hosting requirement messages.
 *
 * @package UrlSniff
 */

use UrlSniff\Admin;
use UrlSniff\Database;
use UrlSniff\Scanner;
use UrlSniff\Url_Checker;

/**
 * Covers the six issues raised in the WPBay review of UrlSniff 1.1.1.
 *
 * @package UrlSniff
 */
class UrlSniff_Review_Fixes_Test extends WP_Ajax_UnitTestCase {
	/**
	 * Fake DNS answers by host; hosts not listed resolve to a public address.
	 *
	 * @var array
	 */
	private $dns = array();

	/**
	 * Seconds the fake resolver sleeps before answering.
	 *
	 * @var float
	 */
	private $dns_delay = 0.0;

	/**
	 * Hosts looked up by the fake resolver, in order, with the timeout each lookup was given.
	 *
	 * @var array
	 */
	private $lookups = array();

	/**
	 * Requests answered by the HTTP mock: url and request arguments.
	 *
	 * @var array
	 */
	private $requests = array();

	/**
	 * URLs the HTTP mock should fail with an exception once (simulates a killed worker).
	 *
	 * @var array
	 */
	private $crash_once = array();

	/**
	 * Install the fake resolver and clean UrlSniff state.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		// The expected addresses assume this host, whatever WP_TESTS_DOMAIN the test library was installed with.
		update_option( 'home', 'http://example.org' );
		update_option( 'siteurl', 'http://example.org' );
		global $wpdb;
		$this->dns        = array();
		$this->dns_delay  = 0.0;
		$this->lookups    = array();
		$this->requests   = array();
		$this->crash_once = array();
		add_filter( 'urlsniff_dns_resolver', array( $this, 'fake_dns' ), 10, 3 );
		add_filter( 'urlsniff_dns_cache_ttl', '__return_zero' );
		Database::activate();
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::history_table_name() ) );
		delete_option( Scanner::STATE_OPTION );
		delete_option( Scanner::LOCK_OPTION );
		delete_option( 'urlsniff_schedule_error' );
		delete_option( 'urlsniff_settings' );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
	}

	/**
	 * Restore the cURL option setter and the pinning failure flag.
	 *
	 * @return void
	 */
	public function tear_down() {
		$this->set_static( 'setopt', null );
		$this->set_static( 'pinning_failed', false );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
		parent::tear_down();
	}

	/**
	 * Set a private static property of Url_Checker.
	 *
	 * @param string $name Property.
	 * @param mixed  $value Value.
	 * @return void
	 */
	private function set_static( $name, $value ) {
		$property = new ReflectionProperty( Url_Checker::class, $name );
		$property->setAccessible( true );
		$property->setValue( null, $value );
	}

	/**
	 * Fake resolver.
	 *
	 * @param mixed  $result Existing result.
	 * @param string $host Hostname.
	 * @param float  $timeout Time the lookup may take.
	 * @return mixed
	 */
	public function fake_dns( $result, $host, $timeout = 0 ) {
		unset( $result );
		$this->lookups[] = array(
			'host'    => $host,
			'timeout' => (float) $timeout,
		);
		if ( $this->dns_delay > 0 ) {
			usleep( (int) ( $this->dns_delay * 1000000 ) );
		}
		return $this->dns[ $host ] ?? array( '93.184.216.34' );
	}

	/**
	 * HTTP mock: /redirect-N on host hN.example redirects to h(N+1).example until /redirect-STOP; everything else is 200.
	 *
	 * @param mixed  $preempt Existing response.
	 * @param array  $args Request arguments.
	 * @param string $url URL.
	 * @return array
	 * @throws RuntimeException When a crash is simulated for the URL.
	 */
	public function mock_http( $preempt, $args, $url ) {
		if ( false !== $preempt ) {
			return $preempt;
		}
		$this->requests[] = array(
			'url'  => $url,
			'args' => $args,
		);
		foreach ( $this->crash_once as $index => $needle ) {
			if ( false !== strpos( $url, $needle ) ) {
				unset( $this->crash_once[ $index ] );
				throw new RuntimeException( 'Simulated worker death during ' . $url ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Test-only exception.
			}
		}
		if ( preg_match( '#/redirect-(\d+)$#', $url, $match ) ) {
			$next = (int) $match[1] + 1;
			return $this->response( 302, array( 'location' => 'http://h' . $next . '.example/redirect-' . $next ) );
		}
		if ( false !== strpos( $url, '/missing' ) ) {
			return $this->response( 404 );
		}
		return $this->response( 200 );
	}

	/**
	 * Build a mock HTTP response.
	 *
	 * @param int   $code Status code.
	 * @param array $headers Headers.
	 * @return array
	 */
	private function response( $code, $headers = array() ) {
		return array(
			'headers'  => $headers,
			'body'     => '',
			'response' => array(
				'code'    => $code,
				'message' => '',
			),
			'cookies'  => array(),
			'filename' => null,
		);
	}

	/**
	 * Run an AJAX action as an administrator and decode the JSON response.
	 *
	 * @param string $action Action name without the prefix.
	 * @param array  $post Extra POST values.
	 * @param bool   $filtered Act as a user without unfiltered_html (a regular multisite site administrator).
	 * @return array
	 */
	private function ajax( $action, $post = array(), $filtered = false ) {
		$user = self::factory()->user->create( array( 'role' => 'administrator' ) );
		// A single-site administrator has unfiltered_html, so the saved content is exactly what the plugin wrote. On multisite only a
		// super admin has it; a regular site administrator's saves are normalised by WordPress core (kses), which is covered by
		// a separate multisite test. Pass $filtered = true to act as that regular site administrator.
		if ( is_multisite() && ! $filtered ) {
			grant_super_admin( $user );
		}
		wp_set_current_user( $user );
		$_POST    = array_merge( array( 'nonce' => wp_create_nonce( 'urlsniff_action' ) ), $post );
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Test helper: the plugin verifies the nonce.

		$this->_last_response = '';
		try {
			$this->_handleAjax( 'urlsniff_' . $action );
		} catch ( WPAjaxDieContinueException $e ) {
			unset( $e );
		}
		return json_decode( $this->_last_response, true );
	}

	/**
	 * Count saved result rows.
	 *
	 * @return int
	 */
	private function result_count() {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) );
	}

	/**
	 * Saved result URLs, sorted.
	 *
	 * @return string[]
	 */
	private function result_urls() {
		global $wpdb;
		$urls = $wpdb->get_col( $wpdb->prepare( 'SELECT url FROM %i', Database::table_name() ) );
		sort( $urls );
		return $urls;
	}

	/**
	 * Save one result row and return its id.
	 *
	 * @param int    $post_id Post.
	 * @param string $url URL.
	 * @param string $status Status.
	 * @param int    $resolution URL resolution marker. Current rows also store the post address they were resolved
	 *                           against, as a scan does; legacy rows (0) store none.
	 * @param string $type Link type.
	 * @return int
	 */
	private function save_row( $post_id, $url, $status = 'broken', $resolution = Database::URL_RESOLUTION, $type = 'link' ) {
		global $wpdb;
		Database::save_result(
			$post_id,
			array(
				'url'            => $url,
				'text'           => 'Link',
				'type'           => $type,
				'url_resolution' => $resolution,
				'base'           => $resolution >= Database::URL_RESOLUTION ? Scanner::reference_base( get_post( $post_id ) ) : '',
			),
			array(
				'code'      => 'broken' === $status ? 404 : 200,
				'final_url' => $url,
				'status'    => $status,
				'error'     => '',
			)
		);
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE post_id=%d AND url=%s', Database::table_name(), $post_id, $url ) );
	}

	/**
	 * Run batches until the active scan ends (bounded).
	 *
	 * @param string $scan_id Scan identifier.
	 * @return array Final scan state.
	 */
	private function run_scan( $scan_id ) {
		for ( $batch = 0; $batch < 30; $batch++ ) {
			Scanner::instance()->process_batch( $scan_id );
			$state = get_option( Scanner::STATE_OPTION );
			if ( empty( $state['active'] ) ) {
				break;
			}
		}
		return get_option( Scanner::STATE_OPTION );
	}

	/**
	 * Create /parent/child/ pages with pretty permalinks.
	 *
	 * @param string $content Child page content.
	 * @param string $parent_slug Slug of the parent page.
	 * @return int Child page ID.
	 */
	private function nested_page( $content, $parent_slug = 'parent' ) {
		$this->set_permalink_structure( '/%postname%/' );
		$parent = self::factory()->post->create(
			array(
				'post_type'    => 'page',
				'post_name'    => $parent_slug,
				'post_title'   => 'Parent',
				'post_content' => 'No links.',
			)
		);
		$child  = self::factory()->post->create(
			array(
				'post_type'    => 'page',
				'post_name'    => 'child',
				'post_title'   => 'Child',
				'post_parent'  => $parent,
				'post_content' => $content,
			)
		);
		$this->assertSame( 'http://example.org/' . $parent_slug . '/child/', get_permalink( $child ) );
		return $child;
	}

	// ------------------------------------------------------------------ 1. DNS pinning and transport security.

	/**
	 * When a required cURL option cannot be installed, the handle is neutralised before curl_exec() connects.
	 *
	 * @return void
	 */
	public function test_failed_pin_installation_prevents_the_network_send() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		$this->set_static(
			'setopt',
			static function ( $handle, $option, $value ) {
				return CURLOPT_RESOLVE === $option ? false : curl_setopt( $handle, $option, $value ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Test seam.
			}
		);
		$handle = null;
		$sent   = 0;
		add_action(
			'http_api_curl',
			static function ( $curl ) use ( &$handle ) {
				$handle = $curl;
			},
			10,
			1
		);
		add_action(
			'requests-curl.before_send',
			static function () use ( &$sent ) {
				++$sent;
			}
		);
		$started = microtime( true );
		$result  = Url_Checker::check( 'http://pin-fails.example/page' );

		$this->assertSame( 1, $sent, 'The request reached the cURL transport.' );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertStringContainsString( 'DNS pinning could not be confirmed', $result['error'] );
		$this->assertInstanceOf( CurlHandle::class, $handle );
		$this->assertSame( 0, curl_getinfo( $handle, CURLINFO_NUM_CONNECTS ), 'No connection may be opened.' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo
		$this->assertSame( '', curl_getinfo( $handle, CURLINFO_PRIMARY_IP ), 'No peer may be contacted.' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo
		$this->assertNotSame( 0, curl_errno( $handle ), 'curl_exec() must fail before sending.' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_errno
		$this->assertLessThan( 1.0, microtime( true ) - $started );
	}

	/**
	 * An option setter that throws is treated as a failed installation too.
	 *
	 * @return void
	 */
	public function test_pin_installation_exception_prevents_the_network_send() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		$this->set_static(
			'setopt',
			static function () {
				throw new ValueError( 'refused' );
			}
		);
		$handle = null;
		add_action(
			'http_api_curl',
			static function ( $curl ) use ( &$handle ) {
				$handle = $curl;
			}
		);
		$result = Url_Checker::check( 'http://pin-throws.example/' );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertSame( 0, curl_getinfo( $handle, CURLINFO_NUM_CONNECTS ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo
	}

	/**
	 * A successful installation sets the pin and every connection limit before the request is sent.
	 *
	 * @return void
	 */
	public function test_pin_and_connection_limits_are_confirmed_before_sending() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		$recorded = array();
		$this->set_static(
			'setopt',
			static function ( $handle, $option, $value ) use ( &$recorded ) {
				$recorded[ $option ] = $value;
				return curl_setopt( $handle, $option, $value ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Test seam.
			}
		);
		$original_home = get_option( 'home' );
		// Port 1 on loopback refuses the connection, so the request ends without reaching any real service.
		update_option( 'home', 'http://localhost:1/site' );
		try {
			$result = Url_Checker::check( 'http://localhost:1/site/page', array( 'timeout' => 3 ), true );
		} finally {
			update_option( 'home', $original_home );
		}
		$this->assertSame( array( 'localhost:1:127.0.0.1,[::1]' ), $recorded[ CURLOPT_RESOLVE ] );
		$this->assertSame( '', $recorded[ CURLOPT_PROXY ] );
		$this->assertFalse( $recorded[ CURLOPT_FOLLOWLOCATION ] );
		$this->assertSame( CURLPROTO_HTTP | CURLPROTO_HTTPS, $recorded[ CURLOPT_PROTOCOLS ] );
		$this->assertSame( CURLPROTO_HTTP | CURLPROTO_HTTPS, $recorded[ CURLOPT_REDIR_PROTOCOLS ] );
		$this->assertNotSame( 'blocked', $result['status'], 'A confirmed pin lets the request proceed.' );
	}

	/**
	 * A proxy injected by other code is refused before the request is sent.
	 *
	 * @return void
	 */
	public function test_proxy_added_by_other_code_aborts_before_sending() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		add_action(
			'requests-requests.before_request',
			static function ( &$url, &$headers, &$data, &$type, &$options ) {
				unset( $url, $headers, $data, $type );
				$options['proxy'] = 'http://127.0.0.1:9';
			},
			10,
			5
		);
		$handle = null;
		add_action(
			'http_api_curl',
			static function ( $curl ) use ( &$handle ) {
				$handle = $curl;
			}
		);
		$result = Url_Checker::check( 'http://proxied.example/' );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertSame( Url_Checker::requirement_message( 'proxy' ), $result['error'] );
		$this->assertSame( 0, curl_getinfo( $handle, CURLINFO_NUM_CONNECTS ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo
	}

	/**
	 * Another transport chosen by other code is replaced by cURL, so the pin always applies.
	 *
	 * @return void
	 */
	public function test_transport_is_forced_to_curl() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		$this->set_static(
			'setopt',
			static function () {
				return false;
			}
		);
		add_action(
			'requests-requests.before_request',
			static function ( &$url, &$headers, &$data, &$type, &$options ) {
				unset( $url, $headers, $data, $type );
				$options['transport'] = \WpOrg\Requests\Transport\Fsockopen::class;
			},
			10,
			5
		);
		$curl_sends     = 0;
		$socket_attempt = 0;
		add_action(
			'requests-curl.before_send',
			static function () use ( &$curl_sends ) {
				++$curl_sends;
			}
		);
		add_action(
			'requests-fsockopen.remote_socket',
			static function () use ( &$socket_attempt ) {
				++$socket_attempt;
			}
		);
		$result = Url_Checker::check( 'http://transport.example/' );
		$this->assertSame( 1, $curl_sends );
		$this->assertSame( 0, $socket_attempt );
		$this->assertSame( 'blocked', $result['status'] );
	}

	/**
	 * The first request and every redirect hop are validated, resolved and sent through the same guarded path.
	 *
	 * @return void
	 */
	public function test_every_redirect_hop_uses_the_guarded_request_path() {
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		add_filter(
			'pre_http_request',
			function ( $preempt, $args, $url ) {
				// Stop the chain at the third host.
				return false !== strpos( $url, 'h3.example' ) ? $this->response( 200 ) : $preempt;
			},
			5,
			3
		);
		$result = Url_Checker::check( 'http://h1.example/redirect-1' );
		$this->assertSame( 'ok', $result['status'] );
		$this->assertSame( array( 'h1.example', 'h2.example', 'h3.example' ), wp_list_pluck( $this->lookups, 'host' ) );
		$this->assertCount( 2, $this->requests, 'h1 and h2 reached the mock; h3 was answered earlier.' );
		$tokens = array();
		foreach ( $this->requests as $request ) {
			$this->assertNotEmpty( $request['args']['urlsniff_guard'] );
			$this->assertSame( 0, $request['args']['redirection'] );
			$tokens[] = $request['args']['urlsniff_guard'];
		}
		$this->assertCount( 2, array_unique( $tokens ), 'Each hop is a separately guarded request.' );
	}

	/**
	 * Repeated Location headers (returned as an array) are followed through the same guarded path, and an empty
	 * Location is reported as a redirect error instead of a PHP error.
	 *
	 * @return void
	 */
	public function test_repeated_location_headers_are_handled() {
		add_filter(
			'pre_http_request',
			function ( $preempt, $args, $url ) {
				unset( $args );
				if ( false !== strpos( $url, 'dup.example' ) ) {
					return $this->response( 302, array( 'location' => array( 'http://landing.example/ok', 'http://other.example/ignored' ) ) );
				}
				if ( false !== strpos( $url, 'empty.example' ) ) {
					return $this->response( 302, array( 'location' => array() ) );
				}
				return false === $preempt ? $this->response( 200 ) : $preempt;
			},
			10,
			3
		);
		$result = Url_Checker::check( 'http://dup.example/start' );
		$this->assertSame( 'ok', $result['status'] );
		$this->assertSame( 'http://landing.example/ok', $result['final_url'] );
		$this->assertSame( array( 'dup.example', 'landing.example' ), wp_list_pluck( $this->lookups, 'host' ), 'The followed hop was resolved and validated.' );

		$empty = Url_Checker::check( 'http://empty.example/start' );
		$this->assertSame( 'redirect_error', $empty['status'] );
	}

	/**
	 * IP-literal and local-origin URLs are pinned to their validated address too.
	 *
	 * @return void
	 */
	public function test_ip_literal_and_local_origin_requests_are_pinned() {
		$literal = Url_Checker::prepare( 'http://93.184.216.34/' );
		$this->assertSame( array( '93.184.216.34' ), $literal['pin'] );
		$this->assertFalse( $literal['resolve'] );
		$original_home = get_option( 'home' );
		update_option( 'home', 'http://localhost/dev' );
		try {
			$local = Url_Checker::prepare( 'http://localhost/dev/page', true );
		} finally {
			update_option( 'home', $original_home );
		}
		$this->assertSame( array( '127.0.0.1', '::1' ), $local['pin'] );
		$this->assertTrue( $local['resolve'] );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		Url_Checker::check( 'http://93.184.216.34/' );
		$this->assertNotEmpty( $this->requests[0]['args']['urlsniff_guard'] );
	}

	/**
	 * Install_pin() refuses inputs it cannot confirm.
	 *
	 * @return void
	 */
	public function test_install_pin_rejects_unconfirmable_inputs() {
		if ( ! function_exists( 'curl_init' ) ) {
			$this->markTestSkipped( 'The PHP cURL extension is required for this test.' );
		}
		$handle = curl_init( 'http://pinned.example/' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_init
		$this->assertWPError( Url_Checker::install_pin( null, 'pinned.example', 80, array( '93.184.216.34' ) ) );
		$this->assertWPError( Url_Checker::install_pin( $handle, 'other.example', 80, array( '93.184.216.34' ) ), 'Handle must target the validated host.' );
		$this->assertWPError( Url_Checker::install_pin( $handle, 'pinned.example', 443, array( '93.184.216.34' ) ), 'Handle must target the validated port.' );
		$this->assertWPError( Url_Checker::install_pin( $handle, 'pinned.example', 80, array( 'not-an-ip' ) ) );
		$this->assertWPError( Url_Checker::install_pin( $handle, 'pinned.example', 80, array() ) );
		$this->assertTrue( Url_Checker::install_pin( $handle, 'pinned.example', 80, array( '93.184.216.34' ) ) );
	}

	// ------------------------------------------------------------------ 2. Relative URL resolution.

	/**
	 * Relative references resolve against the source post's permalink, as a browser resolves them.
	 *
	 * @return void
	 */
	public function test_relative_references_resolve_against_the_post_permalink() {
		$child = $this->nested_page( '' );
		$base  = Scanner::reference_base( get_post( $child ) );
		$this->assertSame( 'http://example.org/parent/child/', $base );
		$expected = array(
			'img.png'                  => 'http://example.org/parent/child/img.png',
			'sub/page'                 => 'http://example.org/parent/child/sub/page',
			'./same'                   => 'http://example.org/parent/child/same',
			'../sibling/'              => 'http://example.org/parent/sibling/',
			'../../top'                => 'http://example.org/top',
			'../../../../beyond-root'  => 'http://example.org/beyond-root',
			'?page=2'                  => 'http://example.org/parent/child/?page=2',
			'/root-relative'           => 'http://example.org/root-relative',
			'/a/./b/../c'              => 'http://example.org/a/c',
			'//cdn.example.org/lib.js' => 'http://cdn.example.org/lib.js',
			'https://other.example/x'  => 'https://other.example/x',
			'page.html#part'           => 'http://example.org/parent/child/page.html#part',
		);
		foreach ( $expected as $reference => $url ) {
			$this->assertSame( $url, Scanner::resolve_url( $reference, $base ), $reference );
		}
		// A permalink without a trailing slash is a "file": relative references resolve from its directory.
		$this->assertSame( 'http://example.org/parent/img.png', Scanner::resolve_url( 'img.png', 'http://example.org/parent/child' ) );
		$this->assertSame( 'http://example.org/parent/child?x=1', Scanner::resolve_url( '?x=1', 'http://example.org/parent/child?y=2' ) );
	}

	/**
	 * A scan of a nested post stores permalink-resolved URLs, including images.
	 *
	 * @return void
	 */
	public function test_scan_stores_permalink_resolved_urls() {
		$this->nested_page( '<a href="sub/page">Path</a> <a href="../sibling/">Parent</a> <a href="?page=2">Query</a> <a href="/root">Root</a> <a href="https://other.example/abs">Abs</a> <img src="img.png" alt="i"> <a href="#top">Skip</a>' );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$progress = Scanner::instance()->start();
		$this->assertNotWPError( $progress );
		$state = $this->run_scan( $progress['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertSame(
			array(
				'http://example.org/parent/child/?page=2',
				'http://example.org/parent/child/img.png',
				'http://example.org/parent/child/sub/page',
				'http://example.org/parent/sibling/',
				'http://example.org/root',
				'https://other.example/abs',
			),
			$this->result_urls()
		);
		global $wpdb;
		$this->assertSame( array( (string) Database::URL_RESOLUTION ), array_values( array_unique( $wpdb->get_col( $wpdb->prepare( 'SELECT url_resolution FROM %i', Database::table_name() ) ) ) ) );
	}

	/**
	 * Edit, unlink and bulk repair each change only the reference the result came from.
	 *
	 * @return void
	 */
	public function test_repairs_affect_only_the_intended_reference() {
		$child = $this->nested_page( '<a href="missing">A</a> <a href="/missing">B</a> <a href="../missing">C</a> <img src="missing">' );
		$a     = $this->save_row( $child, 'http://example.org/parent/child/missing' );
		$b     = $this->save_row( $child, 'http://example.org/missing' );
		$c     = $this->save_row( $child, 'http://example.org/parent/missing' );

		$edit = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $b,
				'url' => 'https://fixed.example/b',
			)
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertSame( '<a href="missing">A</a> <a href="https://fixed.example/b">B</a> <a href="../missing">C</a> <img src="missing">', get_post( $child )->post_content );

		$unlink = $this->ajax( 'unlink', array( 'id' => (string) $c ) );
		$this->assertTrue( $unlink['success'], wp_json_encode( $unlink ) );
		$this->assertSame( '<a href="missing">A</a> <a href="https://fixed.example/b">B</a> <a >C</a> <img src="missing">', get_post( $child )->post_content );

		$bulk = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => $a,
							'url' => 'https://fixed.example/a',
						),
					)
				),
			)
		);
		$this->assertTrue( $bulk['success'], wp_json_encode( $bulk ) );
		$this->assertTrue( $bulk['data']['fix_results'][0]['success'], wp_json_encode( $bulk ) );
		$this->assertSame( '<a href="https://fixed.example/a">A</a> <a href="https://fixed.example/b">B</a> <a >C</a> <img src="missing">', get_post( $child )->post_content, 'The image with the same reference is untouched.' );
		$this->assertSame( 0, $this->result_count() );
	}

	/**
	 * Rows saved by 1.1.1 (resolved against the home URL) never match a reference that now resolves elsewhere.
	 *
	 * @return void
	 */
	public function test_legacy_rows_only_match_unambiguous_references() {
		$child = $this->nested_page( '<a href="missing">A</a> <a href="/missing">B</a>' );
		// 1.1.1 stored both "missing" and "/missing" as http://example.org/missing.
		$legacy = $this->save_row( $child, 'http://example.org/missing', 'broken', 0 );
		$edit   = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $legacy,
				'url' => 'https://fixed.example/b',
			)
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertSame( '<a href="missing">A</a> <a href="https://fixed.example/b">B</a>', get_post( $child )->post_content, 'Only the root-relative reference, which resolves identically under both bases, is edited.' );

		$other  = $this->nested_page( '<a href="gone">Only relative</a>', 'other' );
		$legacy = $this->save_row( $other, 'http://example.org/gone', 'broken', 0 );
		$before = get_post( $other )->post_content;
		$result = $this->ajax( 'unlink', array( 'id' => (string) $legacy ) );
		$this->assertFalse( $result['success'] );
		$this->assertSame( 'urlsniff_result_outdated', $result['data']['code'] );
		$this->assertSame( $before, get_post( $other )->post_content );
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( $GLOBALS['wpdb']->prepare( 'SELECT COUNT(*) FROM %i WHERE id=%d', Database::table_name(), $legacy ) ), 'The legacy result is kept.' );
	}

	/**
	 * Rechecking a legacy row keeps its legacy marker, and the schema upgrade marks existing rows as legacy.
	 *
	 * @return void
	 */
	public function test_recheck_and_upgrade_keep_the_legacy_marker() {
		global $wpdb;
		$post = self::factory()->post->create();
		$id   = $this->save_row( $post, 'https://legacy.example/x', 'broken', 0 );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id=%d', Database::table_name(), $id ) );
		$this->assertNotWPError( Scanner::instance()->recheck( $row ) );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id=%d', Database::table_name(), $id ) );
		$this->assertSame( 'ok', $row->status );
		$this->assertSame( '0', (string) $row->url_resolution );
		$this->assertSame( '0', $wpdb->get_var( $wpdb->prepare( 'SELECT COLUMN_DEFAULT FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=%s', Database::table_name(), 'url_resolution' ) ) );
		$this->assertSame( Database::DB_VERSION, get_option( Database::OPTION_VERSION ) );
	}

	// ------------------------------------------------------------------ 3. Missing PHP DOM.

	/**
	 * Seed an existing audit: one result and a completed scan state.
	 *
	 * @return array{post:int,state:array}
	 */
	private function seed_previous_audit() {
		$post  = self::factory()->post->create( array( 'post_content' => '<a href="https://new.example/page">New</a>' ) );
		$state = array(
			'scan_id'          => 'previous-scan',
			'active'           => false,
			'status'           => 'completed',
			'total'            => 1,
			'done'             => 1,
			'started'          => time() - 120,
			'finished'         => time() - 60,
			'last_activity'    => time() - 60,
			'history_recorded' => true,
		);
		update_option( Scanner::STATE_OPTION, $state, false );
		$this->save_row( $post, 'https://old.example/missing' );
		return array(
			'post'  => $post,
			'state' => $state,
		);
	}

	/**
	 * A manual scan does not start without DOM, shows an actionable error and keeps the previous audit.
	 *
	 * @return void
	 */
	public function test_manual_scan_without_dom_keeps_existing_results() {
		$seed = $this->seed_previous_audit();
		add_filter( 'urlsniff_dom_available', '__return_false' );
		$response = $this->ajax( 'start_scan' );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_dom_missing', $response['data']['code'] );
		$this->assertStringContainsString( Scanner::dom_message(), $response['data']['message'] );
		$this->assertStringContainsString( 'existing results were kept', $response['data']['message'] );
		$this->assertSame( array( 'https://old.example/missing' ), $this->result_urls() );
		$this->assertSame( $seed['state'], get_option( Scanner::STATE_OPTION ) );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK ) );
	}

	/**
	 * A scheduled scan without DOM records the dependency error for the dashboard and keeps the previous audit.
	 *
	 * @return void
	 */
	public function test_scheduled_scan_without_dom_keeps_existing_results() {
		$seed = $this->seed_previous_audit();
		add_filter( 'urlsniff_dom_available', '__return_false' );
		Scanner::instance()->run_scheduled_scan();
		$this->assertStringContainsString( Scanner::dom_message(), get_option( 'urlsniff_schedule_error' ) );
		$this->assertSame( array( 'https://old.example/missing' ), $this->result_urls() );
		$this->assertSame( $seed['state'], get_option( Scanner::STATE_OPTION ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		ob_start();
		Admin::instance()->render();
		$dashboard = ob_get_clean();
		$this->assertStringContainsString( esc_html( Scanner::dom_message() ), $dashboard );
	}

	/**
	 * If DOM disappears during a scan, the scan is interrupted and the results saved so far are kept.
	 *
	 * @return void
	 */
	public function test_dom_lost_during_scan_interrupts_and_keeps_saved_results() {
		update_option( 'urlsniff_settings', array_merge( Database::default_settings(), array( 'batch_size' => 1 ) ) );
		self::factory()->post->create( array( 'post_content' => '<a href="https://first.example/a">A</a>' ) );
		self::factory()->post->create( array( 'post_content' => '<a href="https://second.example/b">B</a>' ) );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$progress = Scanner::instance()->start();
		Scanner::instance()->process_batch( $progress['scan_id'] );
		$this->assertSame( array( 'https://first.example/a' ), $this->result_urls() );
		add_filter( 'urlsniff_dom_available', '__return_false' );
		Scanner::instance()->process_batch( $progress['scan_id'] );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertFalse( $state['active'] );
		$this->assertSame( 'interrupted', $state['status'] );
		$this->assertStringContainsString( Scanner::dom_message(), $state['error'] );
		$this->assertSame( array( 'https://first.example/a' ), $this->result_urls() );
		$this->assertSame( 'interrupted', Database::get_scan_history()[0]['status'] );
		$this->assertWPError( Scanner::extract_links( '<a href="https://x.example/">x</a>' ) );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $progress['scan_id'] ) ) );
	}

	// ------------------------------------------------------------------ 4. First batch enqueue failure.

	/**
	 * Fail scheduling of scan batches.
	 *
	 * @param mixed  $preempt Existing result.
	 * @param object $event Event.
	 * @return mixed
	 */
	public function fail_batch_schedule( $preempt, $event ) {
		return isset( $event->hook ) && Scanner::BATCH_HOOK === $event->hook ? new WP_Error( 'urlsniff_test_schedule_failure', 'Test-only scheduling failure.' ) : $preempt;
	}

	/**
	 * If the first batch cannot be enqueued, the previous audit stays intact for the dashboard and the CSV export.
	 *
	 * @return void
	 */
	public function test_enqueue_failure_preserves_previous_audit_for_dashboard_and_csv() {
		$seed = $this->seed_previous_audit();
		add_filter( 'pre_schedule_event', array( $this, 'fail_batch_schedule' ), 10, 2 );
		$response = $this->ajax( 'start_scan' );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_batch_schedule_failed', $response['data']['code'] );
		$this->assertStringContainsString( 'previous results were kept', $response['data']['message'] );
		$this->assertSame( $seed['state'], get_option( Scanner::STATE_OPTION ) );
		$this->assertSame( array(), Database::get_scan_history() );

		$dashboard = $this->ajax( 'progress' );
		$this->assertSame( 'previous-scan', $dashboard['data']['scan_id'] );
		$this->assertSame( 'completed', $dashboard['data']['status'] );
		$this->assertSame( array( 'https://old.example/missing' ), wp_list_pluck( $dashboard['data']['snapshot']['rows'], 'url' ) );

		$csv      = fopen( 'php://memory', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- In-memory stream for the CSV writer.
		$exported = Admin::instance()->export_csv_to( $csv );
		rewind( $csv );
		$export = stream_get_contents( $csv );
		fclose( $csv ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$this->assertTrue( $exported );
		$this->assertStringContainsString( 'https://old.example/missing', $export );
	}

	/**
	 * Replacing an active scan: a failed enqueue leaves it running; a retry replaces it, and only the new scan writes.
	 *
	 * @return void
	 */
	public function test_retry_after_enqueue_failure_only_new_scan_writes_results() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://new.example/one">One</a> <a href="https://new.example/two">Two</a>' ) );
		$this->save_row( $post, 'https://old.example/missing' );
		$old_state = array(
			'scan_id'       => 'old-active-scan',
			'active'        => true,
			'status'        => 'scanning',
			'cursor'        => 0,
			'current_post'  => 0,
			'items'         => array(),
			'item_cursor'   => 0,
			'total'         => 1,
			'done'          => 0,
			'post_types'    => array( 'post' ),
			'started'       => time() - 30,
			'last_activity' => time(),
			'finished'      => 0,
		);
		update_option( Scanner::STATE_OPTION, $old_state, false );
		wp_schedule_single_event( time() + 60, Scanner::BATCH_HOOK, array( 'old-active-scan' ) );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );

		add_filter( 'pre_schedule_event', array( $this, 'fail_batch_schedule' ), 10, 2 );
		$failed = Scanner::instance()->start();
		remove_filter( 'pre_schedule_event', array( $this, 'fail_batch_schedule' ), 10 );
		$this->assertWPError( $failed );
		$this->assertSame( $old_state, get_option( Scanner::STATE_OPTION ), 'The running scan is not replaced.' );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( 'old-active-scan' ) ) );
		$this->assertSame( array( 'https://old.example/missing' ), $this->result_urls() );

		$retry = Scanner::instance()->start();
		$this->assertNotWPError( $retry );
		$this->assertNotSame( 'old-active-scan', $retry['scan_id'] );
		$this->assertTrue( $retry['active'] );
		$this->assertSame( 1, $this->result_count(), 'The previous results are replaced only once the first worker has passed its prerequisites.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( 'old-active-scan' ) ) );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $retry['scan_id'] ) ) );
		$this->assertSame( 'interrupted', Database::get_scan_history()[0]['status'] );

		Scanner::instance()->process_batch( 'old-active-scan' );
		$this->assertSame( 1, $this->result_count(), 'A batch of the replaced scan writes and clears nothing.' );
		$this->assertSame( $retry['scan_id'], get_option( Scanner::STATE_OPTION )['scan_id'] );

		$state = $this->run_scan( $retry['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertSame( array( 'https://new.example/one', 'https://new.example/two' ), $this->result_urls() );
	}

	// ------------------------------------------------------------------ 5. Elapsed-time budget.

	/**
	 * Slow DNS and a redirect chain share one deadline; no request is started once it is too close.
	 *
	 * @return void
	 */
	public function test_slow_dns_and_redirects_share_one_deadline() {
		$this->dns_delay = 0.6;
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$started = microtime( true );
		$result  = Url_Checker::check( 'http://h1.example/redirect-1', array( 'deadline' => microtime( true ) + 2.5 ) );
		$elapsed = microtime( true ) - $started;
		$this->assertTrue( $result['deferred'] ?? false );
		$this->assertSame( 'error', $result['status'] );
		$this->assertStringContainsString( 'time limit', $result['error'] );
		$this->assertCount( 3, $this->lookups, 'Three lookups fit in the budget.' );
		$this->assertCount( 2, $this->requests, 'The third hop is not requested after its lookup used up the budget.' );
		$this->assertLessThan( 2.5 + 0.4, $elapsed );
		foreach ( $this->lookups as $lookup ) {
			$this->assertLessThanOrEqual( 2.5, $lookup['timeout'] );
			$this->assertGreaterThan( 0, $lookup['timeout'] );
		}
	}

	/**
	 * Without an explicit deadline the filterable per-check budget applies, and DNS gets only the remaining time.
	 *
	 * @return void
	 */
	public function test_check_budget_caps_dns_and_defers_without_sending() {
		$this->dns_delay = 0.6;
		add_filter( 'urlsniff_check_time_budget', static fn() => 1.5 );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$result = Url_Checker::check( 'http://h1.example/redirect-1' );
		$this->assertTrue( $result['deferred'] ?? false );
		$this->assertCount( 0, $this->requests, 'After a 0.6s lookup less than MIN_HOP_TIME remained, so nothing was sent.' );
		$this->assertLessThanOrEqual( 1.5, $this->lookups[0]['timeout'] );
	}

	/**
	 * The non-interruptible native resolver is not started when too little of the budget remains.
	 *
	 * @return void
	 */
	public function test_native_dns_fallback_is_skipped_when_the_budget_is_short() {
		remove_filter( 'urlsniff_dns_resolver', array( $this, 'fake_dns' ), 10 );
		add_filter( 'urlsniff_dns_nameservers', '__return_empty_array' );
		$started = microtime( true );
		$result  = Url_Checker::resolve_host( 'native-fallback.invalid', 1.0 );
		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_dns_timeout', $result->get_error_code(), 'The native resolver (which would report a lookup failure) was not used.' );
		$this->assertLessThan( 0.2, microtime( true ) - $started );
	}

	/**
	 * A batch stops before its budget runs out, saves a checkpoint, schedules a continuation and resumes from it.
	 *
	 * @return void
	 */
	public function test_batch_stops_before_budget_and_resumes_from_checkpoint() {
		$this->dns_delay = 0.6;
		add_filter( 'urlsniff_batch_time_budget', static fn() => 3.0 );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/1">1</a> <a href="https://b.example/2">2</a> <a href="https://c.example/3">3</a> <a href="https://d.example/4">4</a>' ) );
		$progress = Scanner::instance()->start();

		$started = microtime( true );
		Scanner::instance()->process_batch( $progress['scan_id'] );
		$this->assertLessThan( 3.0, microtime( true ) - $started, 'The batch finished inside its budget.' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 2, $state['item_cursor'], 'Two checks fit; the third was not started.' );
		$this->assertSame( 0, $state['attempt'] );
		$this->assertSame( array( 'https://a.example/1', 'https://b.example/2' ), $this->result_urls() );
		$next = wp_next_scheduled( Scanner::BATCH_HOOK, array( $progress['scan_id'] ) );
		$this->assertNotFalse( $next );
		$this->assertLessThanOrEqual( time() + 2, $next, 'The continuation is scheduled to run right away.' );

		$started = microtime( true );
		Scanner::instance()->process_batch( $progress['scan_id'] );
		$this->assertLessThan( 3.0, microtime( true ) - $started );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'completed', $state['status'], wp_json_encode( $state ) );
		$this->assertSame( array( 'https://a.example/1', 'https://b.example/2', 'https://c.example/3', 'https://d.example/4' ), $this->result_urls() );
		$this->assertCount( 4, $this->requests, 'Every URL was requested exactly once.' );
	}

	/**
	 * A check that keeps running out of time is retried once, then recorded as an error so the scan can finish.
	 *
	 * @return void
	 */
	public function test_deferred_check_is_retried_then_recorded() {
		$this->dns_delay = 0.6;
		add_filter( 'urlsniff_check_time_budget', static fn() => 1.5 );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		self::factory()->post->create( array( 'post_content' => '<a href="http://h1.example/redirect-1">Slow</a>' ) );
		$progress = Scanner::instance()->start();

		Scanner::instance()->process_batch( $progress['scan_id'] );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 0, $state['item_cursor'] );
		$this->assertSame( 1, $state['attempt'] );
		$this->assertSame( 0, $this->result_count() );

		Scanner::instance()->process_batch( $progress['scan_id'] );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'completed', $state['status'] );
		$row = $GLOBALS['wpdb']->get_row( $GLOBALS['wpdb']->prepare( 'SELECT * FROM %i', Database::table_name() ) );
		$this->assertSame( 'error', $row->status );
		$this->assertStringContainsString( 'time limit', $row->error );
		$this->assertCount( 0, $this->requests );
	}

	/**
	 * A worker that dies mid-check leaves a consistent checkpoint; the next run retries that URL once, without duplicates.
	 *
	 * @return void
	 */
	public function test_killed_worker_resumes_from_consistent_checkpoint() {
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$this->crash_once = array( 'crash.example' );
		self::factory()->post->create( array( 'post_content' => '<a href="https://ok.example/1">1</a> <a href="https://crash.example/2">2</a> <a href="https://ok.example/3">3</a>' ) );
		$progress = Scanner::instance()->start();
		try {
			Scanner::instance()->process_batch( $progress['scan_id'] );
			$this->fail( 'The simulated worker death did not happen.' );
		} catch ( RuntimeException $e ) {
			$this->assertStringContainsString( 'Simulated worker death', $e->getMessage() );
		}
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 1, $state['item_cursor'], 'The checkpoint points at the URL that was being checked.' );
		$this->assertSame( 1, $state['attempt'] );
		$this->assertSame( array( 'https://ok.example/1' ), $this->result_urls() );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $progress['scan_id'] ) ), 'A continuation was scheduled before the network work.' );

		$state = $this->run_scan( $progress['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertSame( array( 'https://crash.example/2', 'https://ok.example/1', 'https://ok.example/3' ), $this->result_urls() );
	}

	/**
	 * The batch budget respects PHP's max_execution_time.
	 *
	 * @return void
	 */
	public function test_batch_budget_respects_max_execution_time() {
		$previous = ini_get( 'max_execution_time' );
		try {
			set_time_limit( 0 ); // Restored below.
			$this->assertSame( (float) Scanner::BATCH_TIME_BUDGET, Scanner::batch_time_budget() );
			add_filter( 'urlsniff_batch_time_budget', static fn() => 500.0 );
			$this->assertSame( 120.0, Scanner::batch_time_budget(), 'The filter cannot exceed the hard cap.' );
		} finally {
			set_time_limit( (int) $previous );
		}
	}

	/**
	 * A batch lock left by a killed worker expires after its own short TTL, not the 15-minute default.
	 *
	 * @return void
	 */
	public function test_expired_batch_lock_is_taken_over() {
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		self::factory()->post->create( array( 'post_content' => '<a href="https://lock.example/1">1</a>' ) );
		$progress = Scanner::instance()->start();
		add_option( Scanner::LOCK_OPTION, 'dead-worker|' . ( time() - 60 ) . '|50', '', false );
		$state = $this->run_scan( $progress['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertSame( array( 'https://lock.example/1' ), $this->result_urls() );
	}

	// ------------------------------------------------------------------ 6. Hosting requirements and documentation.

	/**
	 * The user guide and readme state the same requirement messages the dashboard and scan errors use.
	 *
	 * @return void
	 */
	public function test_documentation_matches_dependency_messages() {
		$guide  = file_get_contents( dirname( __DIR__ ) . '/USER-GUIDE.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$readme = file_get_contents( dirname( __DIR__ ) . '/readme.txt' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		foreach ( array( Scanner::dom_message(), Url_Checker::requirement_message( 'curl' ), Url_Checker::requirement_message( 'proxy' ) ) as $message ) {
			$this->assertStringContainsString( $message, $guide );
			$this->assertStringContainsString( $message, $readme );
		}
		$this->assertStringContainsString( 'Stable tag: ' . URLSNIFF_VERSION, $readme );
		$this->assertStringContainsString( 'UrlSniff ' . URLSNIFF_VERSION, $guide );
	}

	/**
	 * Dependency notices list exactly the unmet requirements.
	 *
	 * @return void
	 */
	public function test_dependency_issues_reflect_the_server() {
		$this->assertSame( array(), Admin::dependency_issues(), 'This test server has DOM and cURL and no proxy.' );
		add_filter( 'urlsniff_dom_available', '__return_false' );
		$issues = Admin::dependency_issues();
		$this->assertCount( 1, $issues );
		$this->assertStringStartsWith( Scanner::dom_message(), $issues[0] );
	}
}
