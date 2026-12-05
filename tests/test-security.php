<?php
/**
 * UrlSniff security, statistics, history and AJAX tests.
 *
 * @package UrlSniff
 */

use UrlSniff\Database;
use UrlSniff\Url_Checker;

/**
 * Covers SSRF protection, scan statistics, the history page and AJAX permissions.
 *
 * @package UrlSniff
 */
class UrlSniff_Security_Test extends WP_Ajax_UnitTestCase {
	/**
	 * Hosts the fake resolver should answer for.
	 *
	 * @var array
	 */
	private $dns = array();

	/**
	 * Number of real HTTP requests attempted.
	 *
	 * @var int
	 */
	private $http_calls = 0;

	/**
	 * Install the fake resolver and clean tables.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		global $wpdb;
		$this->dns        = array();
		$this->http_calls = 0;
		add_filter( 'urlsniff_dns_resolver', array( $this, 'fake_dns' ), 10, 2 );
		add_filter( 'urlsniff_dns_cache_ttl', '__return_zero' );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::history_table_name() ) );
		delete_option( 'urlsniff_scan_state' );
		delete_option( 'urlsniff_scan_lock' );
	}

	/**
	 * Fake resolver driven by $this->dns.
	 *
	 * @param mixed  $result Existing result.
	 * @param string $host Hostname.
	 * @return mixed
	 */
	public function fake_dns( $result, $host ) {
		unset( $result );
		return $this->dns[ $host ] ?? new WP_Error( 'urlsniff_dns_nxdomain', 'nx' );
	}

	/**
	 * Count requests that reach the HTTP layer.
	 *
	 * @return mixed
	 */
	public function count_http() {
		++$this->http_calls;
		return array(
			'headers'  => array(),
			'body'     => '',
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'cookies'  => array(),
			'filename' => null,
		);
	}

	/**
	 * IPv4 and IPv6 private, reserved and mapped ranges are all blocked.
	 *
	 * @return void
	 */
	public function test_private_and_reserved_ip_detection_for_ipv4_and_ipv6() {
		$blocked = array( '127.0.0.1', '10.1.1.1', '172.16.0.1', '192.168.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', '::', 'fc00::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', '2001:db8::1', '2002:7f00:1::', 'garbage', '' );
		foreach ( $blocked as $ip ) {
			$this->assertFalse( Url_Checker::is_public_ip( $ip ), $ip );
		}
		foreach ( array( '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111', '::ffff:8.8.8.8' ) as $ip ) {
			$this->assertTrue( Url_Checker::is_public_ip( $ip ), $ip );
		}
	}

	/**
	 * Hostname length and syntax limits.
	 *
	 * @return void
	 */
	public function test_hostname_validation() {
		$this->assertWPError( Url_Checker::validate_hostname( str_repeat( 'a', 64 ) . '.example.com' ) );
		$this->assertWPError( Url_Checker::validate_hostname( implode( '.', array_fill( 0, 40, 'abcdefg' ) ) ) );
		$this->assertWPError( Url_Checker::validate_hostname( '2130706433' ) );
		$this->assertWPError( Url_Checker::validate_hostname( '0x7f.1' ) );
		$this->assertWPError( Url_Checker::validate_hostname( 'bad host.example' ) );
		$this->assertSame( 'example.com', Url_Checker::validate_hostname( 'EXAMPLE.com.' ) );
		$this->assertWPError( Url_Checker::validate( 'http://' . implode( '.', array_fill( 0, 40, 'abcdefg' ) ) . '/' ) );
		$this->assertWPError( Url_Checker::validate( 'http://user:pass@example.org/' ) );
		$this->assertWPError( Url_Checker::validate( 'http://example.org:22/' ) );
	}

	/**
	 * A manipulated DNS response with any private address blocks the host.
	 *
	 * @return void
	 */
	public function test_manipulated_dns_answers_cannot_bypass_private_ip_protection() {
		$this->dns = array(
			'public.test'  => array( '93.184.216.34' ),
			'private.test' => array( '10.0.0.5' ),
			'mixed.test'   => array( '93.184.216.34', '192.168.1.10' ),
			'v6.test'      => array( '93.184.216.34', 'fd00::1' ),
			'mapped.test'  => array( '::ffff:127.0.0.1' ),
			'meta.test'    => array( '169.254.169.254' ),
		);
		$this->assertSame( 'http://public.test/', Url_Checker::validate( 'http://public.test/' ) );
		foreach ( array( 'private', 'mixed', 'v6', 'mapped', 'meta' ) as $name ) {
			$result = Url_Checker::validate( 'http://' . $name . '.test/' );
			$this->assertWPError( $result, $name );
			$this->assertSame( 'urlsniff_private_host', $result->get_error_code(), $name );
		}
	}

	/**
	 * The validated address list is what the request is pinned to, and later DNS changes cannot alter it.
	 *
	 * @return void
	 */
	public function test_prepared_request_is_pinned_to_the_validated_addresses() {
		$this->dns = array( 'pin.test' => array( '93.184.216.34', '2606:4700:4700::1111' ) );
		$prepared  = Url_Checker::prepare( 'https://pin.test/path' );
		$this->assertIsArray( $prepared );
		$this->assertSame( array( '93.184.216.34', '2606:4700:4700::1111' ), $prepared['pin'] );
		$this->assertSame( 443, $prepared['port'] );
		$this->dns = array( 'pin.test' => array( '127.0.0.1' ) );
		$this->assertSame( array( '93.184.216.34', '2606:4700:4700::1111' ), $prepared['pin'], 'A prepared request is immutable.' );
		$this->assertWPError( Url_Checker::prepare( 'https://pin.test/path' ), 'A later rebound answer is validated again.' );
	}

	/**
	 * Resolution failures and timeouts fail closed and are never cached.
	 *
	 * @return void
	 */
	public function test_dns_failure_and_timeout_fail_closed() {
		add_filter(
			'urlsniff_dns_resolver',
			static function () {
				return new WP_Error( 'urlsniff_dns_timeout', 'timeout' );
			},
			20
		);
		add_filter( 'urlsniff_dns_cache_ttl', static fn() => 60, 20 );
		$result = Url_Checker::prepare( 'http://slow.test/' );
		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_dns_timeout', $result->get_error_code() );
		$this->assertFalse( get_transient( Url_Checker::DNS_CACHE_PREFIX . md5( 'slow.test' ) ) );
		$check = Url_Checker::check( 'http://slow.test/' );
		$this->assertSame( 'error', $check['status'] );
		$this->assertSame( 0, $check['code'] );
	}

	/**
	 * A successful lookup is cached briefly and the cached value is still validated.
	 *
	 * @return void
	 */
	public function test_dns_results_are_cached_briefly() {
		$this->dns = array( 'cache.test' => array( '93.184.216.34' ) );
		add_filter( 'urlsniff_dns_cache_ttl', static fn() => 60, 20 );
		$this->assertSame( array( '93.184.216.34' ), Url_Checker::resolve_host( 'cache.test' ) );
		$this->dns = array();
		$this->assertSame( array( '93.184.216.34' ), Url_Checker::resolve_host( 'cache.test' ) );
		set_transient( Url_Checker::DNS_CACHE_PREFIX . md5( 'poisoned.test' ), array( 'ips' => array( '10.0.0.1' ) ), 60 );
		$this->assertWPError( Url_Checker::validate( 'http://poisoned.test/' ), 'Cached private addresses are still rejected.' );
	}

	/**
	 * Without a pinnable transport the request is not sent at all.
	 *
	 * @return void
	 */
	public function test_request_is_not_sent_when_dns_pinning_is_unavailable() {
		$this->dns = array( 'nopin.test' => array( '93.184.216.34' ) );
		add_filter( 'urlsniff_pinning_available', '__return_false' );
		add_filter( 'pre_http_request', array( $this, 'count_http' ) );
		$result = Url_Checker::check( 'http://nopin.test/' );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertSame( 0, $this->http_calls );
	}

	/**
	 * NXDOMAIN is reported as broken; private destinations as blocked.
	 *
	 * @return void
	 */
	public function test_check_status_mapping_for_dns_and_private_hosts() {
		$this->assertSame( 'broken', Url_Checker::check( 'http://missing.test/' )['status'] );
		$this->assertSame( 'blocked', Url_Checker::check( 'http://127.0.0.1/' )['status'] );
		$this->assertSame( 'blocked', Url_Checker::check( 'http://[::1]/' )['status'] );
	}

	/**
	 * Result statistics are derived from stored rows, including the empty case.
	 *
	 * @return void
	 */
	public function test_result_statistics_reflect_stored_results() {
		$this->assertSame(
			array(
				'total'   => 0,
				'broken'  => 0,
				'healthy' => 0,
				'other'   => 0,
			),
			Database::get_result_stats()
		);
		$post = self::factory()->post->create();
		foreach ( array( 'ok', 'ok', 'broken', 'error', 'blocked' ) as $index => $status ) {
			Database::save_result(
				$post,
				array(
					'url'  => 'https://example.org/' . $index,
					'text' => 'Link',
					'type' => 'link',
				),
				array(
					'code'      => 'ok' === $status ? 200 : 0,
					'final_url' => 'https://example.org/' . $index,
					'status'    => $status,
					'error'     => '',
				)
			);
		}
		$this->assertSame(
			array(
				'total'   => 5,
				'broken'  => 1,
				'healthy' => 2,
				'other'   => 2,
			),
			Database::get_result_stats()
		);
	}

	/**
	 * Admin menu has separate Dashboard, Scan History and Settings entries.
	 *
	 * @return void
	 */
	public function test_scan_history_has_its_own_menu_item() {
		global $submenu;
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		do_action( 'admin_menu' );
		$slugs = wp_list_pluck( $submenu['urlsniff'], 2 );
		$this->assertContains( 'urlsniff', $slugs );
		$this->assertContains( 'urlsniff-history', $slugs );
		$this->assertContains( 'urlsniff-settings', $slugs );
	}

	/**
	 * Dashboard shows exactly three cards with real values; history lives on its own page.
	 *
	 * @return void
	 */
	public function test_dashboard_renders_three_cards_and_history_page_renders_history() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$post = self::factory()->post->create();
		foreach ( array( 'ok', 'ok', 'broken' ) as $index => $status ) {
			Database::save_result(
				$post,
				array(
					'url'  => 'https://example.org/p' . $index,
					'text' => 'Link',
					'type' => 'link',
				),
				array(
					'code'      => 200,
					'final_url' => 'https://example.org/p' . $index,
					'status'    => $status,
					'error'     => '',
				)
			);
		}
		Database::save_scan_history(
			array(
				'scan_id'  => wp_generate_uuid4(),
				'status'   => 'completed',
				'total'    => 1,
				'done'     => 1,
				'started'  => time() - 60,
				'finished' => time(),
			)
		);
		ob_start();
		\UrlSniff\Admin::instance()->render();
		$dashboard = ob_get_clean();
		$this->assertSame( 3, substr_count( $dashboard, 'class="urlsniff-stat urlsniff-stat-' ) );
		$this->assertMatchesRegularExpression( '/data-urlsniff-stat="total">3</', $dashboard );
		$this->assertMatchesRegularExpression( '/data-urlsniff-stat="broken">1</', $dashboard );
		$this->assertMatchesRegularExpression( '/data-urlsniff-stat="healthy">2</', $dashboard );
		$this->assertStringContainsString( 'urlsniff-icon-64.png', $dashboard );
		$this->assertStringNotContainsString( 'urlsniff-history-body', $dashboard );
		ob_start();
		\UrlSniff\Admin::instance()->render_history();
		$history = ob_get_clean();
		$this->assertStringContainsString( 'urlsniff-history-body', $history );
		$this->assertStringContainsString( 'page=urlsniff', $history );
		$this->assertStringNotContainsString( 'urlsniff-stat-total', $history );
	}

	/**
	 * Run an AJAX action as a user and decode the JSON response.
	 *
	 * @param string $action Action name without the prefix.
	 * @param array  $post Extra POST values.
	 * @param string $role User role.
	 * @param bool   $nonce Whether to send a valid nonce.
	 * @return array
	 */
	private function ajax( $action, $post = array(), $role = 'administrator', $nonce = true ) {
		wp_set_current_user( self::factory()->user->create( array( 'role' => $role ) ) );
		$_POST    = array_merge( $nonce ? array( 'nonce' => wp_create_nonce( 'urlsniff_action' ) ) : array(), $post );
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Test helper: simulates the request that the plugin's own nonce check then verifies.

		$this->_last_response = '';
		try {
			$this->_handleAjax( 'urlsniff_' . $action );
		} catch ( WPAjaxDieContinueException $e ) {
			unset( $e );
		}
		return json_decode( $this->_last_response, true );
	}

	/**
	 * Every AJAX action rejects a missing nonce.
	 *
	 * @return void
	 */
	public function test_ajax_actions_require_a_valid_nonce() {
		foreach ( array( 'start_scan', 'progress', 'history_page', 'clear_history', 'bulk_fix', 'recheck', 'unlink', 'edit_url', 'delete_result' ) as $action ) {
			$caught = false;
			try {
				$this->ajax( $action, array(), 'administrator', false );
			} catch ( WPAjaxDieStopException $e ) {
				$caught = true;
				$this->assertSame( '-1', $e->getMessage(), $action );
			}
			$this->assertTrue( $caught, $action . ' must reject requests without a nonce.' );
		}
	}

	/**
	 * Every AJAX action rejects users without manage_options.
	 *
	 * @return void
	 */
	public function test_ajax_actions_require_manage_options() {
		foreach ( array( 'start_scan', 'progress', 'history_page', 'clear_history', 'bulk_fix', 'recheck', 'unlink', 'edit_url', 'delete_result' ) as $action ) {
			$response = $this->ajax( $action, array(), 'editor' );
			$this->assertFalse( $response['success'], $action );
			$this->assertSame( 'You are not allowed to do that.', $response['data']['message'], $action );
		}
		$this->assertSame( 0, (int) $GLOBALS['wpdb']->get_var( $GLOBALS['wpdb']->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) ) );
	}

	/**
	 * The dashboard poll returns real statistics; the history view returns history instead.
	 *
	 * @return void
	 */
	public function test_progress_returns_statistics_or_history_by_view() {
		$post = self::factory()->post->create();
		Database::save_result(
			$post,
			array(
				'url'  => 'https://example.org/x',
				'text' => 'x',
				'type' => 'link',
			),
			array(
				'code'      => 404,
				'final_url' => 'https://example.org/x',
				'status'    => 'broken',
				'error'     => '',
			)
		);
		$dashboard = $this->ajax( 'progress' );
		$this->assertTrue( $dashboard['success'] );
		$this->assertSame( 1, $dashboard['data']['snapshot']['stats']['total'] );
		$this->assertSame( 1, $dashboard['data']['snapshot']['stats']['broken'] );
		$this->assertSame( 0, $dashboard['data']['snapshot']['stats']['healthy'] );
		$this->assertArrayNotHasKey( 'history', $dashboard['data'] );
		$history = $this->ajax( 'progress', array( 'view' => 'history' ) );
		$this->assertArrayHasKey( 'history', $history['data'] );
		$this->assertArrayNotHasKey( 'snapshot', $history['data'] );
	}

	/**
	 * History pagination validates its cursor and clearing keeps current results.
	 *
	 * @return void
	 */
	public function test_history_page_and_clear_history_actions() {
		for ( $i = 0; $i < 3; $i++ ) {
			Database::save_scan_history(
				array(
					'scan_id'  => wp_generate_uuid4(),
					'status'   => 'completed',
					'total'    => 1,
					'done'     => 1,
					'started'  => time() - 60,
					'finished' => time(),
				)
			);
		}
		$bad = $this->ajax( 'history_page', array( 'before' => '1; DROP TABLE x' ) );
		$this->assertFalse( $bad['success'] );
		$ok = $this->ajax( 'history_page', array( 'before' => '999999' ) );
		$this->assertTrue( $ok['success'] );
		$this->assertCount( 3, $ok['data']['history']['rows'] );
		$post = self::factory()->post->create();
		Database::save_result(
			$post,
			array(
				'url'  => 'https://example.org/keep',
				'text' => 'k',
				'type' => 'link',
			),
			array(
				'code'      => 200,
				'final_url' => 'https://example.org/keep',
				'status'    => 'ok',
				'error'     => '',
			)
		);
		$cleared = $this->ajax( 'clear_history' );
		$this->assertTrue( $cleared['success'] );
		$this->assertCount( 0, $cleared['data']['history']['rows'] );
		$this->assertSame( 1, Database::get_result_stats()['total'] );
	}

	/**
	 * Editing a link keeps percent-encoded characters intact.
	 *
	 * @return void
	 */
	public function test_edit_url_preserves_percent_encoded_characters() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://old.example.org/gone">Gone</a>' ) );
		Database::save_result(
			$post,
			array(
				'url'  => 'https://old.example.org/gone',
				'text' => 'Gone',
				'type' => 'link',
			),
			array(
				'code'      => 404,
				'final_url' => 'https://old.example.org/gone',
				'status'    => 'broken',
				'error'     => '',
			)
		);
		$id       = (int) $GLOBALS['wpdb']->get_var( $GLOBALS['wpdb']->prepare( 'SELECT id FROM %i LIMIT 1', Database::table_name() ) );
		$new      = 'https://new.example.org/caf%C3%A9?q=a%20b';
		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $id,
				'url' => wp_slash( $new ),
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertStringContainsString( $new, get_post( $post )->post_content );
	}

	/**
	 * Credentials, non-HTTP schemes and bad ids are rejected by edit_url.
	 *
	 * @return void
	 */
	public function test_edit_url_rejects_unsafe_values() {
		foreach ( array( 'javascript:alert(1)', 'https://user:pw@example.org/', 'ftp://example.org/', '' ) as $url ) {
			$response = $this->ajax(
				'edit_url',
				array(
					'id'  => '1',
					'url' => $url,
				)
			);
			$this->assertFalse( $response['success'], $url );
		}
	}

	/**
	 * CSV cells that could execute as spreadsheet formulas are neutralised.
	 *
	 * @return void
	 */
	public function test_csv_export_neutralises_formula_cells() {
		$method = new ReflectionMethod( \UrlSniff\Admin::class, 'csv_safe' );
		$method->setAccessible( true );
		$admin = \UrlSniff\Admin::instance();
		foreach ( array( '=HYPERLINK("x")', '+1+1', '-2+3', '@SUM(A1)', "\t=1", "\r=1", ' =1' ) as $value ) {
			$this->assertSame( "'" . $value, $method->invoke( $admin, $value ), $value );
		}
		$this->assertSame( 'https://example.org/', $method->invoke( $admin, 'https://example.org/' ) );
	}
}
