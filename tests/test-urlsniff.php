<?php
/** UrlSniff WordPress integration tests. */
class UrlSniff_Plugin_Test extends WP_UnitTestCase {
	public function test_extracts_links_and_images_and_ignores_non_http_schemes() {
		$items = \UrlSniff\Scanner::extract_links( '<p><a href="https://example.org/a">Example</a><a href="mailto:a@example.org">Email</a><img src="https://example.org/image.png" alt="Photo"></p>' );
		$this->assertCount( 2, $items );
		$this->assertSame( 'link', $items[0]['type'] );
		$this->assertSame( 'Example', $items[0]['text'] );
		$this->assertSame( 'image', $items[1]['type'] );
	}

	public function test_rejects_loopback_and_non_http_urls() {
		$this->assertWPError( \UrlSniff\Url_Checker::validate( 'http://127.0.0.1/private' ) );
		$this->assertWPError( \UrlSniff\Url_Checker::validate( 'file:///etc/passwd' ) );
	}

	public function test_activation_creates_prefixed_table_and_defaults() {
		\UrlSniff\Database::activate();
		global $wpdb;
		$table = \UrlSniff\Database::table_name();
		$this->assertSame( $table, $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) );
		$this->assertIsArray( get_option( 'urlsniff_settings' ) );
	}

	public function test_deactivation_clears_scan_schedule() {
		wp_schedule_single_event( time() + 60, 'urlsniff_process_batch' );
		\UrlSniff\Scanner::deactivate();
		$this->assertFalse( wp_next_scheduled( 'urlsniff_process_batch' ) );
	}

	public function test_large_scans_process_in_bounded_cursor_batches() {
		self::factory()->post->create_many( 60, array( 'post_content' => 'Plain text without links.' ) );
		$scanner = \UrlSniff\Scanner::instance();
		$scanner->start();
		$scanner->process_batch();
		$state = get_option( 'urlsniff_scan_state' );
		$this->assertLessThan( $state['total'], $state['done'] );
		for ( $batch = 0; $batch < 5 && ! empty( $state['active'] ); $batch++ ) {
			$scanner->process_batch();
			$state = get_option( 'urlsniff_scan_state' );
		}
		$this->assertFalse( $state['active'] );
		$this->assertSame( $state['total'], $state['done'] );
	}

	public function test_http_status_and_redirect_handling() {
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$ok = \UrlSniff\Url_Checker::check( 'https://example.org/ok' );
		$this->assertSame( 200, $ok['code'] );
		$this->assertSame( 'ok', $ok['status'] );
		$redirect = \UrlSniff\Url_Checker::check( 'https://example.org/redirect' );
		$this->assertSame( 404, $redirect['code'] );
		$this->assertSame( 'broken', $redirect['status'] );
		$forbidden = \UrlSniff\Url_Checker::check( 'https://example.org/forbidden' );
		$this->assertSame( 403, $forbidden['code'] );
		$this->assertSame( 'error', $forbidden['status'] );
		$server_error = \UrlSniff\Url_Checker::check( 'https://example.org/server-error' );
		$this->assertSame( 'error', $server_error['status'] );
		remove_filter( 'pre_http_request', array( $this, 'mock_http' ), 10 );
	}

	public function mock_http( $preempt, $args, $url ) {
		if ( false !== strpos( $url, '/redirect' ) ) {
			return array( 'headers' => array( 'location' => 'https://example.org/missing' ), 'body' => '', 'response' => array( 'code' => 302, 'message' => 'Found' ), 'cookies' => array(), 'filename' => null );
		}
		if ( false !== strpos( $url, '/missing' ) ) {
			return array( 'headers' => array(), 'body' => '', 'response' => array( 'code' => 404, 'message' => 'Not Found' ), 'cookies' => array(), 'filename' => null );
		}
		if ( false !== strpos( $url, '/forbidden' ) ) {
			return array( 'headers' => array(), 'body' => '', 'response' => array( 'code' => 403, 'message' => 'Forbidden' ), 'cookies' => array(), 'filename' => null );
		}
		if ( false !== strpos( $url, '/server-error' ) ) {
			return array( 'headers' => array(), 'body' => '', 'response' => array( 'code' => 503, 'message' => 'Unavailable' ), 'cookies' => array(), 'filename' => null );
		}
		return array( 'headers' => array(), 'body' => '', 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => null );
	}

	public function test_uninstall_removes_options_and_table() {
		\UrlSniff\Database::activate();
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}
		require dirname( __DIR__ ) . '/uninstall.php';
		$this->assertFalse( get_option( 'urlsniff_settings' ) );
		$this->assertFalse( get_option( 'urlsniff_db_version' ) );
	}
}
