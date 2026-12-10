<?php
/**
 * Regression tests for the findings of the independent review of UrlSniff 1.2.0: post addresses that change after a
 * scan (H1), old libcurl versions (H2), the operating-system DNS fallback (H3), stale batches writing into a newer
 * scan (H4), failed scan-state saves (M1), and the related migration, execution-time and redirect checks.
 *
 * @package UrlSniff
 */

use UrlSniff\Admin;
use UrlSniff\Database;
use UrlSniff\Scanner;
use UrlSniff\Url_Checker;

/**
 * Hardening tests that exercise the dangerous paths end to end.
 *
 * @package UrlSniff
 */
class UrlSniff_Review_Hardening_Test extends WP_Ajax_UnitTestCase {
	/**
	 * URLs requested through the HTTP mock.
	 *
	 * @var string[]
	 */
	private $requests = array();

	/**
	 * Called once from inside the HTTP mock, to run code while a batch is in the middle of a check.
	 *
	 * @var callable|null
	 */
	private $during_request = null;

	/**
	 * Built-in web server process used by the redirect test.
	 *
	 * @var resource|null
	 */
	private $server = null;

	/**
	 * Reset UrlSniff state.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		// The expected addresses assume this host, whatever WP_TESTS_DOMAIN the test library was installed with.
		update_option( 'home', 'http://example.org' );
		update_option( 'siteurl', 'http://example.org' );
		global $wpdb;
		$this->requests       = array();
		$this->during_request = null;
		Database::activate();
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::history_table_name() ) );
		delete_option( Scanner::STATE_OPTION );
		delete_option( Scanner::LOCK_OPTION );
		delete_option( 'urlsniff_schedule_error' );
		delete_option( 'urlsniff_settings' );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
		add_filter( 'urlsniff_dns_cache_ttl', '__return_zero' );
	}

	/**
	 * Restore test seams and stop the web server.
	 *
	 * @return void
	 */
	public function tear_down() {
		$this->set_static( 'setopt', null );
		$this->set_static( 'curl_version', null );
		$this->set_static( 'pinning_failed', false );
		if ( is_resource( $this->server ) ) {
			proc_terminate( $this->server );
			proc_close( $this->server );
		}
		$this->server = null;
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
	 * Resolve every hostname to a public address (no real DNS).
	 *
	 * @return void
	 */
	private function fake_public_dns() {
		add_filter(
			'urlsniff_dns_resolver',
			static function () {
				return array( '93.184.216.34' );
			}
		);
	}

	/**
	 * HTTP mock: paths ending in /x on /a/ are missing, everything else works. Runs $during_request once.
	 *
	 * @param mixed  $preempt Existing response.
	 * @param array  $args Request arguments.
	 * @param string $url URL.
	 * @return mixed
	 */
	public function mock_http( $preempt, $args, $url ) {
		unset( $args );
		if ( false !== $preempt ) {
			return $preempt;
		}
		$this->requests[] = $url;
		if ( $this->during_request ) {
			$callback             = $this->during_request;
			$this->during_request = null;
			call_user_func( $callback );
		}
		$code = ( false !== strpos( $url, '/missing' ) || preg_match( '#/a/x$#', $url ) ) ? 404 : 200;
		return array(
			'headers'  => array(),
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
	 * @return array
	 */
	private function ajax( $action, $post = array() ) {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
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
	 * All saved result rows, keyed by URL.
	 *
	 * @return array
	 */
	private function rows() {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY url', Database::table_name() ), ARRAY_A );
		return array_column( $rows, null, 'url' );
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
	 * Seed an existing audit (one result and a completed scan state).
	 *
	 * @return array Previous state.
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
		Database::save_result(
			$post,
			array(
				'url'  => 'https://old.example/missing',
				'text' => 'Old',
				'type' => 'link',
			),
			array(
				'code'      => 404,
				'final_url' => 'https://old.example/missing',
				'status'    => 'broken',
				'error'     => '',
			)
		);
		return $state;
	}

	// ------------------------------------------------------------------ H1. Post address changes.

	/**
	 * The reviewer's reproduction: a post moves after the scan, so "../../x" now resolves to the broken "/a/x". No
	 * repair may then change any reference; a fresh scan is required.
	 *
	 * @return void
	 */
	public function test_permalink_change_between_scan_and_repair_is_refused() {
		$this->set_permalink_structure( '/%postname%/' );
		$this->fake_public_dns();
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$a       = self::factory()->post->create(
			array(
				'post_type'  => 'page',
				'post_name'  => 'a',
				'post_title' => 'A',
			)
		);
		$content = '<a href="../x">Broken</a> <a href="../../x">Works</a>';
		$post    = self::factory()->post->create(
			array(
				'post_type'    => 'page',
				'post_name'    => 'post',
				'post_title'   => 'Post',
				'post_parent'  => $a,
				'post_content' => $content,
			)
		);
		$this->assertSame( 'http://example.org/a/post/', get_permalink( $post ) );

		$progress = Scanner::instance()->start();
		$state    = $this->run_scan( $progress['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$rows = $this->rows();
		$this->assertSame( 'broken', $rows['http://example.org/a/x']['status'] );
		$this->assertSame( 'ok', $rows['http://example.org/x']['status'] );
		$this->assertSame( 'http://example.org/a/post/', $rows['http://example.org/a/x']['base_url'], 'Each result stores the address it was resolved against.' );
		$this->assertSame( $progress['scan_id'], $rows['http://example.org/a/x']['scan_id'] );
		$broken = (string) $rows['http://example.org/a/x']['id'];

		// Move the post: /a/post/ becomes /a/c/post/, where "../../x" resolves to the broken /a/x.
		$c = self::factory()->post->create(
			array(
				'post_type'   => 'page',
				'post_name'   => 'c',
				'post_title'  => 'C',
				'post_parent' => $a,
			)
		);
		wp_update_post(
			array(
				'ID'          => $post,
				'post_parent' => $c,
			)
		);
		$this->assertSame( 'http://example.org/a/c/post/', get_permalink( $post ) );
		$this->assertSame( 'http://example.org/a/x', Scanner::resolve_url( '../../x', get_permalink( $post ) ), 'Precondition: the moved post now has a different reference resolving to the broken URL.' );

		$edit = $this->ajax(
			'edit_url',
			array(
				'id'  => $broken,
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertFalse( $edit['success'] );
		$this->assertSame( 'urlsniff_result_outdated', $edit['data']['code'] );
		$this->assertStringContainsString( 'Start a new scan', $edit['data']['message'] );

		$unlink = $this->ajax( 'unlink', array( 'id' => $broken ) );
		$this->assertFalse( $unlink['success'] );
		$this->assertSame( 'urlsniff_result_outdated', $unlink['data']['code'] );

		$bulk = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => (int) $broken,
							'url' => 'https://fixed.example/x',
						),
					)
				),
			)
		);
		$this->assertTrue( $bulk['success'], wp_json_encode( $bulk ) );
		$this->assertFalse( $bulk['data']['fix_results'][0]['success'] );
		$this->assertSame( $content, get_post( $post )->post_content, 'No reference was changed after the post moved.' );
		$this->assertArrayHasKey( 'http://example.org/a/x', $this->rows(), 'The result is kept until a new scan replaces it.' );

		// A fresh scan resolves against the new address, and editing then changes exactly the intended reference.
		$progress = Scanner::instance()->start();
		$this->run_scan( $progress['scan_id'] );
		$rows = $this->rows();
		$this->assertSame( 'http://example.org/a/c/post/', $rows['http://example.org/a/x']['base_url'] );
		$edit = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $rows['http://example.org/a/x']['id'],
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertSame( '<a href="../x">Broken</a> <a href="https://fixed.example/x">Works</a>', get_post( $post )->post_content );
	}

	/**
	 * Results without a stored address (UrlSniff 1.1.1 rows) never drive an edit of a path-relative reference, even
	 * when the post address happens to resolve it to the same URL.
	 *
	 * @return void
	 */
	public function test_results_without_stored_address_only_edit_address_independent_references() {
		$this->set_permalink_structure( '/%postname%/' );
		$post = self::factory()->post->create(
			array(
				'post_type'    => 'page',
				'post_name'    => 'top',
				'post_content' => '<a href="gone">Relative</a> <a href="/gone">Root</a>',
			)
		);
		// At /top/, "gone" and "/gone" both resolve to http://example.org/gone, as they did against the home URL.
		Database::save_result(
			$post,
			array(
				'url'            => 'http://example.org/gone',
				'text'           => 'x',
				'type'           => 'link',
				'url_resolution' => 0,
			),
			array(
				'code'      => 404,
				'final_url' => 'http://example.org/gone',
				'status'    => 'broken',
				'error'     => '',
			)
		);
		$id   = (string) $this->rows()['http://example.org/gone']['id'];
		$edit = $this->ajax(
			'edit_url',
			array(
				'id'  => $id,
				'url' => 'https://fixed.example/gone',
			)
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertSame( '<a href="gone">Relative</a> <a href="https://fixed.example/gone">Root</a>', get_post( $post )->post_content );
	}

	/**
	 * Links queued by an earlier version before an update during a scan are saved as legacy results.
	 *
	 * @return void
	 */
	public function test_items_queued_before_an_update_are_saved_as_legacy() {
		$this->fake_public_dns();
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://queued.example/1">1</a>' ) );
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'upgraded-scan',
				'active'        => true,
				'status'        => 'scanning',
				'cursor'        => 0,
				'current_post'  => $post,
				'items'         => array(
					array(
						'url'      => 'https://queued.example/1',
						'text'     => '1',
						'type'     => 'link',
						'nofollow' => false,
					),
				),
				'item_cursor'   => 0,
				'total'         => 1,
				'done'          => 0,
				'post_types'    => array( 'post' ),
				'started'       => time(),
				'last_activity' => time(),
			),
			false
		);
		$this->run_scan( 'upgraded-scan' );
		$row = $this->rows()['https://queued.example/1'];
		$this->assertSame( '0', (string) $row['url_resolution'] );
		$this->assertSame( '', $row['base_url'] );
	}

	// ------------------------------------------------------------------ H2. libcurl version.

	/**
	 * A libcurl older than 7.59.0 is refused before any request is made, and the dashboard says why.
	 *
	 * @return void
	 */
	public function test_unsupported_libcurl_fails_closed_before_network_io() {
		$this->fake_public_dns();
		$transport_used = 0;
		$count          = static function () use ( &$transport_used ) {
			++$transport_used;
		};
		add_action( 'http_api_curl', $count );
		add_action( 'requests-curl.before_send', $count );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );

		foreach ( array( 0x073A00, 0x073900, 0x071300 ) as $old ) {
			$this->set_static(
				'curl_version',
				array(
					'version_number' => $old,
					'version'        => 'old',
				)
			);
			$this->assertSame( Url_Checker::requirement_message( 'curl_version' ), Url_Checker::transport_issue( 'https://example.com/' ) );
			$result = Url_Checker::check( 'https://example.com/', array( 'timeout' => 3 ) );
			$this->assertSame( 'blocked', $result['status'] );
			$this->assertSame( Url_Checker::requirement_message( 'curl_version' ), $result['error'] );
			$this->assertContains( Url_Checker::requirement_message( 'curl_version' ), Admin::dependency_issues() );
		}
		$this->assertSame( array(), $this->requests, 'No request reached the HTTP layer.' );
		$this->assertSame( 0, $transport_used, 'No cURL handle was created.' );

		$this->set_static(
			'curl_version',
			array(
				'version_number' => 0x073B00,
				'version'        => '7.59.0',
			)
		);
		$this->assertSame( '', Url_Checker::transport_issue( 'https://example.com/' ), '7.59.0 is accepted.' );
		$this->set_static( 'curl_version', array( 'version' => 'unknown' ) );
		$this->assertSame( Url_Checker::requirement_message( 'curl_version' ), Url_Checker::transport_issue(), 'An unknown version is refused.' );
	}

	// ------------------------------------------------------------------ H3. Operating-system DNS fallback.

	/**
	 * When UDP DNS is unusable, a background batch records an Error instead of starting the operating-system
	 * resolver, so a lookup can never block the worker past its budget. Manual rechecks may still use it.
	 *
	 * @return void
	 */
	public function test_background_batches_never_start_the_unbounded_native_resolver() {
		add_filter( 'urlsniff_dns_nameservers', '__return_empty_array' );
		$native_considered = 0;
		add_filter(
			'urlsniff_native_dns_min_time',
			static function () use ( &$native_considered ) {
				++$native_considered;
				// Make the start condition impossible to meet, so a manual check stops before the native lookup.
				return 1000.0;
			}
		);
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );

		$started = microtime( true );
		$result  = Url_Checker::check( 'https://unresolvable.example/', array( 'native_dns' => false ) );
		$this->assertLessThan( 1.0, microtime( true ) - $started );
		$this->assertSame( 'error', $result['status'] );
		$this->assertStringContainsString( 'cannot be time-limited', $result['error'] );
		$this->assertSame( 0, $native_considered, 'The native resolver was not even considered.' );

		self::factory()->post->create( array( 'post_content' => '<a href="https://unresolvable.example/">x</a>' ) );
		$progress = Scanner::instance()->start();
		$started  = microtime( true );
		$state    = $this->run_scan( $progress['scan_id'] );
		$this->assertLessThan( 3.0, microtime( true ) - $started, 'The scan finished without waiting for any resolver.' );
		$this->assertSame( 'completed', $state['status'] );
		$row = $this->rows()['https://unresolvable.example/'];
		$this->assertSame( 'error', $row['status'] );
		$this->assertStringContainsString( 'Use Recheck', $row['error'] );
		$this->assertSame( 0, $native_considered );
		$this->assertSame( array(), $this->requests, 'Nothing was requested.' );

		// A manual check may consider the native resolver (it is interactive), subject to its start condition.
		$manual = Url_Checker::check( 'https://unresolvable.example/', array() );
		$this->assertSame( 1, $native_considered );
		$this->assertSame( 'error', $manual['status'] );
		$this->assertContains( Url_Checker::requirement_message( 'dns' ), Admin::dependency_issues() );
	}

	// ------------------------------------------------------------------ H4. Stale batches.

	/**
	 * A batch whose lock expired while it was checking a URL cannot write results or state into the scan that took
	 * over, nor schedule anything for itself.
	 *
	 * @return void
	 */
	public function test_expired_worker_cannot_write_into_a_newer_scan() {
		$this->fake_public_dns();
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		self::factory()->post->create( array( 'post_content' => '<a href="https://slow.example/1">1</a> <a href="https://slow.example/2">2</a>' ) );
		$old     = Scanner::instance()->start();
		$new_id  = null;
		$scanner = Scanner::instance();
		// While the old batch is in its first request, its lock expires and a new scan takes over.
		$this->during_request = static function () use ( $scanner, &$new_id ) {
			global $wpdb;
			$lock  = (string) get_option( Scanner::LOCK_OPTION );
			$parts = explode( '|', $lock );
			// Same token, acquired long ago: exactly what an expired lock looks like.
			$wpdb->update( $wpdb->options, array( 'option_value' => $parts[0] . '|' . ( time() - 3600 ) . '|' . $parts[2] ), array( 'option_name' => Scanner::LOCK_OPTION ) );
			wp_cache_delete( Scanner::LOCK_OPTION, 'options' );
			$new    = $scanner->start();
			$new_id = $new['scan_id'];
		};
		$scanner->process_batch( $old['scan_id'] );

		$this->assertNotNull( $new_id, 'The new scan started while the old batch was running.' );
		$this->assertNotSame( $old['scan_id'], $new_id );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( $new_id, $state['scan_id'], 'The old batch did not overwrite the new scan state.' );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 'preparing', $state['status'] );
		$this->assertSame( 0, $state['item_cursor'] );
		$this->assertSame( array(), $this->rows(), 'The old batch wrote nothing into the new result set.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $old['scan_id'] ) ), 'The old batch scheduled nothing.' );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $new_id ) ) );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'No lock is left behind.' );

		// The new scan runs normally, and only it writes results.
		$state = $this->run_scan( $new_id );
		$this->assertSame( 'completed', $state['status'] );
		$rows = $this->rows();
		$this->assertCount( 2, $rows );
		foreach ( $rows as $row ) {
			$this->assertSame( $new_id, $row['scan_id'] );
		}
	}

	/**
	 * Ownership-guarded writes are refused once another request holds the lock.
	 *
	 * @return void
	 */
	public function test_owned_result_writes_require_the_lock() {
		$post = self::factory()->post->create();
		$item = array(
			'url'  => 'https://owned.example/',
			'text' => 'x',
			'type' => 'link',
		);
		$ok   = array(
			'code'      => 200,
			'final_url' => 'https://owned.example/',
			'status'    => 'ok',
			'error'     => '',
		);
		add_option( Scanner::LOCK_OPTION, 'mine|' . time() . '|60', '', false );
		$this->assertTrue( Database::save_result( $post, $item, $ok, 'mine|' . time() . '|60' ) );
		$this->assertTrue( Database::save_result( $post, $item, $ok, 'mine|0|60' ), 'An unchanged row is fine while the lock is held.' );
		update_option( Scanner::LOCK_OPTION, 'theirs|' . time() . '|60', false );
		$lost = Database::save_result( $post, array_merge( $item, array( 'url' => 'https://owned.example/2' ) ), $ok, 'mine|0|60' );
		$this->assertWPError( $lost );
		$this->assertSame( 'urlsniff_scan_ownership_lost', $lost->get_error_code() );
		$this->assertArrayNotHasKey( 'https://owned.example/2', $this->rows() );
		$this->assertFalse( Database::lock_held( 'mine|0|60' ) );
		$this->assertTrue( Database::lock_held( 'theirs|1|1' ) );
	}

	// ------------------------------------------------------------------ M1. Failed state persistence.

	/**
	 * If the new scan state cannot be saved, or the old results cannot be cleared, the previous audit stays intact
	 * for the dashboard and CSV, the failure is reported, and nothing is left scheduled.
	 *
	 * @return void
	 */
	public function test_failed_state_save_preserves_the_previous_audit() {
		$previous = $this->seed_previous_audit();
		$break    = static function ( $query ) {
			if ( preg_match( '/^\s*(UPDATE|INSERT)\b/i', $query ) && false !== strpos( $query, Scanner::STATE_OPTION ) ) {
				return 'SELECT * FROM urlsniff_forced_failure_missing_table';
			}
			return $query;
		};
		add_filter( 'query', $break );
		$suppress = $GLOBALS['wpdb']->suppress_errors( true );
		$result   = Scanner::instance()->start();
		$GLOBALS['wpdb']->suppress_errors( $suppress );
		remove_filter( 'query', $break );

		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_state_save_failed', $result->get_error_code() );
		$this->assertStringContainsString( 'previous results were kept', $result->get_error_message() );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$this->assertSame( $previous, get_option( Scanner::STATE_OPTION ) );
		$this->assertSame( array( 'https://old.example/missing' ), array_keys( $this->rows() ) );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK ), 'The first batch was removed again.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );

		$dashboard = $this->ajax( 'progress' );
		$this->assertSame( 'previous-scan', $dashboard['data']['scan_id'] );
		$this->assertSame( array( 'https://old.example/missing' ), wp_list_pluck( $dashboard['data']['snapshot']['rows'], 'url' ) );
	}

	/**
	 * If the previous results cannot be cleared when the first worker commits the replacement, the previous state is
	 * restored with an explanation and the previous results stay available.
	 *
	 * @return void
	 */
	public function test_failed_result_clear_restores_the_previous_state() {
		$previous = $this->seed_previous_audit();
		$table    = Database::table_name();
		$started  = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$this->assertSame( array( 'https://old.example/missing' ), array_keys( $this->rows() ), 'Nothing is cleared when the replacement is only staged.' );

		$break = static function ( $query ) use ( $table ) {
			if ( preg_match( '/^\s*DELETE\s+(?:\w+\s+)?FROM\s+`?' . preg_quote( $table, '/' ) . '`?(?:\s|$)/i', $query ) ) {
				return 'SELECT * FROM urlsniff_forced_failure_missing_table';
			}
			return $query;
		};
		add_filter( 'query', $break );
		$suppress = $GLOBALS['wpdb']->suppress_errors( true );
		Scanner::instance()->process_batch( $started['scan_id'] );
		$GLOBALS['wpdb']->suppress_errors( $suppress );
		remove_filter( 'query', $break );

		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( $previous['scan_id'] ?? 'previous-scan', $state['scan_id'] );
		$this->assertFalse( $state['active'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertStringContainsString( 'could not be cleared', $state['replacement_error'] );
		$this->assertSame( array( 'https://old.example/missing' ), array_keys( $this->rows() ) );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $started['scan_id'] ) ) );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
	}

	// ------------------------------------------------------------------ Related: migration and execution time.

	/**
	 * The schema version is only recorded once every column exists, so a failed upgrade is retried.
	 *
	 * @return void
	 */
	public function test_failed_migration_is_retried() {
		$table = Database::table_name();
		$hide  = static function ( $query ) use ( $table ) {
			if ( preg_match( '/^\s*SHOW\s+COLUMNS\s+FROM\s+`?' . preg_quote( $table, '/' ) . '`?\s*$/i', $query ) ) {
				return "SHOW COLUMNS FROM `{$table}` WHERE Field <> 'base_url'";
			}
			return $query;
		};
		update_option( Database::OPTION_VERSION, '3', false );
		add_filter( 'query', $hide );
		Database::maybe_upgrade();
		remove_filter( 'query', $hide );
		$this->assertSame( '3', get_option( Database::OPTION_VERSION ), 'The version is not bumped while a column is missing.' );
		$this->assertTrue( Database::schema_ready() );
		Database::maybe_upgrade();
		$this->assertSame( Database::DB_VERSION, get_option( Database::OPTION_VERSION ) );
	}

	/**
	 * With a max_execution_time too short for any check, the scan stops with an explanation instead of
	 * rescheduling empty batches.
	 *
	 * @return void
	 */
	public function test_too_short_execution_time_interrupts_instead_of_looping() {
		self::factory()->post->create( array( 'post_content' => '<a href="https://short.example/">x</a>' ) );
		$progress = Scanner::instance()->start();
		$previous = (int) ini_get( 'max_execution_time' );
		try {
			set_time_limit( 5 );
			Scanner::instance()->process_batch( $progress['scan_id'] );
		} finally {
			set_time_limit( $previous );
		}
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'interrupted', $state['status'] );
		$this->assertStringContainsString( 'max_execution_time (5 seconds)', $state['error'] );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $progress['scan_id'] ) ) );
	}

	/**
	 * Limits of 8 and 9 seconds cannot leave time for a check once startup overhead is counted: the scan is stopped at
	 * the first batch with the minimum stated in the error, and saved results are kept.
	 *
	 * @return void
	 */
	public function test_8_and_9_second_limits_are_below_the_minimum() {
		foreach ( array( 8, 9 ) as $limit ) {
			$this->run_batches_with_slow_startup( $limit, 4, 1 );
			$state = get_option( Scanner::STATE_OPTION );
			$this->assertStringContainsString( 'max_execution_time (' . $limit . ' seconds)', $state['error'] );
			$this->assertStringContainsString( 'at least ' . Scanner::MIN_WORKER_TIME . ' seconds', $state['error'] );
			$this->assertGreaterThanOrEqual( 10, Scanner::MIN_WORKER_TIME );
			$this->reset_scan_state();
		}
	}

	/**
	 * A limit that meets the minimum on paper but whose WordPress/cron startup leaves no time for any check: three
	 * batches in a row without progress interrupt the scan with an actionable error.
	 *
	 * @return void
	 */
	public function test_slow_startup_stops_after_three_idle_batches() {
		foreach ( array( array( 10, 6 ), array( 12, 8 ) ) as $case ) {
			$this->run_batches_with_slow_startup( $case[0], $case[1], 3 );
			$state = get_option( Scanner::STATE_OPTION );
			$this->assertStringContainsString( '3 background batches in a row', $state['error'] );
			$this->assertStringContainsString( 'max_execution_time (' . $case[0] . ' seconds', $state['error'] );
			$this->reset_scan_state();
		}
	}

	/**
	 * Moving past URLs is progress even when no check starts and no post finishes: a batch that only skips ignored
	 * URLs resets the idle counter, and the scan keeps running. Three genuinely idle batches still stop it.
	 *
	 * @return void
	 */
	public function test_skipped_urls_reset_the_idle_counter() {
		$links = '';
		for ( $i = 1; $i <= 40; $i++ ) {
			$links .= '<a href="https://skip-' . $i . '.example/">x</a>';
		}
		self::factory()->post->create( array( 'post_content' => $links ) );
		update_option(
			'urlsniff_settings',
			array(
				'batch_size'     => 1,
				'check_external' => 1,
			)
		);
		$progress       = Scanner::instance()->start();
		$scan_id        = $progress['scan_id'];
		$this->requests = array();

		// Two idle batches: slow startup leaves no time for the first check.
		$this->run_one_batch( $scan_id, 10, 6 );
		$this->run_one_batch( $scan_id, 10, 6 );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 2, $state['idle_batches'] );
		$this->assertSame( 0, (int) $state['item_cursor'] );

		// External checks are now off, so the next batch only skips URLs: the cursor moves, no check starts and the
		// post is not finished (the batch is capped at 25 work units).
		update_option(
			'urlsniff_settings',
			array(
				'batch_size'     => 1,
				'check_external' => 0,
			)
		);
		$this->run_one_batch( $scan_id, 0, 0 );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'], 'The scan continues.' );
		$this->assertSame( 'scanning', $state['status'] );
		$this->assertSame( 0, (int) $state['idle_batches'], 'The idle counter was reset.' );
		$this->assertGreaterThan( 0, (int) $state['item_cursor'] );
		$this->assertSame( 0, (int) $state['done'], 'The post is not finished.' );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $scan_id ) ) );

		// Three genuinely idle batches still interrupt the scan.
		update_option(
			'urlsniff_settings',
			array(
				'batch_size'     => 1,
				'check_external' => 1,
			)
		);
		for ( $batch = 1; $batch <= 3; $batch++ ) {
			$state = get_option( Scanner::STATE_OPTION );
			$this->assertTrue( $state['active'], "Idle batch {$batch} starts while the scan is active." );
			$this->run_one_batch( $scan_id, 10, 6 );
		}
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'interrupted', $state['status'] );
		$this->assertStringContainsString( '3 background batches in a row', $state['error'] );
		$this->assertSame( array(), $this->requests, 'No URL was requested.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $scan_id ) ) );
	}

	/**
	 * A URL recorded as an error after MAX_ITEM_ATTEMPTS moves the cursor without starting a check, which also
	 * resets the idle counter.
	 *
	 * @return void
	 */
	public function test_error_recorded_after_max_attempts_resets_the_idle_counter() {
		self::factory()->post->create( array( 'post_content' => '<a href="https://stuck-1.example/">x</a><a href="https://stuck-2.example/">x</a>' ) );
		update_option(
			'urlsniff_settings',
			array(
				'batch_size'     => 1,
				'check_external' => 1,
			)
		);
		$progress       = Scanner::instance()->start();
		$scan_id        = $progress['scan_id'];
		$this->requests = array();

		$this->run_one_batch( $scan_id, 10, 6 );
		$this->run_one_batch( $scan_id, 10, 6 );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 2, $state['idle_batches'] );

		// Earlier runs started the first URL twice without finishing it.
		$state['attempt'] = Scanner::MAX_ITEM_ATTEMPTS;
		update_option( Scanner::STATE_OPTION, $state, false );
		$this->run_one_batch( $scan_id, 10, 6 );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'], 'The scan continues.' );
		$this->assertSame( 0, (int) $state['idle_batches'] );
		$this->assertSame( 1, (int) $state['item_cursor'] );
		$this->assertSame( array(), $this->requests, 'No URL was requested.' );
	}

	/**
	 * Run one background batch with part of the PHP time limit already used by startup.
	 *
	 * @param string $scan_id Scan identifier.
	 * @param int    $limit PHP max_execution_time to simulate (0 is unlimited).
	 * @param int    $startup Seconds of the limit already used when the batch starts.
	 * @return void
	 */
	private function run_one_batch( $scan_id, $limit, $startup ) {
		$previous_limit = (int) ini_get( 'max_execution_time' );
		$request        = $_SERVER['REQUEST_TIME_FLOAT'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Test-only save of the server variable that is restored below.
		try {
			set_time_limit( $limit );
			$_SERVER['REQUEST_TIME_FLOAT'] = microtime( true ) - $startup;
			Scanner::instance()->process_batch( $scan_id );
		} finally {
			set_time_limit( $previous_limit );
			if ( null === $request ) {
				unset( $_SERVER['REQUEST_TIME_FLOAT'] );
			} else {
				$_SERVER['REQUEST_TIME_FLOAT'] = $request;
			}
		}
	}

	/**
	 * Remove scan state, results and the scan lock between cases of one test.
	 *
	 * @return void
	 */
	private function reset_scan_state() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		delete_option( Scanner::STATE_OPTION );
		delete_option( Scanner::LOCK_OPTION );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
	}

	/**
	 * Run batches whose startup already used part of the limit, so the batch budget (limit - elapsed - safety margin)
	 * is too small to start any check, and assert the scan ends safely: interrupted, no post processed, no URL
	 * requested, saved results kept, nothing rescheduled.
	 *
	 * @param int $limit PHP max_execution_time to simulate.
	 * @param int $startup Seconds of the limit already used when the batch starts.
	 * @param int $batches Number of batches to run.
	 * @return void
	 */
	private function run_batches_with_slow_startup( $limit, $startup, $batches ) {
		global $wpdb;
		$post_id        = self::factory()->post->create( array( 'post_content' => '<a href="https://slow-start.example/">x</a>' ) );
		$previous_limit = (int) ini_get( 'max_execution_time' );
		$request        = $_SERVER['REQUEST_TIME_FLOAT'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Test-only save of the server variable that is restored below.
		$this->requests = array();
		// The first worker replaces earlier results once it is ready, so the saved result is created after that batch.
		$progress = Scanner::instance()->start();
		try {
			set_time_limit( $limit );
			$_SERVER['REQUEST_TIME_FLOAT'] = microtime( true ) - $startup;
			for ( $batch = 1; $batch <= $batches; $batch++ ) {
				$state = get_option( Scanner::STATE_OPTION );
				$this->assertTrue( ! empty( $state['active'] ), "Batch {$batch} starts while the scan is still active (limit {$limit})." );
				Scanner::instance()->process_batch( $progress['scan_id'] );
				if ( 1 === $batch ) {
					Database::save_result(
						$post_id,
						array(
							'url'  => 'https://kept.example/',
							'text' => 'kept',
							'type' => 'link',
						),
						array(
							'code'      => 200,
							'final_url' => 'https://kept.example/',
							'status'    => 'ok',
							'error'     => '',
						)
					);
				}
			}
		} finally {
			set_time_limit( $previous_limit );
			if ( null === $request ) {
				unset( $_SERVER['REQUEST_TIME_FLOAT'] );
			} else {
				$_SERVER['REQUEST_TIME_FLOAT'] = $request;
			}
		}
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'interrupted', $state['status'] );
		$this->assertFalse( $state['active'] );
		$this->assertStringContainsString( 'start a new scan', $state['error'] );
		$this->assertSame( 0, (int) $state['done'], 'No post was processed.' );
		$this->assertSame( array(), $this->requests, 'No URL was requested.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $progress['scan_id'] ) ), 'Nothing is rescheduled.' );
		$this->assertSame( 1, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) ), 'Saved results are kept.' );
	}

	// ------------------------------------------------------------------ Real sockets: redirect through cURL.

	/**
	 * Start PHP's built-in web server with the redirect router.
	 *
	 * @param string $log Request log file.
	 * @return int Port.
	 */
	private function start_server( $log ) {
		$probe = stream_socket_server( 'tcp://127.0.0.1:0' );
		$name  = stream_socket_get_name( $probe, false );
		fclose( $probe ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes a local probe socket.
		$port         = (int) substr( strrchr( $name, ':' ), 1 );
		$env          = array_merge( getenv(), array( 'URLSNIFF_REDIRECT_LOG' => $log ) );
		$this->server = proc_open( // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_proc_open -- Test-only local web server.
			array( PHP_BINARY, '-S', '127.0.0.1:' . $port, __DIR__ . '/fixtures/redirect-router.php' ),
			array(
				array( 'pipe', 'r' ),
				array( 'file', $log . '.out', 'a' ),
				array( 'file', $log . '.err', 'a' ),
			),
			$pipes,
			null,
			$env
		);
		for ( $i = 0; $i < 50; $i++ ) {
			$socket = @fsockopen( '127.0.0.1', $port, $errno, $errstr, 0.1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fsockopen -- Test-only readiness probe of the local server.
			if ( $socket ) {
				fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the readiness probe.
				return $port;
			}
			usleep( 100000 );
		}
		$this->fail( 'The local web server did not start.' );
	}

	/**
	 * A real redirect served over a local socket: the second hop goes through the same validated cURL path, with the
	 * DNS pin installed and confirmed on its own handle, and a redirect to a private address is never requested.
	 *
	 * @return void
	 */
	public function test_real_redirect_second_hop_uses_the_pinned_curl_path() {
		$log  = get_temp_dir() . 'urlsniff-redirect-' . wp_generate_password( 8, false ) . '.log';
		$port = $this->start_server( $log );
		$home = 'http://urlsniff-site.localhost:' . $port;
		update_option( 'home', $home );
		update_option( 'siteurl', $home );

		$pins   = array();
		$setopt = static function ( $handle, $option, $value ) use ( &$pins ) {
			if ( CURLOPT_RESOLVE === $option ) {
				$pins[] = array(
					'url'     => curl_getinfo( $handle, CURLINFO_EFFECTIVE_URL ), // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- Test observes the handle.
					'resolve' => $value,
				);
			}
			return curl_setopt( $handle, $option, $value ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Test wraps the real setter.
		};
		$this->set_static( 'setopt', $setopt );
		$peers = array();
		add_action(
			'requests-curl.after_send',
			static function () use ( &$peers ) {
				$peers[] = true;
			}
		);

		$result = Url_Checker::check( $home . '/start', array( 'timeout' => 5 ), true );
		$this->assertSame( 'ok', $result['status'], wp_json_encode( $result ) );
		$this->assertSame( $home . '/final', $result['final_url'] );
		$requests = file( $log, FILE_IGNORE_NEW_LINES );
		$this->assertSame( array( 'GET urlsniff-site.localhost:' . $port . ' /start', 'GET urlsniff-site.localhost:' . $port . ' /final' ), $requests, 'Both hops reached the local server over real sockets.' );
		$expected = array( 'urlsniff-site.localhost:' . $port . ':127.0.0.1,[::1]' );
		$this->assertSame(
			array(
				array(
					'url'     => $home . '/start',
					'resolve' => $expected,
				),
				array(
					'url'     => $home . '/final',
					'resolve' => $expected,
				),
			),
			$pins,
			'The pin was installed on the handle of each hop before it was sent.'
		);
		$this->assertCount( 2, $peers, 'Each hop used its own cURL handle.' );

		// A redirect to a private address is validated before any request: it is blocked, never requested.
		$result = Url_Checker::check( $home . '/private', array( 'timeout' => 5 ), true );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertSame( 'http://169.254.169.254/latest/meta-data/', $result['final_url'] );
		$requests = file( $log, FILE_IGNORE_NEW_LINES );
		$this->assertSame( 'GET urlsniff-site.localhost:' . $port . ' /private', end( $requests ) );
		$this->assertCount( 3, $requests );
		$this->assertCount( 3, $pins, 'Only the allowed hop was pinned and sent.' );
	}

	// ------------------------------------------------------------------ Documentation.

	/**
	 * The new requirement messages appear verbatim in the readme and the user guide.
	 *
	 * @return void
	 */
	public function test_documentation_contains_the_new_requirement_messages() {
		$guide  = file_get_contents( dirname( __DIR__ ) . '/USER-GUIDE.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$readme = file_get_contents( dirname( __DIR__ ) . '/readme.txt' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		foreach ( array( 'curl_version', 'env_proxy', 'dns' ) as $key ) {
			$this->assertStringContainsString( Url_Checker::requirement_message( $key ), $guide, $key );
			$this->assertStringContainsString( Url_Checker::requirement_message( $key ), $readme, $key );
		}
	}
}
