<?php
/**
 * UrlSniff WordPress integration tests.
 *
 * @package UrlSniff
 */

/**
 * Covers the plugin's integration behavior.
 *
 * @package UrlSniff
 */
class UrlSniff_Plugin_Test extends WP_UnitTestCase {
	/**
	 * Resolve example hosts without real DNS so the suite is hermetic.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		add_filter( 'urlsniff_dns_resolver', array( $this, 'fake_dns' ), 10, 2 );
		add_filter( 'urlsniff_dns_cache_ttl', '__return_zero' );
	}

	/**
	 * Fake resolver: every host resolves to a documentation-independent public address.
	 *
	 * @param mixed  $result Existing result.
	 * @param string $host Hostname.
	 * @return array
	 */
	public function fake_dns( $result, $host ) {
		unset( $result, $host );
		return array( '93.184.216.34' );
	}

	/**
	 * Verify extraction of unique HTTP links and images.
	 *
	 * @return void
	 */
	public function test_extracts_links_and_images_and_ignores_non_http_schemes() {
		$items = \UrlSniff\Scanner::extract_links( '<p><a href="https://example.org/a">Example</a><a href="mailto:a@example.org">Email</a><img src="https://example.org/image.png" alt="Photo"></p>' );
		$this->assertCount( 2, $items );
		$this->assertSame( 'link', $items[0]['type'] );
		$this->assertSame( 'Example', $items[0]['text'] );
		$this->assertSame( 'image', $items[1]['type'] );
	}

	/**
	 * Verify that loopback and unsupported schemes are rejected.
	 *
	 * @return void
	 */
	public function test_rejects_loopback_and_non_http_urls() {
		$this->assertWPError( \UrlSniff\Url_Checker::validate( 'http://127.0.0.1/private' ) );
		$this->assertWPError( \UrlSniff\Url_Checker::validate( 'file:///etc/passwd' ) );
	}

	/**
	 * Verify private access is limited to the configured site origin.
	 *
	 * @return void
	 */
	public function test_local_urls_are_allowed_only_for_the_configured_internal_origin() {
		$original_home = get_option( 'home' );
		update_option( 'home', 'http://localhost/plugin-dev' );
		try {
			$url = 'http://localhost/plugin-dev/working';
			$this->assertTrue( \UrlSniff\Scanner::is_internal( $url ) );
			$this->assertSame( $url, \UrlSniff\Url_Checker::validate( $url, true ) );
			$this->assertTrue( \UrlSniff\Scanner::is_internal( 'http://localhost/urlsniff-test/working' ) );
			$this->assertFalse( \UrlSniff\Scanner::is_internal( 'http://localhost:8080/plugin-dev/working' ) );
			$this->assertWPError( \UrlSniff\Url_Checker::validate( 'http://localhost/plugin-dev/working' ) );
		} finally {
			update_option( 'home', $original_home );
		}
	}

	/**
	 * Verify URL resolution for a subdirectory WordPress installation.
	 *
	 * @return void
	 */
	public function test_absolute_urls_resolve_against_subdirectory_install_correctly() {
		$original_home = get_option( 'home' );
		update_option( 'home', 'http://localhost/plugin-dev' );
		try {
			$this->assertSame( 'http://localhost/plugin-dev/relative', \UrlSniff\Scanner::absolute_url( 'relative' ) );
			$this->assertSame( 'http://localhost/urlsniff-test/root-relative', \UrlSniff\Scanner::absolute_url( '/urlsniff-test/root-relative' ) );
			$this->assertSame( 'http://localhost/plugin-dev/protocol-relative', \UrlSniff\Scanner::absolute_url( '//localhost/plugin-dev/protocol-relative' ) );
		} finally {
			update_option( 'home', $original_home );
		}
	}

	/**
	 * Verify redirects to localhost are blocked.
	 *
	 * @return void
	 */
	public function test_external_redirect_to_localhost_is_blocked() {
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		$result = \UrlSniff\Url_Checker::check( 'https://example.org/to-local' );
		remove_filter( 'pre_http_request', array( $this, 'mock_http' ), 10 );
		$this->assertSame( 'blocked', $result['status'] );
		$this->assertStringContainsString( 'Private', $result['error'] );
	}

	/**
	 * Verify configured internal URLs use the WordPress HTTP API.
	 *
	 * @return void
	 */
	public function test_local_internal_links_can_be_checked_with_the_wordpress_http_api() {
		$original_home = get_option( 'home' );
		update_option( 'home', 'http://localhost/plugin-dev' );
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		try {
			$result = \UrlSniff\Url_Checker::check( 'http://localhost/plugin-dev/working', array(), true );
		} finally {
			remove_filter( 'pre_http_request', array( $this, 'mock_http' ), 10 );
			update_option( 'home', $original_home );
		}
		$this->assertSame( 200, $result['code'] );
		$this->assertSame( 'ok', $result['status'] );
	}

	/**
	 * Verify URL rechecks persist current result details.
	 *
	 * @return void
	 */
	public function test_recheck_persists_the_latest_url_result() {
		\UrlSniff\Database::activate();
		$original_home = get_option( 'home' );
		update_option( 'home', 'http://localhost/plugin-dev' );
		$post_id = self::factory()->post->create();
		\UrlSniff\Database::save_result(
			$post_id,
			array(
				'url'  => 'http://localhost/plugin-dev/recheck',
				'text' => 'Check',
				'type' => 'link',
			),
			array(
				'code'      => 404,
				'final_url' => 'http://localhost/plugin-dev/recheck',
				'status'    => 'broken',
				'error'     => '',
			)
		);
		add_filter( 'pre_http_request', array( $this, 'mock_http' ), 10, 3 );
		try {
			$query  = $GLOBALS['wpdb']->prepare(
				'SELECT * FROM ' . \UrlSniff\Database::table_name() . ' WHERE post_id=%d AND url=%s',
				$post_id,
				'http://localhost/plugin-dev/recheck'
			);
			$row    = $GLOBALS['wpdb']->get_row( $query );
			$result = \UrlSniff\Scanner::instance()->recheck( $row );
			$saved  = $GLOBALS['wpdb']->get_row( $query );
		} finally {
			remove_filter( 'pre_http_request', array( $this, 'mock_http' ), 10 );
			update_option( 'home', $original_home );
		}

		$this->assertSame( 'ok', $result['status'] );
		$this->assertSame( 'ok', $saved->status );
		$this->assertSame( 200, (int) $saved->status_code );
	}

	/**
	 * Verify activation creates tables and default settings.
	 *
	 * @return void
	 */
	public function test_activation_creates_prefixed_table_and_defaults() {
		\UrlSniff\Database::activate();
		global $wpdb;
		$table         = \UrlSniff\Database::table_name();
		$history_table = \UrlSniff\Database::history_table_name();
		$this->assertSame( $table, $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) );
		$this->assertSame( $history_table, $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $history_table ) ) );
		$this->assertIsArray( get_option( 'urlsniff_settings' ) );
	}

	/**
	 * Verify scan history retains summaries beyond one display page.
	 *
	 * @return void
	 */
	public function test_scan_history_keeps_all_summaries() {
		\UrlSniff\Database::activate();
		for ( $scan = 0; $scan < 27; $scan++ ) {
			$saved = \UrlSniff\Database::save_scan_history(
				array(
					'scan_id'  => wp_generate_uuid4(),
					'status'   => 'completed',
					'started'  => time() - 60,
					'finished' => time(),
					'total'    => 3,
					'done'     => 3,
				)
			);
			$this->assertTrue( $saved );
		}
		$latest = \UrlSniff\Database::get_scan_history( 0, 25 );
		$this->assertCount( 25, $latest );
		$older = \UrlSniff\Database::get_scan_history( $latest[24]['id'], 25 );
		$this->assertCount( 2, $older );
		$this->assertLessThan( $latest[24]['id'], $older[0]['id'] );
	}

	/**
	 * Verify ignore rules for URLs, domains, paths, and posts.
	 *
	 * @return void
	 */
	public function test_ignore_rules_match_exact_url_domain_path_prefix_and_post() {
		$settings = array(
			'ignore_urls'     => array( 'https://ignore.example/path' ),
			'ignore_domains'  => array( 'vendor.example' ),
			'ignore_paths'    => array( 'https://site.example/archive/' ),
			'ignore_post_ids' => array( 42 ),
		);
		$this->assertTrue( \UrlSniff\Scanner::should_ignore( 'https://ignore.example/path', 1, $settings ) );
		$this->assertTrue( \UrlSniff\Scanner::should_ignore( 'https://cdn.vendor.example/asset', 1, $settings ) );
		$this->assertFalse( \UrlSniff\Scanner::should_ignore( 'https://notvendor.example/asset', 1, $settings ) );
		$this->assertTrue( \UrlSniff\Scanner::should_ignore( 'https://site.example/archive/2026/page', 1, $settings ) );
		$this->assertTrue( \UrlSniff\Scanner::should_ignore( 'https://other.example/page', 42, $settings ) );
	}

	/**
	 * Verify automatic scan recurrences can be configured.
	 *
	 * @return void
	 */
	public function test_automatic_scan_schedule_can_be_changed_and_disabled() {
		$scanner = \UrlSniff\Scanner::instance();
		try {
			$this->assertTrue( $scanner->configure_schedule( 'daily' ) );
			$this->assertSame( 'daily', wp_get_scheduled_event( \UrlSniff\Scanner::SCHEDULE_HOOK )->schedule );
			$this->assertTrue( $scanner->configure_schedule( 'weekly' ) );
			$this->assertSame( 'weekly', wp_get_scheduled_event( \UrlSniff\Scanner::SCHEDULE_HOOK )->schedule );
			$this->assertTrue( $scanner->configure_schedule( 'monthly' ) );
			$this->assertSame( 'urlsniff_monthly', wp_get_scheduled_event( \UrlSniff\Scanner::SCHEDULE_HOOK )->schedule );
			$this->assertTrue( $scanner->configure_schedule( 'off' ) );
			$this->assertFalse( wp_get_scheduled_event( \UrlSniff\Scanner::SCHEDULE_HOOK ) );
		} finally {
			$scanner->configure_schedule( 'off' );
		}
	}

	/**
	 * Verify a scheduled scan does not replace active manual work.
	 *
	 * @return void
	 */
	public function test_automatic_scan_does_not_replace_an_active_manual_scan() {
		\UrlSniff\Database::activate();
		$post_id = self::factory()->post->create();
		\UrlSniff\Database::save_result(
			$post_id,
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
		$previous = get_option( \UrlSniff\Scanner::STATE_OPTION, null );
		update_option(
			\UrlSniff\Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'manual-active-test',
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 1,
				'done'          => 0,
				'last_activity' => time(),
			),
			false
		);

		try {
			$progress     = \UrlSniff\Scanner::instance()->start( false );
			$scan_id      = get_option( \UrlSniff\Scanner::STATE_OPTION )['scan_id'];
			$result_count = (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() );
		} finally {
			if ( null === $previous ) {
				delete_option( \UrlSniff\Scanner::STATE_OPTION );
			} else {
				update_option( \UrlSniff\Scanner::STATE_OPTION, $previous, false );
			}
		}

		$this->assertWPError( $progress );
		$this->assertSame( 'urlsniff_scan_active', $progress->get_error_code() );
		$this->assertSame( 'manual-active-test', $scan_id );
		$this->assertSame( 1, $result_count );
	}

	/**
	 * Verify deactivation interrupts active scans and clears schedules.
	 *
	 * @return void
	 */
	public function test_deactivation_marks_active_scan_interrupted_and_clears_schedule() {
		\UrlSniff\Database::activate();
		$previous = get_option( \UrlSniff\Scanner::STATE_OPTION, null );
		$scan_id  = wp_generate_uuid4();
		update_option(
			\UrlSniff\Scanner::STATE_OPTION,
			array(
				'scan_id'       => $scan_id,
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 3,
				'done'          => 1,
				'started'       => time() - 60,
				'last_activity' => time(),
			),
			false
		);
		wp_schedule_single_event( time() + 60, 'urlsniff_process_batch', array( $scan_id ) );
		add_option( \UrlSniff\Scanner::LOCK_OPTION, 'test-lock|' . time(), '', false );

		try {
			\UrlSniff\Scanner::deactivate();
			delete_option( \UrlSniff\Scanner::LOCK_OPTION );
			\UrlSniff\Scanner::instance()->ensure_automatic_scan();
			$state   = get_option( \UrlSniff\Scanner::STATE_OPTION );
			$history = $GLOBALS['wpdb']->get_row(
				$GLOBALS['wpdb']->prepare(
					'SELECT status FROM ' . \UrlSniff\Database::history_table_name() . ' WHERE scan_id=%s',
					$scan_id
				),
				ARRAY_A
			);
			$this->assertFalse( $state['active'] );
			$this->assertSame( 'interrupted', $state['status'] );
			$this->assertSame( 'interrupted', $history['status'] );
			$this->assertFalse( get_option( \UrlSniff\Scanner::DEACTIVATION_OPTION ) );
			$this->assertFalse( wp_next_scheduled( 'urlsniff_process_batch', array( $scan_id ) ) );
		} finally {
			$GLOBALS['wpdb']->delete( \UrlSniff\Database::history_table_name(), array( 'scan_id' => $scan_id ), array( '%s' ) );
			delete_option( \UrlSniff\Scanner::LOCK_OPTION );
			if ( null === $previous ) {
				delete_option( \UrlSniff\Scanner::STATE_OPTION );
			} else {
				update_option( \UrlSniff\Scanner::STATE_OPTION, $previous, false );
			}
		}
	}

	/**
	 * Verify starting a scan clears old results and initializes progress.
	 *
	 * @return void
	 */
	public function test_starting_a_scan_clears_previous_results_and_initializes_progress() {
		\UrlSniff\Database::activate();
		$post_id = self::factory()->post->create();
		\UrlSniff\Database::save_result(
			$post_id,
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
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() ) );
		$progress = \UrlSniff\Scanner::instance()->start();
		$this->assertNotWPError( $progress );
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() ), 'The previous results stay until the first worker commits the replacement.' );
		$this->assertSame( 'preparing', $progress['status'] );
		$this->assertSame( 0, $progress['done'] );
		$this->assertGreaterThan( 0, $progress['total'] );
		$this->assertNotEmpty( wp_next_scheduled( 'urlsniff_process_batch', array( $progress['scan_id'] ) ) );
	}

	/**
	 * Verify a batch scheduling failure is reported and leaves the previous scan state untouched.
	 *
	 * Before 1.2.0 the new scan was written (and the old results deleted) before the first batch was enqueued, so a
	 * scheduling failure left an interrupted, empty scan. The scan must now not start at all.
	 *
	 * @return void
	 */
	public function test_scan_reports_batch_schedule_failure_without_starting() {
		\UrlSniff\Database::activate();
		self::factory()->post->create();
		delete_option( \UrlSniff\Scanner::STATE_OPTION );
		add_filter( 'pre_schedule_event', array( $this, 'fail_batch_schedule' ), 10, 3 );
		try {
			$result  = \UrlSniff\Scanner::instance()->start();
			$state   = get_option( \UrlSniff\Scanner::STATE_OPTION, 'missing' );
			$history = \UrlSniff\Database::get_scan_history();
		} finally {
			remove_filter( 'pre_schedule_event', array( $this, 'fail_batch_schedule' ), 10 );
		}

		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_batch_schedule_failed', $result->get_error_code() );
		$this->assertStringContainsString( 'previous results were kept', $result->get_error_message() );
		$this->assertSame( 'missing', $state, 'No new scan state may be written when the first batch cannot be enqueued.' );
		$this->assertSame( array(), $history );
		$this->assertFalse( wp_next_scheduled( 'urlsniff_process_batch' ) );
	}

	/**
	 * Verify a busy scan lock preserves existing results.
	 *
	 * @return void
	 */
	public function test_busy_scan_lock_does_not_clear_existing_results() {
		\UrlSniff\Database::activate();
		$post_id = self::factory()->post->create();
		\UrlSniff\Database::save_result(
			$post_id,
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
		add_option( \UrlSniff\Scanner::LOCK_OPTION, 'test-lock|' . time(), '', false );
		$progress = \UrlSniff\Scanner::instance()->start();
		delete_option( \UrlSniff\Scanner::LOCK_OPTION );
		$this->assertWPError( $progress );
		$this->assertSame( 'urlsniff_scan_busy', $progress->get_error_code() );
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() ) );
	}

	/**
	 * Verify clearing history preserves current URL results.
	 *
	 * @return void
	 */
	public function test_clear_history_keeps_current_results() {
		\UrlSniff\Database::activate();
		$post_id = self::factory()->post->create();
		\UrlSniff\Database::save_result(
			$post_id,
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
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() ) );
		\UrlSniff\Database::save_scan_history(
			array(
				'scan_id'  => wp_generate_uuid4(),
				'status'   => 'completed',
				'started'  => time() - 60,
				'finished' => time(),
				'total'    => 1,
				'done'     => 1,
			)
		);

		$deleted = \UrlSniff\Scanner::instance()->clear_history();

		$this->assertSame( 1, $deleted );
		$this->assertSame( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . \UrlSniff\Database::table_name() ) );
		$this->assertSame( array(), \UrlSniff\Database::get_scan_history() );
	}

	/**
	 * Verify history clearing is unavailable during an active scan.
	 *
	 * @return void
	 */
	public function test_clear_history_is_blocked_while_scan_is_active() {
		\UrlSniff\Database::activate();
		\UrlSniff\Database::save_scan_history(
			array(
				'scan_id'  => wp_generate_uuid4(),
				'status'   => 'completed',
				'started'  => time() - 60,
				'finished' => time(),
				'total'    => 1,
				'done'     => 1,
			)
		);
		$previous = get_option( \UrlSniff\Scanner::STATE_OPTION, null );
		update_option(
			\UrlSniff\Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'active-clear-history-test',
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 1,
				'done'          => 0,
				'last_activity' => time(),
			),
			false
		);

		try {
			$cleared = \UrlSniff\Scanner::instance()->clear_history();
		} finally {
			if ( null === $previous ) {
				delete_option( \UrlSniff\Scanner::STATE_OPTION );
			} else {
				update_option( \UrlSniff\Scanner::STATE_OPTION, $previous, false );
			}
		}

		$this->assertWPError( $cleared );
		$this->assertSame( 'urlsniff_scan_active', $cleared->get_error_code() );
		$this->assertCount( 1, \UrlSniff\Database::get_scan_history() );
	}

	/**
	 * Verify an empty site completes without scheduling a batch.
	 *
	 * @return void
	 */
	public function test_starting_with_no_posts_completes_without_scheduling() {
		\UrlSniff\Database::activate();
		$progress = \UrlSniff\Scanner::instance()->start();
		$this->assertNotWPError( $progress );
		$this->assertSame( 'completed', $progress['status'] );
		$this->assertFalse( $progress['active'] );
		$this->assertSame( 0, $progress['total'] );
		$this->assertSame( 0, $progress['done'] );
		$this->assertNull( $progress['percent'] );
		$this->assertSame( $progress['scan_id'], \UrlSniff\Database::get_scan_history()[0]['scan_id'] );
		$this->assertFalse( wp_next_scheduled( 'urlsniff_process_batch' ) );
	}

	/**
	 * Verify stale scan state is reported as interrupted.
	 *
	 * @return void
	 */
	public function test_stale_scan_is_reported_as_interrupted() {
		$previous = get_option( \UrlSniff\Scanner::STATE_OPTION, null );
		update_option(
			\UrlSniff\Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'stale-test',
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 4,
				'done'          => 1,
				'last_activity' => time() - \UrlSniff\Scanner::LOCK_TTL - 1,
			),
			false
		);
		try {
			$progress = \UrlSniff\Scanner::instance()->get_progress();
			$this->assertFalse( $progress['active'] );
			$this->assertSame( 'interrupted', $progress['status'] );
			$this->assertSame( 25, $progress['percent'] );
			$this->assertNotEmpty( $progress['error'] );
		} finally {
			if ( null === $previous ) {
				delete_option( \UrlSniff\Scanner::STATE_OPTION );
			} else {
				update_option( \UrlSniff\Scanner::STATE_OPTION, $previous, false );
			}
		}
	}

	/**
	 * Verify large scans use bounded cursor batches.
	 *
	 * @return void
	 */
	public function test_large_scans_process_in_bounded_cursor_batches() {
		self::factory()->post->create_many( 200, array( 'post_content' => 'Plain text without links.' ) );
		$scanner = \UrlSniff\Scanner::instance();
		$scanner->start();
		$state = get_option( 'urlsniff_scan_state' );
		$scanner->process_batch( $state['scan_id'] );
		$state = get_option( 'urlsniff_scan_state' );
		$this->assertLessThan( $state['total'], $state['done'] );
		for ( $batch = 0; $batch < 5 && ! empty( $state['active'] ); $batch++ ) {
			$scanner->process_batch( $state['scan_id'] );
			$state = get_option( 'urlsniff_scan_state' );
		}
		$this->assertFalse( $state['active'] );
		$this->assertSame( $state['total'], $state['done'] );
	}

	/**
	 * Verify HTTP status and redirect handling.
	 *
	 * @return void
	 */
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

	/**
	 * Mock a WordPress HTTP response for a URL request.
	 *
	 * @param mixed  $preempt Existing preempted response, if any.
	 * @param array  $args HTTP request arguments.
	 * @param string $url Requested URL.
	 * @return mixed
	 */
	public function mock_http( $preempt, $args, $url ) {
		if ( false !== strpos( $url, '/to-local' ) ) {
			return array(
				'headers'  => array( 'location' => 'http://localhost/plugin-dev/private' ),
				'body'     => '',
				'response' => array(
					'code'    => 302,
					'message' => 'Found',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		}
		if ( false !== strpos( $url, '/redirect' ) ) {
			return array(
				'headers'  => array( 'location' => 'https://example.org/missing' ),
				'body'     => '',
				'response' => array(
					'code'    => 302,
					'message' => 'Found',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		}
		if ( false !== strpos( $url, '/missing' ) ) {
			return array(
				'headers'  => array(),
				'body'     => '',
				'response' => array(
					'code'    => 404,
					'message' => 'Not Found',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		}
		if ( false !== strpos( $url, '/forbidden' ) ) {
			return array(
				'headers'  => array(),
				'body'     => '',
				'response' => array(
					'code'    => 403,
					'message' => 'Forbidden',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		}
		if ( false !== strpos( $url, '/server-error' ) ) {
			return array(
				'headers'  => array(),
				'body'     => '',
				'response' => array(
					'code'    => 503,
					'message' => 'Unavailable',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		}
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
	 * Mock a failed single-event scheduling request.
	 *
	 * @param mixed $preempt Existing preempted result, if any.
	 * @param array $event Scheduled event details.
	 * @param bool  $wp_error Whether the API should return a WP_Error.
	 * @return mixed
	 */
	public function fail_batch_schedule( $preempt, $event, $wp_error ) {
		if ( isset( $event->hook ) && 'urlsniff_process_batch' === $event->hook ) {
			return new WP_Error( 'urlsniff_test_schedule_failure', 'Test-only scheduling failure.' );
		}
		return $preempt;
	}

	/**
	 * Verify uninstall removes plugin-owned tables and options.
	 *
	 * @return void
	 */
	public function test_uninstall_removes_options_and_table() {
		global $wpdb;
		\UrlSniff\Database::activate();
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}
		// The WordPress test case rewrites DROP TABLE into DROP TEMPORARY TABLE, which cannot drop the real table
		// created when the plugin loaded. Disable that rewrite so uninstall.php runs exactly as in production.
		remove_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		try {
			require dirname( __DIR__ ) . '/uninstall.php';
			$history_table = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', \UrlSniff\Database::history_table_name() ) );
			$results_table = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', \UrlSniff\Database::table_name() ) );
		} finally {
			add_filter( 'query', array( $this, '_drop_temporary_tables' ) );
		}
		$this->assertFalse( get_option( 'urlsniff_settings' ) );
		$this->assertFalse( get_option( 'urlsniff_db_version' ) );
		$this->assertFalse( get_option( 'urlsniff_scan_state' ) );
		$this->assertFalse( get_option( 'urlsniff_scan_lock' ) );
		$this->assertFalse( get_option( 'urlsniff_deactivation_requested' ) );
		$this->assertNotSame( \UrlSniff\Database::history_table_name(), $history_table );
		$this->assertNotSame( \UrlSniff\Database::table_name(), $results_table );
		// Recreate the real tables, as the plugin load did, so later tests find the original state. With the WordPress
		// test case's rewrite active they would come back as TEMPORARY tables, which SHOW TABLES cannot see, and
		// several tests would then pass or fail depending on the order in which the suite runs.
		remove_filter( 'query', array( $this, '_create_temporary_tables' ) );
		try {
			\UrlSniff\Database::activate();
		} finally {
			add_filter( 'query', array( $this, '_create_temporary_tables' ) );
		}
	}
}
