<?php
/**
 * Regression tests for the UrlSniff 1.2.2 review fixes: deferred replacement commit, checked CSV writes, failed
 * history reads, conflict-safe repairs and the buyer documentation.
 *
 * @package UrlSniff
 */

use UrlSniff\Admin;
use UrlSniff\Database;
use UrlSniff\Scanner;

require_once __DIR__ . '/fixtures/class-urlsniff-failing-stream.php';

/**
 * Covers the five issues raised in the WPBay review of UrlSniff 1.2.1.
 *
 * @package UrlSniff
 */
class UrlSniff_Review_122_Test extends WP_Ajax_UnitTestCase {
	/**
	 * PHP max_execution_time before the test, restored afterwards.
	 *
	 * @var string
	 */
	private $original_time_limit = '';

	/**
	 * REQUEST_TIME_FLOAT before the test, restored afterwards.
	 *
	 * @var mixed
	 */
	private $original_request_time = null;

	/**
	 * Number of save_post runs for the repaired post since the counter was reset.
	 *
	 * @var int
	 */
	private $save_hooks = 0;

	/**
	 * ID of the post whose save_post runs are counted.
	 *
	 * @var int
	 */
	private $watched_post = 0;

	/**
	 * Start from an empty UrlSniff state.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		global $wpdb;
		$this->original_time_limit = (string) ini_get( 'max_execution_time' );
		// The scanner measures its time budget from the start of the request. Every real request starts fresh, but this
		// test process keeps running, so give each test a fresh start instead of depending on the age of the process.
		$this->original_request_time   = $_SERVER['REQUEST_TIME_FLOAT'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Test-only save of the server variable that tear_down() restores.
		$_SERVER['REQUEST_TIME_FLOAT'] = microtime( true );
		$this->save_hooks              = 0;
		$this->watched_post            = 0;
		update_option( 'home', 'http://example.org' );
		update_option( 'siteurl', 'http://example.org' );
		Database::activate();
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::history_table_name() ) );
		delete_option( Scanner::STATE_OPTION );
		delete_option( Scanner::LOCK_OPTION );
		delete_option( 'urlsniff_schedule_error' );
		delete_option( 'urlsniff_settings' );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
		add_filter(
			'urlsniff_dns_resolver',
			static function () {
				return array( '93.184.216.34' );
			}
		);
		add_filter( 'urlsniff_dns_cache_ttl', '__return_zero' );
		UrlSniff_Failing_Stream::register();
		add_action( 'save_post', array( $this, 'count_save' ), 10, 1 );
	}

	/**
	 * Restore the execution limit, remove scheduled batches and the test stream wrapper.
	 *
	 * @return void
	 */
	public function tear_down() {
		set_time_limit( (int) $this->original_time_limit );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
		if ( null === $this->original_request_time ) {
			unset( $_SERVER['REQUEST_TIME_FLOAT'] );
		} else {
			$_SERVER['REQUEST_TIME_FLOAT'] = $this->original_request_time;
		}
		UrlSniff_Failing_Stream::unregister();
		parent::tear_down();
	}

	/**
	 * Count saves of the watched post (revisions are separate posts and are not counted).
	 *
	 * @param int $post_id Post identifier.
	 * @return void
	 */
	public function count_save( $post_id ) {
		if ( (int) $post_id === $this->watched_post ) {
			++$this->save_hooks;
		}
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
	 * Answer every checked URL with HTTP 200.
	 *
	 * @return void
	 */
	private function mock_checks() {
		add_filter(
			'pre_http_request',
			static function ( $preempt ) {
				if ( false !== $preempt ) {
					return $preempt;
				}
				return array(
					'headers'  => array(),
					'body'     => '',
					'response' => array(
						'code'    => 200,
						'message' => 'OK',
					),
				);
			}
		);
	}

	/**
	 * Run batches of a scan until it is no longer active.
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
	 * Count saved result rows.
	 *
	 * @return int
	 */
	private function result_count() {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) );
	}

	/**
	 * Count saved history summaries.
	 *
	 * @return int
	 */
	private function history_count() {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) );
	}

	/**
	 * Read a post's stored content straight from the database.
	 *
	 * @param int $post_id Post identifier.
	 * @return string
	 */
	private function stored_content( $post_id ) {
		global $wpdb;
		return (string) $wpdb->get_var( $wpdb->prepare( 'SELECT post_content FROM %i WHERE ID=%d', $wpdb->posts, $post_id ) );
	}

	/**
	 * Save one result row (stamped with the permalink it was resolved against) and return its id.
	 *
	 * @param int    $post_id Post.
	 * @param string $url URL.
	 * @param string $scan_id Scan that produced the row.
	 * @param string $status Status.
	 * @return int
	 */
	private function save_row( $post_id, $url, $scan_id = '', $status = 'broken' ) {
		global $wpdb;
		Database::save_result(
			$post_id,
			array(
				'url'            => $url,
				'text'           => 'Link',
				'type'           => 'link',
				'url_resolution' => Database::URL_RESOLUTION,
				'base'           => Scanner::reference_base( get_post( $post_id ) ),
				'scan_id'        => $scan_id,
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
	 * Seed a completed, summarised audit with one result.
	 *
	 * @return int Post ID.
	 */
	private function seed_audit() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://old.example/missing">Old</a>' ) );
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'          => 'previous-scan',
				'active'           => false,
				'status'           => 'completed',
				'total'            => 1,
				'done'             => 1,
				'started'          => time() - 120,
				'finished'         => time() - 60,
				'last_activity'    => time() - 60,
				'history_recorded' => true,
			),
			false
		);
		$this->save_row( $post, 'https://old.example/missing', 'previous-scan' );
		return $post;
	}

	/**
	 * Insert many result rows for a scan.
	 *
	 * @param int    $post_id Post.
	 * @param int    $count Number of rows.
	 * @param string $scan_id Scan identifier.
	 * @param string $host Host used in the row URLs.
	 * @return void
	 */
	private function bulk_rows( $post_id, $count, $scan_id, $host ) {
		global $wpdb;
		$now = current_time( 'mysql', true );
		for ( $i = 1; $i <= $count; $i++ ) {
			$url = 'https://' . $host . '/' . $i;
			$wpdb->insert(
				Database::table_name(),
				array(
					'post_id'        => $post_id,
					'url_hash'       => hash( 'sha256', 'link|' . $url ),
					'url'            => $url,
					'link_text'      => 'Link',
					'link_type'      => 'link',
					'status_code'    => 404,
					'final_url'      => $url,
					'status'         => 'broken',
					'error'          => '',
					'url_resolution' => Database::URL_RESOLUTION,
					'base_url'       => '',
					'scan_id'        => $scan_id,
					'checked_at'     => $now,
					'updated_at'     => $now,
				)
			);
		}
	}

	/**
	 * Parse CSV text into rows.
	 *
	 * @param string $csv CSV text.
	 * @return array[]
	 */
	private function parse_csv( $csv ) {
		$stream = fopen( 'php://memory', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- In-memory stream in a test.
		fwrite( $stream, $csv ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- In-memory stream in a test.
		rewind( $stream );
		$rows = array();
		$row  = fgetcsv( $stream, 0, ',', '"', '' );
		while ( false !== $row ) {
			$rows[] = $row;
			$row    = fgetcsv( $stream, 0, ',', '"', '' );
		}
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- In-memory stream in a test.
		return $rows;
	}

	// ------------------------------------------------------------------ 1. Replacement commit waits for the worker.

	/**
	 * The admin request has at least 10 seconds but the cron worker has less: the previous audit, dashboard and CSV
	 * export are kept, the worker error is reported, and a later scan with enough time replaces the audit.
	 *
	 * @return void
	 */
	public function test_worker_limit_below_ten_seconds_keeps_the_previous_audit() {
		$post = $this->seed_audit();
		$this->assertGreaterThanOrEqual( 1, $post );

		set_time_limit( 30 );
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started, 'The admin request limit is high enough to start.' );
		$this->assertTrue( $started['active'] );
		$this->assertSame( 'preparing', $started['status'] );
		$this->assertSame( 1, $this->result_count(), 'Starting only stages the replacement; the previous results stay.' );
		$staged = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $staged['pending_commit'] );
		$this->assertSame( 'previous-scan', $staged['previous']['scan_id'] );

		// The cron worker has a lower limit than the admin request.
		set_time_limit( 5 );
		Scanner::instance()->process_batch( $started['scan_id'] );
		set_time_limit( 30 );

		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$progress = Scanner::instance()->get_progress();
		$this->assertSame( 'previous-scan', $progress['scan_id'], 'The previous audit is the current one again.' );
		$this->assertFalse( $progress['active'] );
		$this->assertSame( 'completed', $progress['status'] );
		$this->assertStringContainsString( 'max_execution_time (5 seconds)', $progress['replace_error'], 'The worker error is reported.' );
		$this->assertStringContainsString( 'existing results were kept', $progress['replace_error'] );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $started['scan_id'] ) ), 'Nothing is rescheduled.' );
		$this->assertSame( 1, $this->result_count(), 'The previous results are unchanged.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'No lock is left behind.' );

		// Dashboard data and page.
		$dashboard = $this->ajax( 'progress' );
		$this->assertTrue( $dashboard['success'] );
		$this->assertSame( 'previous-scan', $dashboard['data']['scan_id'] );
		$this->assertSame( 1, (int) $dashboard['data']['snapshot']['all_total'] );
		$this->assertStringContainsString( 'max_execution_time (5 seconds)', $dashboard['data']['replace_error'] );
		ob_start();
		Admin::instance()->render();
		$page = ob_get_clean();
		$this->assertStringContainsString( 'max_execution_time (5 seconds)', $page, 'The dashboard shows the worker error.' );
		$this->assertStringContainsString( 'https://old.example/missing', $page, 'The previous result is still listed.' );

		// CSV export still holds the previous audit.
		$prepared = Admin::instance()->prepare_csv_download();
		$this->assertIsArray( $prepared );
		rewind( $prepared['buffer'] );
		$rows = $this->parse_csv( (string) stream_get_contents( $prepared['buffer'] ) );
		fclose( $prepared['buffer'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Temporary stream returned by the export.
		$this->assertCount( 2, $rows );
		$this->assertSame( 'https://old.example/missing', $rows[1][0] );

		// With enough time in the worker, the replacement proceeds and commits.
		$this->mock_checks();
		$again = Scanner::instance()->start();
		$this->assertNotWPError( $again );
		$this->assertSame( 1, $this->result_count(), 'Still the previous audit until the worker is ready.' );
		$state = $this->run_scan( $again['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertSame( $again['scan_id'], $state['scan_id'] );
		$this->assertArrayNotHasKey( 'pending_commit', $state );
		$this->assertArrayNotHasKey( 'replacement_error', $state );
		global $wpdb;
		$scan_ids = $wpdb->get_col( $wpdb->prepare( 'SELECT scan_id FROM %i', Database::table_name() ) );
		$this->assertSame( array( $again['scan_id'] ), $scan_ids, 'Only the new scan owns the results now.' );
	}

	/**
	 * Starting again before the worker has run keeps the original previous audit, and a failing worker restores it.
	 *
	 * @return void
	 */
	public function test_restaging_keeps_the_original_previous_audit() {
		$this->seed_audit();
		$first = Scanner::instance()->start();
		$this->assertNotWPError( $first );
		$second = Scanner::instance()->start();
		$this->assertNotWPError( $second );
		$this->assertNotSame( $first['scan_id'], $second['scan_id'] );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( $second['scan_id'], $state['scan_id'] );
		$this->assertSame( 'previous-scan', $state['previous']['scan_id'], 'The staged scan is not mistaken for the previous audit.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $first['scan_id'] ) ) );
		$this->assertSame( 1, $this->result_count() );
		$this->assertSame( 0, $this->history_count(), 'The previous audit was already summarised, so no extra summary is written.' );

		set_time_limit( 5 );
		Scanner::instance()->process_batch( $second['scan_id'] );
		set_time_limit( 30 );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$this->assertSame( 'previous-scan', get_option( Scanner::STATE_OPTION )['scan_id'] );
		$this->assertSame( 1, $this->result_count() );
	}

	/**
	 * If the first worker never runs, the staged scan times out and the previous audit is restored.
	 *
	 * @return void
	 */
	public function test_staged_scan_that_never_starts_restores_the_previous_audit() {
		$this->seed_audit();
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$state                  = get_option( Scanner::STATE_OPTION );
		$state['last_activity'] = time() - Scanner::LOCK_TTL - 30;
		update_option( Scanner::STATE_OPTION, $state, false );

		$progress = Scanner::instance()->get_progress();
		$this->assertSame( 'previous-scan', $progress['scan_id'] );
		$this->assertFalse( $progress['active'] );
		$this->assertNotSame( '', $progress['replace_error'] );

		Scanner::instance()->reconcile();
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$stored = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'previous-scan', $stored['scan_id'] );
		$this->assertArrayNotHasKey( 'pending_commit', $stored );
		$this->assertNotEmpty( $stored['replacement_error'] );
		$this->assertSame( 1, $this->result_count() );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $started['scan_id'] ) ) );
	}

	// ------------------------------------------------------------------ 2. Checked CSV writes.

	/**
	 * Make PHP stream warnings from a deliberately failing stream harmless in a test.
	 *
	 * @param callable $operation Operation that uses the failing stream.
	 * @return mixed
	 */
	private function quietly( $operation ) {
		set_error_handler( // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- A failing test stream raises PHP warnings by design.
			static function () {
				return true;
			}
		);
		try {
			return $operation();
		} finally {
			restore_error_handler();
		}
	}

	/**
	 * Open a stream whose writes start failing after a number of bytes.
	 *
	 * @param int $fail_after Bytes after which writes fail (0 fails from the first byte).
	 * @return resource
	 */
	private function failing_stream( $fail_after ) {
		UrlSniff_Failing_Stream::$fail_after = $fail_after;
		return fopen( 'urlsniffbad://csv', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Test stream wrapper.
	}

	/**
	 * A stream that fails from the first write fails the header row.
	 *
	 * @return void
	 */
	public function test_header_write_failure_is_an_error() {
		$this->seed_audit();
		$stream = $this->failing_stream( 0 );
		$result = $this->quietly(
			static function () use ( $stream ) {
				return Admin::instance()->export_csv_to( $stream );
			}
		);
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Test stream.
		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_csv_write_failed', $result->get_error_code() );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'The lock is released after a failed export.' );
	}

	/**
	 * A stream that fails in the middle of the rows fails the export instead of leaving a partial file.
	 *
	 * @return void
	 */
	public function test_mid_export_row_write_failure_is_an_error() {
		$post = $this->seed_audit();
		$this->bulk_rows( $post, 620, 'previous-scan', 'rows.example' );
		$stream = $this->failing_stream( 5000 );
		$result = $this->quietly(
			static function () use ( $stream ) {
				return Admin::instance()->export_csv_to( $stream );
			}
		);
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Test stream.
		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_csv_write_failed', $result->get_error_code() );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
	}

	/**
	 * The download builder returns an error, and no buffer, when the stream fails part-way.
	 *
	 * @return void
	 */
	public function test_failing_stream_never_produces_a_download() {
		$post = $this->seed_audit();
		$this->bulk_rows( $post, 620, 'previous-scan', 'rows.example' );
		add_filter(
			'urlsniff_csv_buffer',
			function () {
				return $this->failing_stream( 5000 );
			}
		);
		$prepared = $this->quietly(
			static function () {
				return Admin::instance()->prepare_csv_download();
			}
		);
		$this->assertWPError( $prepared );
		$this->assertSame( 'urlsniff_csv_write_failed', $prepared->get_error_code() );
		$this->assertNotSame( 'urlsniff_scan_active', $prepared->get_error_code() );
	}

	/**
	 * Unavailable temporary storage is a clear error, not an empty download.
	 *
	 * @return void
	 */
	public function test_unavailable_temporary_storage_is_an_error() {
		$this->seed_audit();
		add_filter( 'urlsniff_csv_buffer', '__return_false' );
		$prepared = Admin::instance()->prepare_csv_download();
		$this->assertWPError( $prepared );
		$this->assertSame( 'urlsniff_csv_temp_failed', $prepared->get_error_code() );
		$this->assertStringContainsString( 'temporary storage', $prepared->get_error_message() );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
	}

	/**
	 * Storage that accepts writes but does not keep them fails the completed-buffer verification.
	 *
	 * @return void
	 */
	public function test_incomplete_buffer_is_not_served() {
		$this->seed_audit();
		add_filter(
			'urlsniff_csv_buffer',
			static function () {
				UrlSniff_Failing_Stream::$swallow = true;
				return fopen( 'urlsniffbad://csv', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Test stream wrapper.
			}
		);
		$prepared = Admin::instance()->prepare_csv_download();
		$this->assertWPError( $prepared );
		$this->assertSame( 'urlsniff_csv_incomplete', $prepared->get_error_code() );
	}

	/**
	 * A normal export of more than one chunk contains every row, and the verified size matches what was written.
	 *
	 * @return void
	 */
	public function test_normal_multi_chunk_export_contains_every_row() {
		$post = $this->seed_audit();
		$this->bulk_rows( $post, 620, 'previous-scan', 'rows.example' );
		$prepared = Admin::instance()->prepare_csv_download();
		$this->assertIsArray( $prepared );
		rewind( $prepared['buffer'] );
		$csv = (string) stream_get_contents( $prepared['buffer'] );
		fclose( $prepared['buffer'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Temporary stream returned by the export.
		$this->assertSame( strlen( $csv ), $prepared['bytes'], 'The announced length is the real length.' );
		$rows = $this->parse_csv( $csv );
		$this->assertCount( 622, $rows, 'Header + the seeded row + 620 rows.' );
		$this->assertSame( 'URL', $rows[0][0] );
		$urls = array_column( array_slice( $rows, 1 ), 0 );
		$this->assertCount( 621, array_unique( $urls ), 'No row is repeated or missing across the chunks.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
	}

	// ------------------------------------------------------------------ 3. Failed history reads.

	/**
	 * Seed a completed scan whose summary has not been recorded yet.
	 *
	 * @return array{post:int,state:array}
	 */
	private function seed_unsummarised_audit() {
		$post  = self::factory()->post->create( array( 'post_content' => '<a href="https://h.example/1">1</a>' ) );
		$state = array(
			'scan_id'       => 'scan-h',
			'active'        => false,
			'status'        => 'completed',
			'total'         => 1,
			'done'          => 1,
			'started'       => time() - 120,
			'finished'      => time() - 60,
			'last_activity' => time() - 60,
		);
		update_option( Scanner::STATE_OPTION, $state, false );
		$this->save_row( $post, 'https://h.example/1', 'scan-h', 'broken' );
		$this->save_row( $post, 'https://h.example/2', 'scan-h', 'broken' );
		$this->save_row( $post, 'https://h.example/3', 'scan-h', 'ok' );
		return array(
			'post'  => $post,
			'state' => $state,
		);
	}

	/**
	 * Make the grouped history query fail while every other query keeps working.
	 *
	 * @return callable The filter, to be removed with remove_filter().
	 */
	private function break_grouped_history_query() {
		$break = static function ( $query ) {
			return false !== strpos( $query, 'GROUP BY status' ) ? 'SELECT * FROM urlsniff_forced_failure_missing_table' : $query;
		};
		add_filter( 'query', $break );
		return $break;
	}

	/**
	 * A failed grouped query is a read error: no zero-count summary, results kept, and a retry records the right totals.
	 *
	 * @return void
	 */
	public function test_failed_history_query_is_retryable_and_never_records_zero() {
		global $wpdb;
		$seed  = $this->seed_unsummarised_audit();
		$break = $this->break_grouped_history_query();

		$suppress = $wpdb->suppress_errors( true );
		$direct   = Database::save_scan_history( $seed['state'], true );
		$this->assertWPError( $direct );
		$this->assertSame( 'urlsniff_history_read_failed', $direct->get_error_code() );
		$this->assertSame( 0, $this->history_count(), 'No zero-count summary was written.' );

		Scanner::instance()->reconcile();
		$wpdb->suppress_errors( $suppress );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertEmpty( $state['history_recorded'] ?? false, 'The summary is still owed.' );
		$this->assertNotEmpty( $state['history_error'] );
		$this->assertSame( 0, $this->history_count() );
		$this->assertSame( 3, $this->result_count(), 'The results are still available.' );
		$this->assertNotSame( '', Scanner::instance()->get_progress()['history_error'] );

		remove_filter( 'query', $break );
		Scanner::instance()->reconcile();
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['history_recorded'] );
		$this->assertArrayNotHasKey( 'history_error', $state );
		$this->assertSame( 1, $this->history_count() );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-h' ), ARRAY_A );
		$this->assertSame( array( '3', '2', '0' ), array( (string) $row['result_count'], (string) $row['broken_count'], (string) $row['error_count'] ), 'The retry recorded the real totals.' );
		$this->assertSame( 3, $this->result_count() );
	}

	/**
	 * Starting a replacement scan while the summary of the previous audit cannot be read changes nothing, and a retry
	 * records the real totals.
	 *
	 * @return void
	 */
	public function test_failed_history_query_blocks_the_replacement_without_changes() {
		global $wpdb;
		$this->seed_unsummarised_audit();
		$before = get_option( Scanner::STATE_OPTION );
		$break  = $this->break_grouped_history_query();

		$suppress = $wpdb->suppress_errors( true );
		$result   = Scanner::instance()->start();
		$wpdb->suppress_errors( $suppress );
		remove_filter( 'query', $break );

		$this->assertWPError( $result );
		$this->assertSame( 'urlsniff_history_save_failed', $result->get_error_code() );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$this->assertSame( $before, get_option( Scanner::STATE_OPTION ), 'The previous scan state is unchanged.' );
		$this->assertSame( 3, $this->result_count() );
		$this->assertSame( 0, $this->history_count() );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK ) );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );

		$retry = Scanner::instance()->start();
		$this->assertNotWPError( $retry );
		$this->assertSame( 1, $this->history_count() );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-h' ), ARRAY_A );
		$this->assertSame( array( '3', '2' ), array( (string) $row['result_count'], (string) $row['broken_count'] ) );
		$this->assertSame( 3, $this->result_count(), 'The results stay until the first worker commits the replacement.' );
	}

	// ------------------------------------------------------------------ 4. Conflict-safe repairs.

	/**
	 * Create a post with two broken links and their results.
	 *
	 * @return array{post:int,a:int,b:int,original:string}
	 */
	private function repair_fixture() {
		$original           = '<p>Intro</p><a href="https://a.example/x">First</a> <a href="https://b.example/x">Second</a>';
		$post               = self::factory()->post->create( array( 'post_content' => $original ) );
		$this->watched_post = $post;
		return array(
			'post'     => $post,
			'a'        => $this->save_row( $post, 'https://a.example/x' ),
			'b'        => $this->save_row( $post, 'https://b.example/x' ),
			'original' => $original,
		);
	}

	/**
	 * Save the post through the normal WordPress save once, at the moment the repair is about to be written.
	 *
	 * @param int    $post_id Post identifier.
	 * @param string $content Content the editor saves.
	 * @return void
	 */
	private function editor_saves_before_repair( $post_id, $content ) {
		$callback = function () use ( $post_id, $content, &$callback ) {
			remove_action( 'urlsniff_before_content_save', $callback );
			wp_update_post(
				wp_slash(
					array(
						'ID'           => $post_id,
						'post_content' => $content,
					)
				)
			);
			// Only saves made by the repair are counted from here on.
			$this->save_hooks = 0;
		};
		add_action( 'urlsniff_before_content_save', $callback );
	}

	/**
	 * Commit an editor save between UrlSniff's comparison and its UPDATE, with raw SQL, as a concurrent request would.
	 *
	 * @param int    $post_id Post identifier.
	 * @param string $content Content the editor saves.
	 * @return void
	 */
	private function editor_commits_between_check_and_update( $post_id, $content ) {
		global $wpdb;
		$fired = false;
		$race  = function ( $query ) use ( &$fired, $post_id, $content, $wpdb ) {
			if ( $fired || 0 !== strpos( $query, 'UPDATE `' . $wpdb->posts . '` SET ' ) || false === strpos( $query, '`post_content` = ' ) || substr( $query, -strlen( ' WHERE `ID` = ' . $post_id ) ) !== ' WHERE `ID` = ' . $post_id ) {
				return $query;
			}
			$fired = true;
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET post_content=%s WHERE ID=%d', $wpdb->posts, $content, $post_id ) );
			return $query;
		};
		add_filter( 'query', $race, 1 );
		$this->race_callback = $race;
	}

	/**
	 * The filter registered by editor_commits_between_check_and_update().
	 *
	 * @var callable|null
	 */
	private $race_callback = null;

	/**
	 * Edit URL does not overwrite an editor save that lands after the repair was prepared.
	 *
	 * @return void
	 */
	public function test_edit_url_conflict_keeps_the_newer_content_and_the_result() {
		$fixture = $this->repair_fixture();
		$editor  = '<p>Editor added this paragraph.</p>' . $fixture['original'];
		$this->editor_saves_before_repair( $fixture['post'], $editor );

		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_content_conflict', $response['data']['code'] );
		$this->assertStringContainsString( 'changed while', $response['data']['message'] );
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ), 'The newer content is intact.' );
		$this->assertSame( 2, $this->result_count(), 'The audit rows are kept.' );
		$this->assertSame( 0, $this->save_hooks, 'The failed repair ran no save hooks.' );
	}

	/**
	 * Unlink does not overwrite an editor save that lands after the repair was prepared.
	 *
	 * @return void
	 */
	public function test_unlink_conflict_keeps_the_newer_content_and_the_result() {
		$fixture = $this->repair_fixture();
		$editor  = $fixture['original'] . '<p>Editor appended this.</p>';
		$this->editor_saves_before_repair( $fixture['post'], $editor );

		$response = $this->ajax( 'unlink', array( 'id' => (string) $fixture['a'] ) );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_content_conflict', $response['data']['code'] );
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 2, $this->result_count() );
		$this->assertSame( 0, $this->save_hooks );
	}

	/**
	 * A bulk repair does not overwrite an editor save either, and every affected result is retained and reported.
	 *
	 * @return void
	 */
	public function test_bulk_repair_conflict_keeps_the_newer_content_and_the_results() {
		$fixture = $this->repair_fixture();
		$editor  = '<h2>Heading by editor</h2>' . $fixture['original'];
		$this->editor_saves_before_repair( $fixture['post'], $editor );

		$response = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => $fixture['a'],
							'url' => 'https://b.example/x',
						),
						array(
							'id'  => $fixture['b'],
							'url' => 'https://c.example/x',
						),
					)
				),
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertCount( 2, $response['data']['fix_results'] );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
			$this->assertStringContainsString( 'changed while', $outcome['message'] );
		}
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 2, $this->result_count() );
		$this->assertSame( 0, $this->save_hooks );
	}

	/**
	 * An editor save that is committed after the comparison but before the UPDATE is still not overwritten, because
	 * the comparison is part of the UPDATE itself.
	 *
	 * @return void
	 */
	public function test_save_between_comparison_and_update_is_not_overwritten() {
		$fixture = $this->repair_fixture();
		$editor  = '<p>Committed between check and write.</p>' . $fixture['original'];
		$this->editor_commits_between_check_and_update( $fixture['post'], $editor );

		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			)
		);
		remove_filter( 'query', $this->race_callback, 1 );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_content_conflict', $response['data']['code'] );
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ), 'The concurrent commit survived.' );
		$this->assertSame( 2, $this->result_count() );
		$this->assertSame( 0, $this->save_hooks, 'No save hook ran for the refused repair.' );
	}

	/**
	 * Same race for a bulk repair with several replacements in one post.
	 *
	 * @return void
	 */
	public function test_bulk_save_between_comparison_and_update_is_not_overwritten() {
		$fixture = $this->repair_fixture();
		$editor  = '<p>Committed between check and write.</p>' . $fixture['original'];
		$this->editor_commits_between_check_and_update( $fixture['post'], $editor );

		$response = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => $fixture['a'],
							'url' => 'https://b.example/x',
						),
						array(
							'id'  => $fixture['b'],
							'url' => 'https://c.example/x',
						),
					)
				),
			)
		);
		remove_filter( 'query', $this->race_callback, 1 );
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
		}
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 2, $this->result_count() );
	}

	/**
	 * On multisite a regular site administrator has no unfiltered_html capability, so WordPress core (kses) normalises
	 * what they save. Repairs go through the normal WordPress save, so they are filtered exactly like any other edit by
	 * that user (an attribute-less "<a >" becomes "<a>"), while the repaired links themselves are unchanged. A super
	 * admin, like a single-site administrator, keeps the content exactly as the plugin wrote it.
	 *
	 * @group ms-required
	 *
	 * @return void
	 */
	public function test_regular_multisite_administrator_repairs_are_filtered_by_wordpress() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Requires multisite (run with WP_MULTISITE=1).' );
		}
		$fixture = $this->repair_fixture();

		$edit = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			),
			true
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertFalse( current_user_can( 'unfiltered_html' ), 'A regular site administrator has no unfiltered_html on multisite.' );
		$this->assertSame( '<p>Intro</p><a href="https://fixed.example/x">First</a> <a href="https://b.example/x">Second</a>', $this->stored_content( $fixture['post'] ), 'Edit URL changes only the link.' );

		$unlink = $this->ajax( 'unlink', array( 'id' => (string) $fixture['b'] ), true );
		$this->assertTrue( $unlink['success'], wp_json_encode( $unlink ) );
		$unfiltered = '<p>Intro</p><a href="https://fixed.example/x">First</a> <a >Second</a>';
		$this->assertNotSame( $unfiltered, $this->stored_content( $fixture['post'] ), 'The save was filtered by WordPress.' );
		$this->assertSame( wp_kses_post( $unfiltered ), $this->stored_content( $fixture['post'] ), 'The stored content is exactly what core filtering makes of the repaired content.' );
		$this->assertSame( '<p>Intro</p><a href="https://fixed.example/x">First</a> <a>Second</a>', $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 0, $this->result_count(), 'Both repaired results were cleared.' );
	}

	/**
	 * Without a concurrent save, all three repairs still work through the normal WordPress save: hooks run once,
	 * the post cache is fresh, and only the repaired results are cleared.
	 *
	 * @return void
	 */
	public function test_successful_repairs_use_the_normal_wordpress_save() {
		$updated_hooks = 0;
		add_action(
			'post_updated',
			static function () use ( &$updated_hooks ) {
				++$updated_hooks;
			}
		);

		// Edit URL.
		$fixture = $this->repair_fixture();
		$edit    = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertTrue( $edit['success'], wp_json_encode( $edit ) );
		$this->assertSame( '<p>Intro</p><a href="https://fixed.example/x">First</a> <a href="https://b.example/x">Second</a>', get_post( $fixture['post'] )->post_content, 'The post cache holds the new content.' );
		$this->assertSame( $this->stored_content( $fixture['post'] ), get_post( $fixture['post'] )->post_content );
		$this->assertSame( 1, $this->save_hooks, 'save_post ran once for the repaired post.' );
		$this->assertSame( 1, $updated_hooks, 'post_updated ran once.' );
		$this->assertSame( 1, $this->result_count(), 'Only the repaired result was cleared.' );

		// Unlink the other link of the same post.
		$this->save_hooks = 0;
		$unlink           = $this->ajax( 'unlink', array( 'id' => (string) $fixture['b'] ) );
		$this->assertTrue( $unlink['success'], wp_json_encode( $unlink ) );
		$this->assertSame( '<p>Intro</p><a href="https://fixed.example/x">First</a> <a >Second</a>', get_post( $fixture['post'] )->post_content );
		$this->assertSame( 1, $this->save_hooks );
		$this->assertSame( 0, $this->result_count() );

		// Bulk: two replacements in one post are one save.
		$bulk_post          = self::factory()->post->create( array( 'post_content' => '<a href="https://p.example/x">P</a> <a href="https://q.example/x">Q</a>' ) );
		$this->watched_post = $bulk_post;
		$this->save_hooks   = 0;
		$p                  = $this->save_row( $bulk_post, 'https://p.example/x' );
		$q                  = $this->save_row( $bulk_post, 'https://q.example/x' );
		$bulk               = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => $p,
							'url' => 'https://q.example/x',
						),
						array(
							'id'  => $q,
							'url' => 'https://r.example/x',
						),
					)
				),
			)
		);
		$this->assertTrue( $bulk['success'], wp_json_encode( $bulk ) );
		foreach ( $bulk['data']['fix_results'] as $outcome ) {
			$this->assertTrue( $outcome['success'] );
		}
		$this->assertSame( '<a href="https://q.example/x">P</a> <a href="https://r.example/x">Q</a>', get_post( $bulk_post )->post_content );
		$this->assertSame( 1, $this->save_hooks, 'One save for the whole post.' );
		$this->assertSame( 0, $this->result_count() );
	}

	// ------------------------------------------------------------------ 5. Buyer documentation and version.

	/**
	 * The public description covers what a buyer needs and only describes what the plugin does.
	 *
	 * @return void
	 */
	public function test_public_description_is_buyer_ready() {
		$root      = dirname( __DIR__ );
		$readme    = file_get_contents( $root . '/readme.txt' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$guide     = file_get_contents( $root . '/USER-GUIDE.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$changelog = file_get_contents( $root . '/changelog.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$this->assertSame( '1.2.3', URLSNIFF_VERSION );
		$this->assertStringContainsString( 'Stable tag: 1.2.3', $readme );
		$this->assertStringContainsString( '= 1.2.3 =', $readme );
		$this->assertStringContainsString( '## 1.2.3', $changelog );
		$this->assertStringContainsString( 'Version: 1.2.3', (string) file_get_contents( $root . '/urlsniff.php' ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents

		$description = substr( $readme, (int) strpos( $readme, '== Description ==' ), (int) strpos( $readme, '== Requirements ==' ) - (int) strpos( $readme, '== Description ==' ) );
		foreach ( array(
			'who look after sites',
			'directly from your WordPress server',
			'no paid link-checking service',
			'no API subscription',
			'no SaaS account',
			'How a scan works',
			'Start scan',
			'How broken links and images are identified',
			'HTTP 404',
			'Recheck',
			'Edit URL',
			'Unlink',
			'Bulk repairs',
			'Scan history and the current audit',
			'CSV export',
			'Scheduled scans',
			'Every 30 days',
			'What is in the downloadable plugin package',
			'Installation and first scan',
			'does not overwrite their newer version',
		) as $phrase ) {
			$this->assertStringContainsString( $phrase, $description, $phrase );
		}
		foreach ( array( $readme, $guide ) as $text ) {
			$this->assertStringContainsString( 'urlsniff-1.2.3.zip', $text );
			$this->assertStringNotContainsString( 'urlsniff-1.2.2.zip', $text );
			$this->assertStringContainsString( 'max_execution_time', $text );
		}
		$this->assertStringContainsString( 'does not overwrite that newer version', $guide );
		$this->assertStringContainsString( 'no file is sent', $guide );
		$this->assertStringContainsString( 'first background batch', $readme );
	}
}
