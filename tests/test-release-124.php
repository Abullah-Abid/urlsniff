<?php
/**
 * Regression tests for the UrlSniff 1.2.4 review fixes: byte-exact atomic repairs, the DOM check before a replacement
 * commits, CSV export of the previous audit while a replacement is staged, network deactivation and the localized
 * live results (the latter has its own Node test, tests/js/localization.test.js).
 *
 * @package UrlSniff
 */

use UrlSniff\Admin;
use UrlSniff\Database;
use UrlSniff\Scanner;

/**
 * Covers the six issues raised in the WPBay review of UrlSniff 1.2.3.
 *
 * @package UrlSniff
 */
class UrlSniff_Release_124_Test extends WP_Ajax_UnitTestCase {
	/**
	 * Number of save_post runs for the watched post.
	 *
	 * @var int
	 */
	private $save_hooks = 0;

	/**
	 * Post whose saves are counted.
	 *
	 * @var int
	 */
	private $watched_post = 0;

	/**
	 * Race filter registered by a test, removed in tear_down().
	 *
	 * @var callable|null
	 */
	private $race_callback = null;

	/**
	 * Start from an empty UrlSniff state.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		global $wpdb;
		$this->save_hooks   = 0;
		$this->watched_post = 0;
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
		add_action( 'save_post', array( $this, 'count_save' ), 10, 1 );
	}

	/**
	 * Remove scheduled batches and the race filter.
	 *
	 * @return void
	 */
	public function tear_down() {
		if ( $this->race_callback ) {
			remove_filter( 'query', $this->race_callback, 1 );
			$this->race_callback = null;
		}
		wp_unschedule_hook( Scanner::BATCH_HOOK );
		parent::tear_down();
	}

	/**
	 * Count saves of the watched post.
	 *
	 * @param int $post_id Post identifier.
	 * @return void
	 */
	public function count_save( $post_id ) {
		if ( (int) $post_id === $this->watched_post ) {
			++$this->save_hooks;
		}
	}

	// ------------------------------------------------------------------ Helpers.

	/**
	 * Run an AJAX action as an administrator and decode the JSON response.
	 *
	 * @param string $action Action name without the prefix.
	 * @param array  $post Extra POST values.
	 * @return array
	 */
	private function ajax( $action, $post = array() ) {
		$user = self::factory()->user->create( array( 'role' => 'administrator' ) );
		if ( is_multisite() ) {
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
		for ( $batch = 0; $batch < 40; $batch++ ) {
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
	 * Save one result row and return its id.
	 *
	 * @param int    $post_id Post.
	 * @param string $url URL.
	 * @param string $scan_id Scan that produced the row.
	 * @return int
	 */
	private function save_row( $post_id, $url, $scan_id = '' ) {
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
				'code'      => 404,
				'final_url' => $url,
				'status'    => 'broken',
				'error'     => '',
			)
		);
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE post_id=%d AND url=%s', Database::table_name(), $post_id, $url ) );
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
	 * Mark a completed, summarised audit as the current one and return the post it belongs to.
	 *
	 * @param int $rows Number of extra result rows.
	 * @return int Post ID.
	 */
	private function seed_audit( $rows = 0 ) {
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
		if ( $rows ) {
			$this->bulk_rows( $post, $rows, 'previous-scan', 'old.example' );
		}
		return $post;
	}

	/**
	 * Run the CSV export and return the parsed rows, or the error.
	 *
	 * @return array[]|\WP_Error
	 */
	private function export_rows() {
		$prepared = Admin::instance()->prepare_csv_download();
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		rewind( $prepared['buffer'] );
		$csv = (string) stream_get_contents( $prepared['buffer'] );
		fclose( $prepared['buffer'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Temporary stream returned by the export.
		$this->assertSame( strlen( $csv ), $prepared['bytes'] );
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

	// ------------------------------------------------------------------ 1. Byte-exact atomic repair.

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
	 * Commit an editor save with raw SQL after UrlSniff's PHP comparison and before its UPDATE.
	 *
	 * @param int    $post_id Post identifier.
	 * @param string $content Content the editor saves.
	 * @return void
	 */
	private function editor_commits_between_check_and_update( $post_id, $content ) {
		global $wpdb;
		$fired               = false;
		$race                = function ( $query ) use ( &$fired, $post_id, $content, $wpdb ) {
			if ( $fired || 0 !== strpos( $query, 'UPDATE `' . $wpdb->posts . '` SET ' ) || false === strpos( $query, '`post_content` = ' ) || substr( $query, -strlen( ' WHERE `ID` = ' . $post_id ) ) !== ' WHERE `ID` = ' . $post_id ) {
				return $query;
			}
			$fired = true;
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET post_content=%s WHERE ID=%d', $wpdb->posts, $content, $post_id ) );
			return $query;
		};
		$this->race_callback = $race;
		add_filter( 'query', $race, 1 );
	}

	/**
	 * Skip the test unless the database compares post_content case-insensitively, as a default WordPress install does.
	 *
	 * @param int    $post_id Post identifier.
	 * @param string $content Stored content.
	 * @return void
	 */
	private function require_case_insensitive_collation( $post_id, $content ) {
		global $wpdb;
		$matches = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ID=%d AND post_content=%s', $wpdb->posts, $post_id, strtoupper( $content ) ) );
		if ( 1 !== $matches ) {
			$this->markTestSkipped( 'The test database compares post_content case-sensitively; this regression needs the default case-insensitive WordPress collation.' );
		}
	}

	/**
	 * The collation really is case-insensitive here, so the old predicate (a plain "post_content = ...") would pass the
	 * case-only change. Documents why the following tests are meaningful.
	 *
	 * @return void
	 */
	public function test_test_database_is_case_insensitive_so_the_race_is_realistic() {
		$fixture = $this->repair_fixture();
		$this->require_case_insensitive_collation( $fixture['post'], $fixture['original'] );
		$this->assertTrue( true );
	}

	/**
	 * A case-only concurrent edit committed after the PHP comparison and before the UPDATE is a conflict.
	 *
	 * @return void
	 */
	public function test_case_only_edit_between_comparison_and_update_is_a_conflict() {
		$fixture = $this->repair_fixture();
		$this->require_case_insensitive_collation( $fixture['post'], $fixture['original'] );
		$editor = str_replace( 'Intro', 'INTRO', $fixture['original'] );
		$this->assertNotSame( $editor, $fixture['original'] );
		$this->editor_commits_between_check_and_update( $fixture['post'], $editor );

		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_content_conflict', $response['data']['code'] );
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ), "The editor's exact content survives." );
		$this->assertSame( 2, $this->result_count(), 'Both audit rows are kept.' );
		$this->assertSame( 0, $this->save_hooks, 'No save hook ran for the refused repair.' );
	}

	/**
	 * A change of trailing whitespace only (equal under PAD SPACE collations) is a conflict too.
	 *
	 * @return void
	 */
	public function test_trailing_space_only_edit_between_comparison_and_update_is_a_conflict() {
		$fixture = $this->repair_fixture();
		$editor  = $fixture['original'] . '   ';
		$this->editor_commits_between_check_and_update( $fixture['post'], $editor );

		$response = $this->ajax( 'unlink', array( 'id' => (string) $fixture['a'] ) );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_content_conflict', $response['data']['code'] );
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 2, $this->result_count() );
	}

	/**
	 * Bulk repairs use the same byte-exact predicate and keep every affected row on a conflict.
	 *
	 * @return void
	 */
	public function test_bulk_repair_case_only_edit_is_a_conflict_and_keeps_the_rows() {
		$fixture = $this->repair_fixture();
		$this->require_case_insensitive_collation( $fixture['post'], $fixture['original'] );
		$editor = str_replace( 'Intro', 'INTRO', $fixture['original'] );
		$this->editor_commits_between_check_and_update( $fixture['post'], $editor );

		$response = $this->ajax(
			'bulk_fix',
			array(
				'fixes' => wp_json_encode(
					array(
						array(
							'id'  => $fixture['a'],
							'url' => 'https://c.example/x',
						),
						array(
							'id'  => $fixture['b'],
							'url' => 'https://d.example/x',
						),
					)
				),
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
		}
		$this->assertSame( $editor, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( 2, $this->result_count() );
		$this->assertSame( 0, $this->save_hooks );
	}

	/**
	 * Without a concurrent change the repair still works and uses the normal WordPress save.
	 *
	 * @return void
	 */
	public function test_uncontended_repair_still_works() {
		$fixture  = $this->repair_fixture();
		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $fixture['a'],
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$expected = '<p>Intro</p><a href="https://fixed.example/x">First</a> <a href="https://b.example/x">Second</a>';
		$this->assertSame( $expected, $this->stored_content( $fixture['post'] ) );
		$this->assertSame( $expected, get_post( $fixture['post'] )->post_content, 'The post cache holds the new content.' );
		$this->assertSame( 1, $this->save_hooks, 'save_post ran once.' );
		$this->assertSame( 1, $this->result_count(), 'Only the repaired result was cleared.' );
	}

	/**
	 * Content with multibyte characters and percent signs is compared and repaired correctly.
	 *
	 * @return void
	 */
	public function test_repair_of_multibyte_content_with_percent_signs() {
		$original           = '<p>Café 100% – ünïcödé</p><a href="https://a.example/x">First</a>';
		$post               = self::factory()->post->create( array( 'post_content' => $original ) );
		$this->watched_post = $post;
		$id                 = $this->save_row( $post, 'https://a.example/x' );
		$response           = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $id,
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertSame( '<p>Café 100% – ünïcödé</p><a href="https://fixed.example/x">First</a>', $this->stored_content( $post ) );
	}

	// ------------------------------------------------------------------ 2. DOM check before the commit.

	/**
	 * The first worker runs without the DOM extension: the staged replacement is aborted, the previous audit (rows,
	 * dashboard state and CSV) is untouched, an actionable error is shown, and a later scan completes normally.
	 *
	 * @return void
	 */
	public function test_first_worker_without_dom_restores_the_previous_audit() {
		global $wpdb;
		$this->mock_checks();
		$this->seed_audit( 3 );
		$before_rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id,url,scan_id,status FROM %i ORDER BY id', Database::table_name() ), ARRAY_A );
		$this->assertCount( 4, $before_rows );
		$csv_before = $this->export_rows();
		$this->assertIsArray( $csv_before );
		$this->assertCount( 5, $csv_before, 'Header + 4 rows.' );

		// Stage the replacement with DOM available.
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$staged = get_option( Scanner::STATE_OPTION );
		$this->assertNotEmpty( $staged['pending_commit'], 'The replacement is staged, not committed.' );
		$scan_id = $staged['scan_id'];
		$this->assertSame( 4, $this->result_count() );

		// The first worker runs on a request without DOM.
		add_filter( 'urlsniff_dom_available', '__return_false' );
		Scanner::instance()->process_batch( $scan_id );
		remove_filter( 'urlsniff_dom_available', '__return_false' );

		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'previous-scan', $state['scan_id'], 'The previous audit is the current state again.' );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertEmpty( $state['active'] );
		$this->assertArrayNotHasKey( 'pending_commit', $state );
		$this->assertStringContainsString( 'PHP DOM extension', $state['replacement_error'] );
		$this->assertStringContainsString( 'ext-dom', $state['replacement_error'] );
		$progress = Scanner::instance()->get_progress();
		$this->assertFalse( $progress['active'] );
		$this->assertFalse( $progress['pending_commit'] );
		$this->assertStringContainsString( Scanner::dom_message(), $progress['replace_error'] );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $scan_id ) ), 'No continuation stays scheduled.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'The scan lock is released.' );

		$after_rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id,url,scan_id,status FROM %i ORDER BY id', Database::table_name() ), ARRAY_A );
		$this->assertSame( $before_rows, $after_rows, 'The previous dashboard rows are unchanged.' );
		$this->assertSame( $csv_before, $this->export_rows(), 'The previous CSV is still available and identical.' );

		// The dependency is back: a new replacement scan completes.
		$restarted = Scanner::instance()->start();
		$this->assertNotWPError( $restarted );
		$new_id = get_option( Scanner::STATE_OPTION )['scan_id'];
		$this->assertNotSame( $scan_id, $new_id );
		$final = $this->run_scan( $new_id );
		$this->assertSame( 'completed', $final['status'] );
		$this->assertSame( $new_id, $final['scan_id'] );
		$this->assertArrayNotHasKey( 'replacement_error', $final );
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id=%s', Database::table_name(), 'previous-scan' ) ), 'The old audit was replaced only by the successful scan.' );
	}

	// ------------------------------------------------------------------ 2b. Execution budget before the commit.

	/**
	 * Run the first worker of a staged replacement after startup used part of the request time, and return what it left.
	 *
	 * @param int   $limit PHP max_execution_time to simulate.
	 * @param float $startup Seconds of the limit already used when the worker starts.
	 * @return array{scan_id:string,state:array}
	 */
	private function first_worker_with_startup( $limit, $startup ) {
		$previous_limit = (int) ini_get( 'max_execution_time' );
		$request        = $_SERVER['REQUEST_TIME_FLOAT'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Test-only save of the server variable that is restored below.
		$started        = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$scan_id = get_option( Scanner::STATE_OPTION )['scan_id'];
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
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		return array(
			'scan_id' => $scan_id,
			'state'   => get_option( Scanner::STATE_OPTION ),
		);
	}

	/**
	 * Assert that the previous audit is exactly as before and a later normal scan replaces it.
	 *
	 * @param array $before_rows Result rows before the worker ran.
	 * @param array $csv_before CSV rows before the worker ran.
	 * @param array $outcome Result of first_worker_with_startup().
	 * @return void
	 */
	private function assert_previous_audit_intact( $before_rows, $csv_before, $outcome ) {
		global $wpdb;
		$state = $outcome['state'];
		$this->assertSame( 'previous-scan', $state['scan_id'] );
		$this->assertSame( 'completed', $state['status'] );
		$this->assertEmpty( $state['active'] );
		$this->assertArrayNotHasKey( 'pending_commit', $state );
		$this->assertStringContainsString( 'max_execution_time', $state['replacement_error'] );
		$this->assertStringContainsString( 'start a new scan', $state['replacement_error'] );
		$this->assertStringContainsString( 'existing results were kept', $state['replacement_error'] );
		$this->assertSame( $state['replacement_error'], Scanner::instance()->get_progress()['replace_error'] );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $outcome['scan_id'] ) ) );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
		$after = $wpdb->get_results( $wpdb->prepare( 'SELECT id,url,scan_id,status FROM %i ORDER BY id', Database::table_name() ), ARRAY_A );
		$this->assertSame( $before_rows, $after, 'The previous dashboard rows are unchanged.' );
		$this->assertSame( $csv_before, $this->export_rows(), 'The previous CSV is unchanged.' );
		$this->assertSame( 1, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id=%s', Database::history_table_name(), 'previous-scan' ) ), 'The previous history summary is intact.' );
	}

	/**
	 * Seed a summarised audit with its history row and return its rows and CSV.
	 *
	 * @return array{0:array,1:array}
	 */
	private function seed_audit_with_history() {
		global $wpdb;
		$this->seed_audit( 3 );
		Database::save_scan_history( get_option( Scanner::STATE_OPTION ), true );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id,url,scan_id,status FROM %i ORDER BY id', Database::table_name() ), ARRAY_A );
		return array( $rows, $this->export_rows() );
	}

	/**
	 * Startup used the whole limit (zero budget): the replacement is not committed.
	 *
	 * @return void
	 */
	public function test_zero_budget_keeps_the_previous_audit() {
		$this->mock_checks();
		list( $rows, $csv ) = $this->seed_audit_with_history();
		$outcome            = $this->first_worker_with_startup( 12, 9 );
		$this->assert_previous_audit_intact( $rows, $csv, $outcome );
		$this->assertStringContainsString( 'Only 0', $outcome['state']['replacement_error'] );
	}

	/**
	 * A budget just below the time one check needs is treated the same way.
	 *
	 * @return void
	 */
	public function test_near_zero_budget_keeps_the_previous_audit() {
		$this->mock_checks();
		list( $rows, $csv ) = $this->seed_audit_with_history();
		// Limit 12, startup 5.5 s, safety margin 5 s: about 1.5 s of budget, below the 2 s one check needs.
		$outcome = $this->first_worker_with_startup( 12, 5.5 );
		$this->assert_previous_audit_intact( $rows, $csv, $outcome );
	}

	/**
	 * A budget forced to zero by the batch budget filter (unlimited PHP time) is also refused with a clear message.
	 *
	 * @return void
	 */
	public function test_filtered_zero_budget_keeps_the_previous_audit() {
		$this->mock_checks();
		list( $rows, $csv ) = $this->seed_audit_with_history();
		add_filter( 'urlsniff_batch_time_budget', '__return_zero' );
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$scan_id = get_option( Scanner::STATE_OPTION )['scan_id'];
		Scanner::instance()->process_batch( $scan_id );
		remove_filter( 'urlsniff_batch_time_budget', '__return_zero' );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( 'previous-scan', $state['scan_id'] );
		$this->assertStringContainsString( 'needs to check one URL', $state['replacement_error'] );
		$this->assertSame( $rows, $GLOBALS['wpdb']->get_results( $GLOBALS['wpdb']->prepare( 'SELECT id,url,scan_id,status FROM %i ORDER BY id', Database::table_name() ), ARRAY_A ) );
		$this->assertSame( $csv, $this->export_rows() );
	}

	/**
	 * With enough budget the staged replacement commits and the scan completes, also right after an aborted attempt.
	 *
	 * @return void
	 */
	public function test_sufficient_budget_commits_and_completes_after_an_aborted_attempt() {
		global $wpdb;
		$this->mock_checks();
		list( $rows, $csv ) = $this->seed_audit_with_history();
		$outcome            = $this->first_worker_with_startup( 12, 9 );
		$this->assert_previous_audit_intact( $rows, $csv, $outcome );

		// Plenty of time (generous limit, fresh request): the next scan replaces the audit and completes.
		$restarted = Scanner::instance()->start();
		$this->assertNotWPError( $restarted );
		$new_id = get_option( Scanner::STATE_OPTION )['scan_id'];
		$final  = $this->run_scan( $new_id );
		$this->assertSame( 'completed', $final['status'] );
		$this->assertSame( $new_id, $final['scan_id'] );
		$this->assertArrayNotHasKey( 'replacement_error', $final );
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id=%s', Database::table_name(), 'previous-scan' ) ) );
	}

	/**
	 * A limit of 12 seconds with an ordinary 1 second startup (budget about 6 s) commits normally.
	 *
	 * @return void
	 */
	public function test_ordinary_startup_with_a_twelve_second_limit_commits() {
		global $wpdb;
		$this->mock_checks();
		$this->seed_audit_with_history();
		$outcome = $this->first_worker_with_startup( 12, 1 );
		$this->assertNotSame( 'previous-scan', $outcome['state']['scan_id'], 'The replacement committed.' );
		$this->assertArrayNotHasKey( 'pending_commit', $outcome['state'] );
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id=%s', Database::table_name(), 'previous-scan' ) ), 'The previous rows were replaced.' );
	}

	// ------------------------------------------------------------------ 3. CSV of the previous audit while a replacement is staged.

	/**
	 * Create published posts with an external link each, so a first batch cannot finish the scan.
	 *
	 * @param int $count Number of posts.
	 * @return void
	 */
	private function create_scannable_posts( $count ) {
		for ( $i = 1; $i <= $count; $i++ ) {
			self::factory()->post->create( array( 'post_content' => '<a href="https://new.example/' . $i . '">Link</a>' ) );
		}
	}

	/**
	 * Every row of the previous audit can be exported while the replacement waits for its first worker, also when the
	 * worker tries to start in the middle of the export; the export holds the lock, so the worker cannot commit.
	 *
	 * @return void
	 */
	public function test_previous_audit_is_exported_while_the_replacement_is_staged() {
		$this->mock_checks();
		$post = $this->seed_audit( 619 );
		// A leftover row of an unrelated scan must never appear in the export.
		$this->bulk_rows( $post, 3, 'orphan-scan', 'orphan.example' );
		$this->create_scannable_posts( 12 );

		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertNotEmpty( $state['pending_commit'] );
		$scan_id = $state['scan_id'];
		$this->assertTrue( Scanner::instance()->get_progress()['pending_commit'] );

		// 1. The worker is held back: export the previous audit.
		$rows = $this->export_rows();
		$this->assertIsArray( $rows );
		$this->assertCount( 621, $rows, 'Header + every one of the 620 previous rows.' );
		$urls = array_column( array_slice( $rows, 1 ), 0 );
		$this->assertCount( 620, array_unique( $urls ), 'No duplicates.' );
		foreach ( $urls as $url ) {
			$this->assertStringContainsString( 'old.example', $url, 'Only the previous audit is exported.' );
		}
		$this->assertTrue( get_option( Scanner::STATE_OPTION )['pending_commit'], 'The export did not commit the replacement.' );

		// 2. The first worker is released while the snapshot is being generated.
		$worker_ran = 0;
		$release    = function () use ( $scan_id, &$worker_ran ) {
			if ( 0 === $worker_ran ) {
				++$worker_ran;
				Scanner::instance()->process_batch( $scan_id );
			}
		};
		add_action( 'urlsniff_csv_chunk_written', $release );
		$rows = $this->export_rows();
		remove_action( 'urlsniff_csv_chunk_written', $release );
		$this->assertSame( 1, $worker_ran );
		$this->assertIsArray( $rows );
		$this->assertCount( 621, $rows, 'The export is complete.' );
		foreach ( array_slice( $rows, 1 ) as $row ) {
			$this->assertStringContainsString( 'old.example', $row[0], 'Rows of exactly one audit.' );
		}
		$this->assertTrue( get_option( Scanner::STATE_OPTION )['pending_commit'], 'The worker could not commit while the export held the lock.' );
		$this->assertSame( 620, $this->result_count(), 'Every previous row is still there; staging removed the unrelated rows.' );
	}

	/**
	 * Once the worker has committed and replaced the current results, the export is refused.
	 *
	 * @return void
	 */
	public function test_export_is_blocked_after_the_replacement_committed() {
		$this->mock_checks();
		$this->seed_audit( 5 );
		$this->create_scannable_posts( 12 );
		Scanner::instance()->start();
		$scan_id = get_option( Scanner::STATE_OPTION )['scan_id'];

		Scanner::instance()->process_batch( $scan_id );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertTrue( $state['active'], 'The replacement is still scanning.' );
		$this->assertArrayNotHasKey( 'pending_commit', $state, 'The worker committed the replacement.' );

		$export = Admin::instance()->prepare_csv_download();
		$this->assertWPError( $export );
		$this->assertSame( 'urlsniff_scan_active', $export->get_error_code() );
	}

	/**
	 * An ordinary export of a completed audit is unchanged.
	 *
	 * @return void
	 */
	public function test_ordinary_export_still_works() {
		$this->seed_audit( 5 );
		$rows = $this->export_rows();
		$this->assertIsArray( $rows );
		$this->assertCount( 7, $rows, 'Header + 6 rows.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ) );
	}

	// ------------------------------------------------------------------ 4. Network deactivation.

	/**
	 * Give a site a recurring schedule, an in-progress scan, settings, results and history.
	 *
	 * @param int $blog_id Site to prepare.
	 * @return void
	 */
	private function prepare_site( $blog_id ) {
		switch_to_blog( $blog_id );
		try {
			Database::activate();
			update_option( 'urlsniff_settings', array_merge( Database::default_settings(), array( 'scan_frequency' => 'weekly' ) ) );
			wp_schedule_event( time() + 600, 'weekly', Scanner::SCHEDULE_HOOK );
			wp_schedule_single_event( time() + 600, Scanner::BATCH_HOOK, array( 'running-' . $blog_id ) );
			wp_schedule_single_event( time() + 600, 'other_plugin_event' );
			update_option(
				Scanner::STATE_OPTION,
				array(
					'scan_id'       => 'running-' . $blog_id,
					'active'        => true,
					'status'        => 'scanning',
					'total'         => 10,
					'done'          => 3,
					'started'       => time() - 30,
					'last_activity' => time(),
					'finished'      => 0,
				),
				false
			);
			$post = self::factory()->post->create( array( 'post_content' => '<a href="https://old.example/x">Old</a>' ) );
			$this->save_row( $post, 'https://old.example/x', 'older-scan' );
			Database::save_scan_history(
				array(
					'scan_id'  => 'older-scan',
					'status'   => 'completed',
					'total'    => 1,
					'done'     => 1,
					'started'  => time() - 600,
					'finished' => time() - 500,
				),
				true
			);
		} finally {
			restore_current_blog();
		}
	}

	/**
	 * Read what a site holds after deactivation.
	 *
	 * @param int $blog_id Site.
	 * @return array
	 */
	private function site_snapshot( $blog_id ) {
		global $wpdb;
		switch_to_blog( $blog_id );
		try {
			wp_cache_delete( Scanner::STATE_OPTION, 'options' );
			wp_cache_delete( 'alloptions', 'options' );
			$state = get_option( Scanner::STATE_OPTION );
			return array(
				'schedule' => wp_next_scheduled( Scanner::SCHEDULE_HOOK ),
				'batch'    => wp_next_scheduled( Scanner::BATCH_HOOK, array( 'running-' . $blog_id ) ),
				'other'    => wp_next_scheduled( 'other_plugin_event' ),
				'active'   => ! empty( $state['active'] ),
				'status'   => $state['status'] ?? '',
				'settings' => get_option( 'urlsniff_settings' ),
				'results'  => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) ),
				'history'  => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) ),
			);
		} finally {
			restore_current_blog();
		}
	}

	/**
	 * Network deactivation interrupts every site's scan and clears every site's UrlSniff events, and keeps data.
	 *
	 * @group ms-required
	 * @return void
	 */
	public function test_network_deactivation_cleans_every_site_and_keeps_data() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a multisite install (run with WP_MULTISITE=1).' );
		}
		$main  = get_current_blog_id();
		$one   = self::factory()->blog->create();
		$two   = self::factory()->blog->create();
		$sites = array( $main, $one, $two );
		foreach ( $sites as $site ) {
			$this->prepare_site( $site );
		}

		Scanner::deactivate( true );

		$this->assertSame( $main, get_current_blog_id(), 'The original blog context is restored.' );
		foreach ( $sites as $site ) {
			$snapshot = $this->site_snapshot( $site );
			$this->assertFalse( $snapshot['schedule'], "Site {$site}: the recurring scan is unscheduled." );
			$this->assertFalse( $snapshot['batch'], "Site {$site}: the batch event is removed." );
			$this->assertNotFalse( $snapshot['other'], "Site {$site}: another plugin's event is untouched." );
			$this->assertFalse( $snapshot['active'], "Site {$site}: the scan is no longer active." );
			$this->assertSame( 'interrupted', $snapshot['status'], "Site {$site}: the scan is recorded as interrupted." );
			$this->assertSame( 'weekly', $snapshot['settings']['scan_frequency'], "Site {$site}: settings survive." );
			$this->assertSame( 1, $snapshot['results'], "Site {$site}: completed results survive." );
			$this->assertGreaterThanOrEqual( 1, $snapshot['history'], "Site {$site}: history survives." );
		}
	}

	/**
	 * Deactivating on one site affects only that site, even on a multisite network.
	 *
	 * @group ms-required
	 * @return void
	 */
	public function test_single_site_deactivation_is_scoped_to_that_site() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a multisite install (run with WP_MULTISITE=1).' );
		}
		$main  = get_current_blog_id();
		$other = self::factory()->blog->create();
		$this->prepare_site( $main );
		$this->prepare_site( $other );

		Scanner::deactivate( false );

		$mine = $this->site_snapshot( $main );
		$this->assertFalse( $mine['schedule'] );
		$this->assertFalse( $mine['batch'] );
		$this->assertFalse( $mine['active'] );
		$this->assertSame( 'interrupted', $mine['status'] );
		$this->assertNotFalse( $mine['other'] );

		$theirs = $this->site_snapshot( $other );
		$this->assertNotFalse( $theirs['schedule'], 'The other site keeps its recurring scan.' );
		$this->assertNotFalse( $theirs['batch'], 'The other site keeps its batch event.' );
		$this->assertTrue( $theirs['active'], 'The other site keeps its running scan.' );
		$this->assertSame( 'scanning', $theirs['status'] );
		$this->assertSame( 1, $theirs['results'] );
	}

	/**
	 * Single-site deactivation (no network) keeps its behaviour.
	 *
	 * @return void
	 */
	public function test_deactivation_interrupts_the_scan_and_clears_events() {
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'running',
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 4,
				'done'          => 1,
				'started'       => time() - 30,
				'last_activity' => time(),
				'finished'      => 0,
			),
			false
		);
		wp_schedule_event( time() + 600, 'weekly', Scanner::SCHEDULE_HOOK );
		wp_schedule_single_event( time() + 600, Scanner::BATCH_HOOK, array( 'running' ) );
		Scanner::deactivate();
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertFalse( $state['active'] );
		$this->assertSame( 'interrupted', $state['status'] );
		$this->assertFalse( wp_next_scheduled( Scanner::SCHEDULE_HOOK ) );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( 'running' ) ) );
	}

	// ------------------------------------------------------------------ 6. Localized live results.

	/**
	 * The strings the script receives are translated through the urlsniff text domain, including the strings added for
	 * the live result rows. (The rebuilt rows are verified by tests/js/localization.test.js.)
	 *
	 * @return void
	 */
	public function test_script_strings_use_the_loaded_translation() {
		$translate = static function ( $translation, $text, $domain ) {
			return 'urlsniff' === $domain ? '[xx] ' . $text : $translation;
		};
		add_filter( 'gettext', $translate, 10, 3 );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		wp_deregister_script( 'urlsniff-admin' );
		Admin::instance()->assets( 'toplevel_page_urlsniff' );
		remove_filter( 'gettext', $translate, 10 );
		$data = wp_scripts()->get_data( 'urlsniff-admin', 'data' );
		$this->assertIsString( $data );
		$this->assertStringContainsString( '"noResults":"[xx] No results match your filters', $data );
		$this->assertStringContainsString( '"replacementUrlFor":"[xx] Replacement URL for %s"', $data );
		$this->assertStringContainsString( '"statusBroken":"[xx] Broken"', $data );
		$this->assertStringContainsString( '"retryAutomatically":"[xx] %s UrlSniff will retry automatically."', $data );
	}

	/**
	 * Every key the script reads is provided by PHP, and the script has no English literals for user-facing text.
	 *
	 * @return void
	 */
	public function test_every_script_string_key_is_localized() {
		$script = file_get_contents( dirname( __DIR__ ) . '/assets/admin.js' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads a local plugin file in a test.
		$admin  = file_get_contents( dirname( __DIR__ ) . '/includes/class-admin.php' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads a local plugin file in a test.
		preg_match_all( "/(?:text|format)\('(\w+)'|config\.strings\.(\w+)/", $script, $matches );
		$keys = array_unique( array_filter( array_merge( $matches[1], $matches[2] ) ) );
		$this->assertNotEmpty( $keys );
		foreach ( $keys as $key ) {
			$this->assertStringContainsString( "'" . $key . "'", $admin, "String key {$key} is localized in PHP." );
		}
		foreach ( array( "'Recheck'", "'Unlink'", "'Dismiss'", "'Edit URL'", "'Result actions'", 'Replacement URL for ', 'Redirects to ', 'No results match', 'will retry automatically', "'Content removed'" ) as $english ) {
			$this->assertStringNotContainsString( $english, $script, "{$english} is not hard-coded in the script." );
		}
	}
}
