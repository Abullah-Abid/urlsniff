<?php
/**
 * Regression tests for the UrlSniff 1.2.1 review fixes: bulk replacement consistency, progress ownership, execution
 * limit prerequisites, consistent CSV snapshots and legacy repair eligibility.
 *
 * @package UrlSniff
 */

use UrlSniff\Admin;
use UrlSniff\Database;
use UrlSniff\Scanner;

/**
 * Covers the six issues raised in the WPBay review of UrlSniff 1.2.0.
 *
 * @package UrlSniff
 */
class UrlSniff_Review_121_Test extends WP_Ajax_UnitTestCase {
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
	 * Number of post updates seen by the counting filter.
	 *
	 * @var int
	 */
	private $post_updates = 0;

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
		$this->post_updates            = 0;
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
	}

	/**
	 * Restore the execution limit and remove scheduled batches.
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
		parent::tear_down();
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
	 * Count saved result rows.
	 *
	 * @return int
	 */
	private function result_count() {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::table_name() ) );
	}

	/**
	 * Save one result row (stamped with the permalink it was resolved against) and return its id.
	 *
	 * @param int    $post_id Post.
	 * @param string $url URL.
	 * @param string $scan_id Scan that produced the row, or an empty string for a legacy row.
	 * @param string $status Status.
	 * @param int    $resolution URL resolution marker (0 = saved by 1.1.1 or earlier, without a post address).
	 * @return int
	 */
	private function save_row( $post_id, $url, $scan_id = '', $status = 'broken', $resolution = Database::URL_RESOLUTION ) {
		global $wpdb;
		Database::save_result(
			$post_id,
			array(
				'url'            => $url,
				'text'           => 'Link',
				'type'           => 'link',
				'url_resolution' => $resolution,
				'base'           => $resolution >= Database::URL_RESOLUTION ? Scanner::reference_base( get_post( $post_id ) ) : '',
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
	 * Count post updates made by wp_update_post().
	 *
	 * @param array $data Post data about to be saved.
	 * @return array
	 */
	public function count_post_update( $data ) {
		// WordPress inserts a revision through this filter too; count only updates to the original post.
		if ( 'revision' === ( $data['post_type'] ?? '' ) ) {
			return $data;
		}
		++$this->post_updates;
		return $data;
	}

	/**
	 * Send bulk replacements through the AJAX handler.
	 *
	 * @param array $fixes List of id and url pairs.
	 * @return array Decoded response.
	 */
	private function bulk( $fixes ) {
		return $this->ajax( 'bulk_fix', array( 'fixes' => wp_json_encode( $fixes ) ) );
	}

	/**
	 * Selection orders for the chained replacement test.
	 *
	 * @return array
	 */
	public function chain_orders() {
		return array(
			'A to B first' => array( false ),
			'B to C first' => array( true ),
		);
	}

	// ------------------------------------------------------------------ 1. Bulk replacement consistency.

	/**
	 * A to B and B to C: the original A becomes B and the original B becomes C, in either selection order, in one update.
	 *
	 * @dataProvider chain_orders
	 * @param bool $reverse Whether the B to C replacement is selected first.
	 * @return void
	 */
	public function test_chained_replacements_use_the_original_content( $reverse ) {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a> <a href="https://b.example/x">Second</a>' ) );
		$a    = $this->save_row( $post, 'https://a.example/x' );
		$b    = $this->save_row( $post, 'https://b.example/x' );

		$fixes = array(
			array(
				'id'  => $a,
				'url' => 'https://b.example/x',
			),
			array(
				'id'  => $b,
				'url' => 'https://c.example/x',
			),
		);
		if ( $reverse ) {
			$fixes = array_reverse( $fixes );
		}
		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk( $fixes );
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertTrue( $outcome['success'], wp_json_encode( $response ) );
		}
		$this->assertSame( array( (int) $fixes[0]['id'], (int) $fixes[1]['id'] ), array_map( 'intval', wp_list_pluck( $response['data']['fix_results'], 'id' ) ), 'Results follow the selection order.' );
		$this->assertSame( '<a href="https://b.example/x">First</a> <a href="https://c.example/x">Second</a>', get_post( $post )->post_content );
		$this->assertSame( 1, $this->post_updates, 'All valid replacements are written in one update.' );
		$this->assertSame( 0, $this->result_count(), 'Both applied results are cleared.' );
	}

	/**
	 * Each post is updated once, even when its replacements are interleaved with another post's.
	 *
	 * @return void
	 */
	public function test_each_post_is_updated_once() {
		$first  = self::factory()->post->create( array( 'post_content' => '<a href="https://one.example/a">1</a> <a href="https://one.example/b">2</a>' ) );
		$second = self::factory()->post->create( array( 'post_content' => '<a href="https://two.example/a">1</a> <a href="https://two.example/b">2</a>' ) );

		$rows = array(
			$this->save_row( $first, 'https://one.example/a' ),
			$this->save_row( $second, 'https://two.example/a' ),
			$this->save_row( $first, 'https://one.example/b' ),
			$this->save_row( $second, 'https://two.example/b' ),
		);

		$fixes = array();
		foreach ( $rows as $index => $id ) {
			$fixes[] = array(
				'id'  => $id,
				'url' => 'https://fixed.example/' . $index,
			);
		}
		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk( $fixes );
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertSame( 2, $this->post_updates );
		$this->assertSame( '<a href="https://fixed.example/0">1</a> <a href="https://fixed.example/2">2</a>', get_post( $first )->post_content );
		$this->assertSame( '<a href="https://fixed.example/1">1</a> <a href="https://fixed.example/3">2</a>', get_post( $second )->post_content );
		$this->assertSame( 0, $this->result_count() );
	}

	/**
	 * Content that changes after it was read is detected before anything is written, and no result is cleared.
	 *
	 * @return void
	 */
	public function test_stale_content_is_detected_before_writing() {
		global $wpdb;
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a> <a href="https://b.example/x">Second</a>' ) );
		$a    = $this->save_row( $post, 'https://a.example/x' );
		$b    = $this->save_row( $post, 'https://b.example/x' );
		$edit = '<p>Someone else edited this post.</p><a href="https://a.example/x">First</a>';

		add_action(
			'urlsniff_bulk_before_write',
			static function ( $post_id ) use ( $wpdb, $edit ) {
				$wpdb->update( $wpdb->posts, array( 'post_content' => $edit ), array( 'ID' => $post_id ), array( '%s' ), array( '%d' ) );
				clean_post_cache( $post_id );
			}
		);
		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk(
			array(
				array(
					'id'  => $a,
					'url' => 'https://b.example/x',
				),
				array(
					'id'  => $b,
					'url' => 'https://c.example/x',
				),
			)
		);
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
			$this->assertStringContainsString( 'changed while', $outcome['message'] );
		}
		$this->assertSame( 0, $this->post_updates, 'Nothing is written over the newer content.' );
		$this->assertSame( $edit, get_post( $post )->post_content );
		$this->assertSame( 2, $this->result_count(), 'No result is cleared.' );
	}

	/**
	 * A replacement that cannot be applied fails alone; only the applied replacement's result is cleared.
	 *
	 * @return void
	 */
	public function test_only_applied_replacements_clear_their_results() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a>' ) );
		$a    = $this->save_row( $post, 'https://a.example/x' );
		$gone = $this->save_row( $post, 'https://gone.example/x' );

		$response = $this->bulk(
			array(
				array(
					'id'  => $gone,
					'url' => 'https://new.example/gone',
				),
				array(
					'id'  => $a,
					'url' => 'https://new.example/a',
				),
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertFalse( $response['data']['fix_results'][0]['success'] );
		$this->assertTrue( $response['data']['fix_results'][1]['success'] );
		$this->assertSame( '<a href="https://new.example/a">First</a>', get_post( $post )->post_content );
		$this->assertSame( 1, $this->result_count() );
		$this->assertSame( array( $gone ), array_map( 'intval', $GLOBALS['wpdb']->get_col( $GLOBALS['wpdb']->prepare( 'SELECT id FROM %i', Database::table_name() ) ) ) );
	}

	/**
	 * Two selected replacements that target the same link conflict: neither is applied and both results are kept.
	 *
	 * @return void
	 */
	public function test_conflicting_replacements_change_nothing() {
		global $wpdb;
		$post  = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a>' ) );
		$first = $this->save_row( $post, 'https://a.example/x' );

		// A second row for the very same link (a duplicate that only differs in its hash) claims the same element.
		$wpdb->insert(
			Database::table_name(),
			array(
				'post_id'        => $post,
				'url_hash'       => hash( 'sha256', 'duplicate-row' ),
				'url'            => 'https://a.example/x',
				'link_text'      => 'Link',
				'link_type'      => 'link',
				'status_code'    => 404,
				'final_url'      => 'https://a.example/x',
				'status'         => 'broken',
				'error'          => '',
				'url_resolution' => Database::URL_RESOLUTION,
				'base_url'       => Scanner::reference_base( get_post( $post ) ),
				'scan_id'        => '',
				'checked_at'     => current_time( 'mysql', true ),
				'updated_at'     => current_time( 'mysql', true ),
			)
		);
		$second = (int) $wpdb->insert_id;
		$this->assertGreaterThan( 0, $second );

		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk(
			array(
				array(
					'id'  => $first,
					'url' => 'https://b.example/one',
				),
				array(
					'id'  => $second,
					'url' => 'https://b.example/two',
				),
			)
		);
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
			$this->assertStringContainsString( 'same link', $outcome['message'] );
		}
		$this->assertSame( 0, $this->post_updates );
		$this->assertSame( '<a href="https://a.example/x">First</a>', get_post( $post )->post_content );
		$this->assertSame( 2, $this->result_count() );
	}

	/**
	 * Non-conflicting replacements for the same post still apply when another selected pair conflicts.
	 *
	 * @return void
	 */
	public function test_non_conflicting_replacements_apply_alongside_conflicts() {
		global $wpdb;
		$post  = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a> <a href="https://c.example/z">Third</a>' ) );
		$first = $this->save_row( $post, 'https://a.example/x' );
		$wpdb->insert(
			Database::table_name(),
			array(
				'post_id'        => $post,
				'url_hash'       => hash( 'sha256', 'duplicate-row' ),
				'url'            => 'https://a.example/x',
				'link_text'      => 'Link',
				'link_type'      => 'link',
				'status_code'    => 404,
				'final_url'      => 'https://a.example/x',
				'status'         => 'broken',
				'error'          => '',
				'url_resolution' => Database::URL_RESOLUTION,
				'base_url'       => Scanner::reference_base( get_post( $post ) ),
				'scan_id'        => '',
				'checked_at'     => current_time( 'mysql', true ),
				'updated_at'     => current_time( 'mysql', true ),
			)
		);
		$second = (int) $wpdb->insert_id;
		$third  = $this->save_row( $post, 'https://c.example/z' );
		$this->assertGreaterThan( 0, $second );

		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk(
			array(
				array(
					'id'  => $first,
					'url' => 'https://b.example/one',
				),
				array(
					'id'  => $second,
					'url' => 'https://b.example/two',
				),
				array(
					'id'  => $third,
					'url' => 'https://d.example/three',
				),
			)
		);
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertFalse( $response['data']['fix_results'][0]['success'] );
		$this->assertFalse( $response['data']['fix_results'][1]['success'] );
		$this->assertTrue( $response['data']['fix_results'][2]['success'] );
		$this->assertSame( 1, $this->post_updates, 'The applicable replacement uses one post update.' );
		$this->assertSame(
			'<a href="https://a.example/x">First</a> <a href="https://d.example/three">Third</a>',
			get_post( $post )->post_content
		);
		$this->assertSame( 2, $this->result_count(), 'Only the conflicting results remain.' );
	}

	// ------------------------------------------------------------------ 2. Progress ownership.

	/**
	 * Reading progress never writes: an overdue scan is reported as interrupted, but the state and history stay as they
	 * were until reconcile() persists them under the scan lock.
	 *
	 * @return void
	 */
	public function test_progress_reads_have_no_side_effects() {
		global $wpdb;
		$post = self::factory()->post->create();

		$state = array(
			'scan_id'       => 'overdue-scan',
			'active'        => true,
			'status'        => 'scanning',
			'total'         => 4,
			'done'          => 1,
			'started'       => time() - 7200,
			'last_activity' => time() - 7200,
			'finished'      => 0,
		);
		update_option( Scanner::STATE_OPTION, $state, false );
		$this->save_row( $post, 'https://a.example/1', 'overdue-scan' );

		$progress = Scanner::instance()->get_progress();
		$this->assertFalse( $progress['active'] );
		$this->assertSame( 'interrupted', $progress['status'] );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$this->assertSame( $state, get_option( Scanner::STATE_OPTION ), 'The stored state is untouched by a read.' );
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) ), 'No history is written by a read.' );

		Scanner::instance()->reconcile();
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$stored = get_option( Scanner::STATE_OPTION );
		$this->assertFalse( $stored['active'] );
		$this->assertSame( 'interrupted', $stored['status'] );
		$this->assertTrue( $stored['history_recorded'] );
		$this->assertSame( 1, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id=%s', Database::history_table_name(), 'overdue-scan' ) ) );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'The lock is released.' );
	}

	/**
	 * A progress request paused after it read an old state cannot damage the scan that started meanwhile: the new scan
	 * stays intact, and the old and new summaries each count only their own results.
	 *
	 * @return void
	 */
	public function test_paused_progress_request_leaves_a_newer_scan_intact() {
		global $wpdb;
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">A</a>' ) );
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'scan-one',
				'active'        => false,
				'status'        => 'completed',
				'total'         => 3,
				'done'          => 3,
				'started'       => time() - 300,
				'finished'      => time() - 200,
				'last_activity' => time() - 200,
			),
			false
		);
		$this->save_row( $post, 'https://one.example/broken', 'scan-one', 'broken' );
		$this->save_row( $post, 'https://one.example/fine', 'scan-one', 'ok' );

		$new_state = null;

		$resume = function () use ( &$new_state, &$resume ) {
			remove_action( 'urlsniff_progress_state_read', $resume );
			$new_state = Scanner::instance()->start();
		};
		add_action( 'urlsniff_progress_state_read', $resume );

		// This request read the old, unsummarised state. While it is paused, a new scan starts and replaces the audit.
		Scanner::instance()->reconcile();

		$this->assertNotNull( $new_state, 'The progress request was paused after reading the old state.' );
		$this->assertNotWPError( $new_state, 'The new scan started while the progress request was paused.' );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$state = get_option( Scanner::STATE_OPTION );
		$this->assertSame( $new_state['scan_id'], $state['scan_id'], 'The resumed request did not restore the old scan.' );
		$this->assertTrue( $state['active'] );
		$this->assertSame( 'preparing', $state['status'] );
		$this->assertEmpty( $state['history_recorded'] ?? false, 'The new scan was not given a summary.' );
		$this->assertSame( 2, $this->result_count(), 'The previous audit stays in place until the first worker commits the replacement.' );
		$this->assertSame( 1, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) ) );
		$old = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-one' ), ARRAY_A );
		$this->assertSame( '2', (string) $old['result_count'] );
		$this->assertSame( '1', (string) $old['broken_count'] );

		// The new scan now produces results and finishes; its summary counts only its own results.
		$new_id = $new_state['scan_id'];
		$this->save_row( $post, 'https://two.example/a', $new_id, 'broken' );
		$this->save_row( $post, 'https://two.example/b', $new_id, 'broken' );
		$this->save_row( $post, 'https://two.example/c', $new_id, 'ok' );
		$state['active']   = false;
		$state['status']   = 'completed';
		$state['done']     = $state['total'];
		$state['finished'] = time();
		update_option( Scanner::STATE_OPTION, $state, false );
		Scanner::instance()->reconcile();

		$this->assertSame( 2, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) ) );
		$old = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-one' ), ARRAY_A );
		$new = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), $new_id ), ARRAY_A );
		$this->assertSame( array( '2', '1' ), array( (string) $old['result_count'], (string) $old['broken_count'] ), 'The old summary keeps its own counts.' );
		$this->assertSame( array( '3', '2' ), array( (string) $new['result_count'], (string) $new['broken_count'] ), 'The new summary counts only the new scan.' );
	}

	/**
	 * A scan whose lock expires during post counting cannot overwrite a scan that took over the lock.
	 *
	 * @return void
	 */
	public function test_expired_start_lock_cannot_commit_over_a_newer_scan() {
		self::factory()->post->create();
		$new_state = null;
		$takeover  = function () use ( &$new_state, &$takeover ) {
			remove_action( 'pre_get_posts', $takeover );
			$lock  = explode( '|', (string) get_option( Scanner::LOCK_OPTION ) );
			$stale = $lock[0] . '|' . ( time() - Scanner::LOCK_TTL - 1 ) . '|' . ( $lock[2] ?? Scanner::LOCK_TTL );
			update_option( Scanner::LOCK_OPTION, $stale, false );
			$new_state = Scanner::instance()->start();
		};
		add_action( 'pre_get_posts', $takeover );

		$stale_state = Scanner::instance()->start();
		remove_action( 'pre_get_posts', $takeover );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$stored = get_option( Scanner::STATE_OPTION );

		$this->assertNotWPError( $new_state, 'The replacement scan takes over the expired lock.' );
		$this->assertWPError( $stale_state, 'The original request must stop after losing ownership.' );
		$this->assertSame( 'urlsniff_scan_ownership_lost', $stale_state->get_error_code() );
		$this->assertIsArray( $new_state, wp_json_encode( $new_state ) );
		$this->assertSame( $new_state['scan_id'], $stored['scan_id'], 'The original start did not replace the newer scan.' );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $new_state['scan_id'] ) ) );
		$this->assertSame( 0, $this->result_count() );
	}

	/**
	 * Summaries count only the summarised scan's rows. Rows without a scan ID (saved before scan IDs were recorded) are
	 * attributed only when the caller says the scan owns the results table, never to another scan.
	 *
	 * @return void
	 */
	public function test_history_counts_are_scoped_and_legacy_rows_are_explicit() {
		global $wpdb;
		$post = self::factory()->post->create();
		$this->save_row( $post, 'https://x.example/1', 'scan-one', 'broken' );
		$this->save_row( $post, 'https://x.example/2', 'scan-one', 'ok' );
		$this->save_row( $post, 'https://x.example/3', 'scan-two', 'broken' );
		$this->save_row( $post, 'https://x.example/4', '', 'broken' );
		$state = array(
			'scan_id'  => 'scan-one',
			'status'   => 'completed',
			'total'    => 2,
			'done'     => 2,
			'started'  => time() - 10,
			'finished' => time(),
		);

		$this->assertTrue( Database::save_scan_history( $state ) );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-one' ), ARRAY_A );
		$this->assertSame( array( '2', '1' ), array( (string) $row['result_count'], (string) $row['broken_count'] ), 'Default: only rows of this scan.' );

		$this->assertTrue( Database::save_scan_history( $state, true ) );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE scan_id=%s', Database::history_table_name(), 'scan-one' ), ARRAY_A );
		$this->assertSame( array( '3', '2' ), array( (string) $row['result_count'], (string) $row['broken_count'] ), 'Legacy rows count for the stored scan; the other scan\'s row never does.' );
	}

	// ------------------------------------------------------------------ 3. Insufficient execution time.

	/**
	 * Seed an existing audit with one result and a recorded completed scan.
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
	 * Read CSV text into rows.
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

	/**
	 * Export the current audit through the plugin's CSV code.
	 *
	 * @return array{result:mixed,rows:array[]}
	 */
	private function export_rows() {
		$stream = fopen( 'php://memory', 'w+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- In-memory stream in a test.
		$result = Admin::instance()->export_csv_to( $stream );
		rewind( $stream );
		$csv = stream_get_contents( $stream );
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- In-memory stream in a test.
		return array(
			'result' => $result,
			'rows'   => $this->parse_csv( (string) $csv ),
		);
	}

	/**
	 * With too little execution time, a manual scan is refused before the previous audit is replaced; the error is shown,
	 * the dashboard results and CSV export remain, and a scan works once the limit is raised.
	 *
	 * @return void
	 */
	public function test_short_execution_limit_keeps_the_previous_audit() {
		global $wpdb;
		$this->seed_audit();
		$before = get_option( Scanner::STATE_OPTION );

		set_time_limit( 9 );
		$started = Scanner::instance()->start();
		$this->assertWPError( $started );
		$this->assertSame( 'urlsniff_worker_time_short', $started->get_error_code() );
		$this->assertStringContainsString( '9 seconds', $started->get_error_message() );
		$this->assertStringContainsString( 'existing results were kept', $started->get_error_message() );
		wp_cache_delete( Scanner::STATE_OPTION, 'options' );
		$this->assertSame( $before, get_option( Scanner::STATE_OPTION ), 'The previous scan state is unchanged.' );
		$this->assertSame( 1, $this->result_count(), 'The previous results are kept.' );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( 'previous-scan' ) ) );
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', Database::history_table_name() ) ) );

		// The administrator sees the error through the AJAX start action, and the results are still there.
		$response = $this->ajax( 'start_scan' );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_worker_time_short', $response['data']['code'] );
		$this->assertStringContainsString( 'max_execution_time', $response['data']['message'] );
		$progress = $this->ajax( 'progress' );
		$this->assertTrue( $progress['success'] );
		$this->assertSame( 1, (int) $progress['data']['snapshot']['all_total'] );

		// A scheduled scan reports the same error and keeps the results too.
		Scanner::instance()->run_scheduled_scan();
		$this->assertStringContainsString( 'max_execution_time', (string) get_option( 'urlsniff_schedule_error' ) );
		$this->assertSame( 1, $this->result_count() );

		// CSV export still works and contains the previous audit.
		$export = $this->export_rows();
		$this->assertTrue( $export['result'] );
		$this->assertCount( 2, $export['rows'] );
		$this->assertSame( 'https://old.example/missing', $export['rows'][1][0] );

		// With enough time, the next scan starts normally and replaces the previous results.
		set_time_limit( 30 );
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$this->assertTrue( $started['active'] );
		$this->assertNotSame( 'previous-scan', $started['scan_id'] );
		$this->assertNotFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( $started['scan_id'] ) ) );
		$this->assertSame( 1, $this->result_count(), 'The previous results stay until the first worker has passed its prerequisites.' );
	}

	// ------------------------------------------------------------------ 4. Consistent CSV export.

	/**
	 * Insert result rows for a scan.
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
	 * More than 500 results are exported in chunks. A replacement scan that starts between two chunks neither mixes its
	 * rows into the export nor removes rows from it.
	 *
	 * @return void
	 */
	public function test_csv_export_is_one_snapshot_when_a_replacement_scan_starts_between_chunks() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://example.com/">x</a>' ) );
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'          => 'scan-one',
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
		$this->bulk_rows( $post, 620, 'scan-one', 'first.example' );

		$chunks       = 0;
		$replacement  = null;
		$renewed_lock = '';
		$callback     = function () use ( &$chunks, &$replacement, &$renewed_lock, $post ) {
			++$chunks;
			if ( 1 !== $chunks ) {
				$renewed_lock = (string) get_option( Scanner::LOCK_OPTION );
				return;
			}
			// Between the first and second chunk: a replacement scan tries to start, and a row appears from a writer
			// that does not take the scan lock.
			$replacement = Scanner::instance()->start();
			$this->save_row( $post, 'https://intruder.example/new', 'scan-two' );
			$lock  = explode( '|', (string) get_option( Scanner::LOCK_OPTION ) );
			$stale = $lock[0] . '|' . ( time() - Scanner::LOCK_TTL - 1 ) . '|' . ( $lock[2] ?? Scanner::LOCK_TTL );
			update_option( Scanner::LOCK_OPTION, $stale, false );
		};
		add_action( 'urlsniff_csv_chunk_written', $callback );
		$export = $this->export_rows();
		remove_action( 'urlsniff_csv_chunk_written', $callback );

		$this->assertTrue( $export['result'] );
		$this->assertSame( 2, $chunks, '620 rows need two bounded chunks.' );
		$this->assertWPError( $replacement, 'A replacement scan cannot start during the export.' );
		$this->assertSame( 'urlsniff_scan_busy', $replacement->get_error_code() );
		$this->assertCount( 621, $export['rows'], 'One header row plus the 620 rows of the snapshot.' );
		$urls = array_column( array_slice( $export['rows'], 1 ), 0 );
		$this->assertCount( 620, array_unique( $urls ), 'No row is repeated or missing.' );
		foreach ( $urls as $url ) {
			$this->assertStringStartsWith( 'https://first.example/', $url );
		}
		$renewed_parts = explode( '|', $renewed_lock );
		$this->assertCount( 3, $renewed_parts, 'The export retains its lock lease through the second chunk.' );
		$this->assertGreaterThan( time() - Scanner::LOCK_TTL, (int) $renewed_parts[1] );
		$this->assertSame( 'scan-one', get_option( Scanner::STATE_OPTION )['scan_id'], 'The audit is still the one that was exported.' );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'The lock is released after the export.' );

		// Once the export has finished, the replacement scan starts normally.
		$started = Scanner::instance()->start();
		$this->assertNotWPError( $started );
		$this->assertSame( 620, $this->result_count(), 'The exported audit stays in place until the first worker commits the replacement.' );
	}

	/**
	 * CSV export is refused, and writes nothing, while a scan is running.
	 *
	 * @return void
	 */
	public function test_csv_export_is_refused_while_a_scan_is_active() {
		$this->seed_audit();
		update_option(
			Scanner::STATE_OPTION,
			array(
				'scan_id'       => 'running-scan',
				'active'        => true,
				'status'        => 'scanning',
				'total'         => 5,
				'done'          => 1,
				'started'       => time(),
				'last_activity' => time(),
				'finished'      => 0,
			),
			false
		);
		$export = $this->export_rows();
		$this->assertWPError( $export['result'] );
		$this->assertSame( 'urlsniff_scan_active', $export['result']->get_error_code() );
		$this->assertSame( array(), $export['rows'] );
	}

	// ------------------------------------------------------------------ 6. Legacy repair eligibility.

	/**
	 * Legacy results (saved without a post address) may repair absolute and root-relative references. A path-relative
	 * reference is never repaired from a legacy result, even when its old and new resolutions happen to agree; the
	 * safeguard asks for a fresh scan instead.
	 *
	 * @return void
	 */
	public function test_legacy_results_repair_only_references_that_do_not_depend_on_the_post_address() {
		// With plain permalinks the post address sits at the site root, so "gone" resolves to http://example.org/gone
		// under both the old and the new rules: the old and new resolutions agree.
		$this->set_permalink_structure( '' );
		$post = self::factory()->post->create( array( 'post_content' => '<a href="http://example.org/gone">Absolute</a> <a href="/gone">Root</a> <a href="gone">Path</a>' ) );
		$this->assertSame( 'http://example.org/gone', Scanner::resolve_url( 'gone', Scanner::reference_base( get_post( $post ) ) ), 'Precondition: old and new resolutions agree.' );
		$legacy = $this->save_row( $post, 'http://example.org/gone', '', 'broken', 0 );

		$response = $this->ajax(
			'edit_url',
			array(
				'id'  => (string) $legacy,
				'url' => 'https://fixed.example/x',
			)
		);
		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertSame(
			'<a href="https://fixed.example/x">Absolute</a> <a href="https://fixed.example/x">Root</a> <a href="gone">Path</a>',
			get_post( $post )->post_content,
			'Absolute and root-relative references are repaired; the path-relative one is left for a fresh scan.'
		);

		$only_relative = self::factory()->post->create( array( 'post_content' => '<a href="gone">Path</a>' ) );
		$legacy        = $this->save_row( $only_relative, 'http://example.org/gone', '', 'broken', 0 );
		$response      = $this->ajax( 'unlink', array( 'id' => (string) $legacy ) );
		$this->assertFalse( $response['success'] );
		$this->assertSame( 'urlsniff_result_outdated', $response['data']['code'], 'A path-relative reference needs a fresh scan.' );
		$this->assertSame( '<a href="gone">Path</a>', get_post( $only_relative )->post_content );
		$this->assertSame( 1, $this->result_count(), 'The legacy result is kept.' );
	}

	/**
	 * Base-independent legacy links still require the old and current resolutions to match.
	 *
	 * @return void
	 */
	public function test_legacy_scheme_and_root_relative_links_require_matching_resolutions() {
		$post             = self::factory()->post->create(
			array(
				'post_content' => '<a href="//links.example/gone">Scheme</a> <a href="/gone">Root</a>',
			)
		);
		$permalink_filter = static function () {
			return 'https://content.example/post/';
		};
		add_filter(
			'post_link',
			$permalink_filter
		);
		$scheme = $this->save_row( $post, 'http://links.example/gone', '', 'broken', 0 );
		$root   = $this->save_row( $post, 'http://example.org/gone', '', 'broken', 0 );

		$response = $this->bulk(
			array(
				array(
					'id'  => $scheme,
					'url' => 'https://fixed.example/scheme',
				),
				array(
					'id'  => $root,
					'url' => 'https://fixed.example/root',
				),
			)
		);
		remove_filter( 'post_link', $permalink_filter );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		foreach ( $response['data']['fix_results'] as $outcome ) {
			$this->assertFalse( $outcome['success'] );
			$this->assertStringContainsString( 'earlier UrlSniff version', $outcome['message'] );
		}
		$this->assertSame(
			'<a href="//links.example/gone">Scheme</a> <a href="/gone">Root</a>',
			get_post( $post )->post_content
		);
		$this->assertSame( 2, $this->result_count(), 'Both legacy results are kept for a fresh scan.' );
	}

	// ------------------------------------------------------------------ 5 and 6. Documentation.

	/**
	 * The user guide, readme and changelog describe what the plugin actually does.
	 *
	 * @return void
	 */
	public function test_documentation_matches_the_plugin() {
		$root      = dirname( __DIR__ );
		$guide     = file_get_contents( $root . '/USER-GUIDE.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$readme    = file_get_contents( $root . '/readme.txt' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$changelog = file_get_contents( $root . '/changelog.md' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$this->assertSame( '1.2.3', URLSNIFF_VERSION );
		$this->assertStringContainsString( 'Stable tag: 1.2.3', $readme );
		$this->assertStringContainsString( 'UrlSniff 1.2.3', $guide );
		$this->assertStringContainsString( '## 1.2.3', $changelog );
		$this->assertStringContainsString( '## 1.2.1', $changelog );
		$this->assertStringContainsString( '= 1.2.3 =', $readme );
		$this->assertStringContainsString( '= 1.2.1 =', $readme );
		foreach ( array( $guide, $readme ) as $text ) {
			$this->assertStringContainsString( 'summary', $text );
			$this->assertStringContainsString( 'current audit', $text );
			$this->assertStringContainsStringIgnoringCase( 'path-relative', $text );
			$this->assertStringContainsString( 'root-relative', $text );
		}
		$this->assertStringContainsString( 'does not keep earlier detailed results', $guide );
		$this->assertStringContainsString( 'urlsniff-1.2.3.zip', $guide );
		$this->assertStringContainsString( 'different schemes, hosts or ports', $guide );
		$this->assertStringContainsString( 'other non-conflicting replacements for that post can still apply', $guide );
		// The 1.2.0 entry is consolidated: no entry contradicts or "corrects" another one.
		$this->assertStringNotContainsString( 'The 1.2.0 wording', $changelog );
		$this->assertStringNotContainsString( 'The 1.2.0 wording', $readme );
	}

	/**
	 * A bulk fix whose request loses the scan lock before the write changes nothing and clears nothing.
	 *
	 * @return void
	 */
	public function test_bulk_fix_writes_nothing_when_the_lock_is_lost() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://a.example/x">First</a>' ) );
		$a    = $this->save_row( $post, 'https://a.example/x' );

		$steal = static function () {
			update_option( Scanner::LOCK_OPTION, 'someone-else|' . time() . '|' . Scanner::LOCK_TTL, false );
		};
		add_action( 'urlsniff_bulk_before_write', $steal );
		add_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		$response = $this->bulk(
			array(
				array(
					'id'  => $a,
					'url' => 'https://b.example/x',
				),
			)
		);
		remove_filter( 'wp_insert_post_data', array( $this, 'count_post_update' ) );
		remove_action( 'urlsniff_bulk_before_write', $steal );

		$this->assertTrue( $response['success'], wp_json_encode( $response ) );
		$this->assertFalse( $response['data']['fix_results'][0]['success'] );
		$this->assertStringContainsString( 'no longer owns', $response['data']['fix_results'][0]['message'] );
		$this->assertSame( 0, $this->post_updates );
		$this->assertSame( '<a href="https://a.example/x">First</a>', get_post( $post )->post_content );
		$this->assertSame( 1, $this->result_count() );
		$this->assertStringStartsWith( 'someone-else|', (string) get_option( Scanner::LOCK_OPTION ), 'The other owner\'s lock is not released by this request.' );
	}

	/**
	 * A CSV export that loses the lock during its last chunk returns an error instead of a complete-looking file.
	 *
	 * @return void
	 */
	public function test_csv_export_reports_lost_lock_ownership() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://example.com/">x</a>' ) );
		$this->seed_audit();
		$this->bulk_rows( $post, 3, 'previous-scan', 'lost.example' );
		$steal = static function () {
			update_option( Scanner::LOCK_OPTION, 'someone-else|' . time() . '|' . Scanner::LOCK_TTL, false );
		};
		add_action( 'urlsniff_csv_chunk_written', $steal );
		$export = $this->export_rows();
		remove_action( 'urlsniff_csv_chunk_written', $steal );

		$this->assertWPError( $export['result'] );
		$this->assertSame( 'urlsniff_scan_ownership_lost', $export['result']->get_error_code() );
	}

	/**
	 * A database read failure in a later chunk is an error, never a silently truncated export.
	 *
	 * @return void
	 */
	public function test_csv_export_reports_a_read_failure() {
		$post = self::factory()->post->create( array( 'post_content' => '<a href="https://example.com/">x</a>' ) );
		$this->seed_audit();
		$this->bulk_rows( $post, 620, 'previous-scan', 'fail.example' );
		$chunks = 0;
		$break  = function () use ( &$chunks ) {
			++$chunks;
			if ( 1 === $chunks ) {
				add_filter(
					'query',
					static function ( $query ) {
						return false !== strpos( $query, 'LIMIT 500' ) ? 'SELECT * FROM urlsniff_table_that_does_not_exist' : $query;
					}
				);
			}
		};
		add_action( 'urlsniff_csv_chunk_written', $break );
		$suppress = $GLOBALS['wpdb']->suppress_errors( true );
		$export   = $this->export_rows();
		$GLOBALS['wpdb']->suppress_errors( $suppress );
		remove_action( 'urlsniff_csv_chunk_written', $break );

		$this->assertWPError( $export['result'] );
		$this->assertSame( 'urlsniff_csv_read_failed', $export['result']->get_error_code() );
	}

	/**
	 * A genuinely empty result table is a valid CSV with only the header row, not an error.
	 *
	 * @return void
	 */
	public function test_csv_export_of_an_empty_audit_is_a_header_only_file() {
		global $wpdb;
		$this->seed_audit();
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table_name() ) );
		$this->assertSame( 0, $this->result_count() );

		$export = $this->export_rows();
		$this->assertTrue( $export['result'] );
		$this->assertCount( 1, $export['rows'], 'Only the header row.' );
		$this->assertSame( 'URL', $export['rows'][0][0] );
		$this->assertFalse( get_option( Scanner::LOCK_OPTION ), 'The lock is released.' );
	}
}
