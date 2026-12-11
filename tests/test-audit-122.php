<?php
/**
 * Regression tests added by the full pre-resubmission audit of UrlSniff 1.2.2.
 *
 * @package UrlSniff
 */

use UrlSniff\Database;
use UrlSniff\Scanner;
use UrlSniff\Url_Checker;

/**
 * Covers defects found while re-verifying every historical review finding against the committed code.
 *
 * @package UrlSniff
 */
class UrlSniff_Audit_122_Test extends WP_UnitTestCase {
	/**
	 * Start from an empty scan state and an unlocked scanner.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		delete_option( Scanner::STATE_OPTION );
		delete_option( Scanner::LOCK_OPTION );
		wp_unschedule_hook( Scanner::BATCH_HOOK );
	}

	/**
	 * Call the scanner's private lock acquisition.
	 *
	 * @return string|\WP_Error
	 */
	private function acquire() {
		$method = new ReflectionMethod( Scanner::instance(), 'acquire_lock' );
		$method->setAccessible( true );
		return $method->invoke( Scanner::instance() );
	}

	/**
	 * Read the raw lock row, bypassing every cache.
	 *
	 * @return string|null
	 */
	private function stored_lock() {
		global $wpdb;
		return $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name=%s', $wpdb->options, Scanner::LOCK_OPTION ) );
	}

	/**
	 * A lock written by another PHP process must never be overwritten, even when this request's option cache still
	 * says that no lock exists. add_option() skips its existence check in that case and uses INSERT ... ON DUPLICATE
	 * KEY UPDATE, which would silently replace the other process's lock and let two workers run at once.
	 *
	 * @return void
	 */
	public function test_lock_held_by_another_process_is_not_overwritten_when_the_cache_is_stale() {
		global $wpdb;
		// This request looked for the lock while none existed, so WordPress cached "option does not exist".
		$this->assertFalse( get_option( Scanner::LOCK_OPTION, false ) );
		// Another process then takes the lock (written straight to the database, as a separate request would).
		$other = 'other-process-token|' . time() . '|900';
		$wpdb->insert(
			$wpdb->options,
			array(
				'option_name'  => Scanner::LOCK_OPTION,
				'option_value' => $other,
				'autoload'     => 'no',
			)
		);
		$result = $this->acquire();
		$this->assertWPError( $result, 'A lock that is held and not expired cannot be acquired.' );
		$this->assertSame( 'urlsniff_scan_busy', $result->get_error_code() );
		$this->assertSame( $other, $this->stored_lock(), 'The other process keeps its lock.' );
	}

	/**
	 * Acquiring an unheld lock still works, a second request is refused while it is held, and the lock can be taken
	 * over only after its lease expired.
	 *
	 * @return void
	 */
	public function test_lock_is_exclusive_until_released_or_expired() {
		$first = $this->acquire();
		$this->assertIsString( $first );
		$this->assertSame( $first, $this->stored_lock() );
		$second = $this->acquire();
		$this->assertWPError( $second );
		$this->assertSame( $first, $this->stored_lock(), 'The holder is not displaced.' );

		$release = new ReflectionMethod( Scanner::instance(), 'release_lock' );
		$release->setAccessible( true );
		$release->invoke( Scanner::instance(), $first );
		$this->assertNull( $this->stored_lock() );
		$third = $this->acquire();
		$this->assertIsString( $third );
		$this->assertNotSame( $first, $third );

		// An expired lease (older than its own TTL) is taken over.
		global $wpdb;
		$wpdb->update( $wpdb->options, array( 'option_value' => 'old-token|' . ( time() - 5000 ) . '|900' ), array( 'option_name' => Scanner::LOCK_OPTION ) );
		wp_cache_delete( Scanner::LOCK_OPTION, 'options' );
		$taken = $this->acquire();
		$this->assertIsString( $taken );
		$this->assertTrue( Database::lock_held( $taken ) );
		$this->assertFalse( Database::lock_held( $third ), 'The previous holder no longer owns the lock.' );
	}

	/**
	 * Uninstalling from a multisite network removes the plugin's tables, options and scheduled events from every
	 * site, not only from the site the uninstall happened to run on.
	 *
	 * @group ms-required
	 * @return void
	 */
	public function test_uninstall_cleans_every_site_of_a_network() {
		global $wpdb;
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a multisite install (run with WP_MULTISITE=1).' );
		}
		$main_id = get_current_blog_id();
		$other   = self::factory()->blog->create();
		switch_to_blog( $other );
		Database::activate();
		update_option( Scanner::STATE_OPTION, array( 'scan_id' => 'x' ) );
		update_option( Scanner::LOCK_OPTION, 'token|' . time() . '|900' );
		$other_results = Database::table_name();
		$other_history = Database::history_table_name();
		wp_schedule_single_event( time() + 600, Scanner::BATCH_HOOK, array( 'x' ) );
		restore_current_blog();
		$this->assertNotSame( $main_id, $other );

		$dropped = array();
		$capture = static function ( $query ) use ( &$dropped ) {
			if ( 0 === stripos( ltrim( $query ), 'DROP ' ) ) {
				$dropped[] = $query;
			}
			return $query;
		};
		add_filter( 'query', $capture, 1 );
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}
		try {
			require dirname( __DIR__ ) . '/uninstall.php';
		} finally {
			remove_filter( 'query', $capture, 1 );
		}
		$joined = implode( "\n", $dropped );
		$this->assertStringContainsString( $other_results, $joined, 'The results table of the other site is dropped.' );
		$this->assertStringContainsString( $other_history, $joined, 'The history table of the other site is dropped.' );
		$this->assertFalse( get_blog_option( $other, 'urlsniff_scan_state' ) );
		$this->assertFalse( get_blog_option( $other, 'urlsniff_scan_lock' ) );
		switch_to_blog( $other );
		$this->assertFalse( wp_next_scheduled( Scanner::BATCH_HOOK, array( 'x' ) ), 'The scheduled batch of the other site is removed.' );
		restore_current_blog();
		// Recreate the main site's tables so later tests in the suite still have them.
		Database::activate();
	}

	/**
	 * Uninstalling removes UrlSniff's DNS cache entries from the options table of every site (each entry is deleted in
	 * its own site's context) and leaves everything that is not UrlSniff's alone: other transients, other options and
	 * unrelated object-cache data, both with database-backed transients and with a persistent object cache, where
	 * transients are cache entries that WordPress cannot list. Those entries hold only public addresses, live at most
	 * 300 seconds (the cache enforces that) and are never flushed as a group, because that would also delete the data
	 * of other plugins.
	 *
	 * @group ms-required
	 * @return void
	 */
	public function test_uninstall_removes_transients_of_each_site_and_keeps_unrelated_data() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Needs a multisite install (run with WP_MULTISITE=1).' );
		}
		global $wpdb;
		$main  = get_current_blog_id();
		$other = self::factory()->blog->create();
		$dns   = 'urlsniff_dns_' . md5( 'host.example' );
		foreach ( array( $main, $other ) as $blog ) {
			switch_to_blog( $blog );
			set_transient( $dns, array( 'ips' => array( '93.184.216.34' ) ), 300 );
			set_transient( 'other_plugin_cache', 'keep', 300 );
			update_option( 'other_plugin_option', 'keep' );
			wp_cache_set( 'sentinel', 'keep', 'other_plugin_group' );
			restore_current_blog();
		}
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', true );
		}
		require dirname( __DIR__ ) . '/uninstall.php';
		foreach ( array( $main, $other ) as $blog ) {
			switch_to_blog( $blog );
			// The rows are removed with SQL, so check the table itself: this request's object cache still holds the old values.
			$rows = $wpdb->get_col( $wpdb->prepare( 'SELECT option_name FROM %i WHERE option_name LIKE %s OR option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_urlsniff_dns_' ) . '%', $wpdb->esc_like( '_transient_timeout_urlsniff_dns_' ) . '%' ) );
			$this->assertSame( array(), $rows, "The DNS cache entry and its timeout row of site {$blog} are removed." );
			$this->assertSame( 2, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE option_name IN (%s,%s)', $wpdb->options, '_transient_other_plugin_cache', '_transient_timeout_other_plugin_cache' ) ), "Another plugin's transient rows of site {$blog} are kept." );
			$this->assertSame( 'keep', get_option( 'other_plugin_option' ), "Another plugin's option of site {$blog} is kept." );
			$this->assertSame( 'keep', wp_cache_get( 'sentinel', 'other_plugin_group' ), "Unrelated object-cache data of site {$blog} is kept." );
			restore_current_blog();
		}
		Database::activate();
	}

	/**
	 * With a persistent object cache, transients are cache entries rather than option rows. WordPress cannot list
	 * them, so uninstall cannot delete UrlSniff's DNS entries one by one, and it must not flush the transient group
	 * (that would delete other plugins' data too). This verifies the two facts that make that safe: UrlSniff never asks
	 * the cache to keep an entry longer than 300 seconds, however long a filter asks, and uninstall leaves unrelated
	 * cache entries and options alone.
	 *
	 * @return void
	 */
	public function test_uninstall_with_a_persistent_object_cache_keeps_unrelated_data_and_dns_entries_are_short_lived() {
		global $wpdb;
		$expirations = array();
		$capture     = static function ( $value, $expiration ) use ( &$expirations ) {
			$expirations[] = (int) $expiration;
			return $value;
		};
		add_filter( 'urlsniff_dns_resolver', static fn() => array( '93.184.216.34' ), 10, 0 );
		add_filter( 'urlsniff_dns_cache_ttl', static fn() => 86400, 10, 0 );
		$dns_key = 'urlsniff_dns_' . md5( 'host.example' );
		add_filter( 'pre_set_transient_' . $dns_key, $capture, 10, 2 );
		wp_using_ext_object_cache( true );
		try {
			$this->assertSame( array( '93.184.216.34' ), Url_Checker::resolve_host( 'host.example', 1.0, false ) );
			$this->assertSame( array( 300 ), $expirations, 'A DNS entry never lives longer than 300 seconds, whatever the filter asks for.' );
			set_transient( 'other_plugin_cache', 'keep', 3600 );
			wp_cache_set( 'sentinel', 'keep', 'other_plugin_group' );
			update_option( 'other_plugin_option', 'keep' );
			if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
				define( 'WP_UNINSTALL_PLUGIN', true );
			}
			require dirname( __DIR__ ) . '/uninstall.php';
			$this->assertSame( 'keep', get_transient( 'other_plugin_cache' ), "Another plugin's cache entry is kept." );
			$this->assertSame( 'keep', wp_cache_get( 'sentinel', 'other_plugin_group' ), 'Unrelated object-cache data is kept.' );
			$this->assertSame( 'keep', get_option( 'other_plugin_option' ), "Another plugin's option is kept." );
			$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE option_name LIKE %s', $wpdb->options, '%urlsniff_dns_%' ) ), 'No UrlSniff transient rows are written to or left in the database.' );
		} finally {
			wp_using_ext_object_cache( false );
		}
		Database::activate();
	}

	/**
	 * Relative references resolve exactly as the reference examples of RFC 3986 section 5.4 (normal and abnormal
	 * cases), so the scanner and the repair code, which share resolve_url(), agree with browsers.
	 *
	 * @return void
	 */
	public function test_relative_resolution_matches_the_rfc_3986_examples() {
		$base     = 'http://a/b/c/d;p?q';
		$examples = array(
			'g'             => 'http://a/b/c/g',
			'./g'           => 'http://a/b/c/g',
			'g/'            => 'http://a/b/c/g/',
			'/g'            => 'http://a/g',
			'//g'           => 'http://g',
			'?y'            => 'http://a/b/c/d;p?y',
			'g?y'           => 'http://a/b/c/g?y',
			'#s'            => 'http://a/b/c/d;p?q#s',
			'g#s'           => 'http://a/b/c/g#s',
			'g?y#s'         => 'http://a/b/c/g?y#s',
			';x'            => 'http://a/b/c/;x',
			'g;x'           => 'http://a/b/c/g;x',
			'g;x?y#s'       => 'http://a/b/c/g;x?y#s',
			'.'             => 'http://a/b/c/',
			'./'            => 'http://a/b/c/',
			'..'            => 'http://a/b/',
			'../'           => 'http://a/b/',
			'../g'          => 'http://a/b/g',
			'../..'         => 'http://a/',
			'../../'        => 'http://a/',
			'../../g'       => 'http://a/g',
			'../../../g'    => 'http://a/g',
			'../../../../g' => 'http://a/g',
			'/./g'          => 'http://a/g',
			'/../g'         => 'http://a/g',
			'g.'            => 'http://a/b/c/g.',
			'.g'            => 'http://a/b/c/.g',
			'g..'           => 'http://a/b/c/g..',
			'..g'           => 'http://a/b/c/..g',
			'./../g'        => 'http://a/b/g',
			'./g/.'         => 'http://a/b/c/g/',
			'g/./h'         => 'http://a/b/c/g/h',
			'g/../h'        => 'http://a/b/c/h',
			'g;x=1/./y'     => 'http://a/b/c/g;x=1/y',
			'g;x=1/../y'    => 'http://a/b/c/y',
			'g?y/./x'       => 'http://a/b/c/g?y/./x',
			'g?y/../x'      => 'http://a/b/c/g?y/../x',
			'g#s/./x'       => 'http://a/b/c/g#s/./x',
			'g#s/../x'      => 'http://a/b/c/g#s/../x',
		);
		foreach ( $examples as $reference => $expected ) {
			$this->assertSame( $expected, Scanner::resolve_url( $reference, $base ), "Reference '{$reference}'" );
		}
		// Percent-encoded characters are kept exactly as written, and the query string and fragment survive.
		$this->assertSame( 'http://a/b/c/caf%C3%A9%20x?q=a%26b&r=1#top%20', Scanner::resolve_url( 'caf%C3%A9%20x?q=a%26b&r=1#top%20', $base ) );
	}
}
