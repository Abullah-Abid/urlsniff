<?php
/**
 * Plugin Name: UrlSniff – Broken Link Auditor
 * Description: Privacy-first background auditing for broken links and images.
 * Version: 1.0.0
 * Requires at least: 6.2
 * Requires PHP: 8.0
 * Author: Muhammad Abdullah
 * License: GPL-2.0-or-later
 * Text Domain: urlsniff
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'URLSNIFF_VERSION', '1.0.0' );
define( 'URLSNIFF_FILE', __FILE__ );
define( 'URLSNIFF_DIR', plugin_dir_path( __FILE__ ) );
define( 'URLSNIFF_URL', plugin_dir_url( __FILE__ ) );

require_once URLSNIFF_DIR . 'includes/class-urlsniff-database.php';
require_once URLSNIFF_DIR . 'includes/class-urlsniff-url-checker.php';
require_once URLSNIFF_DIR . 'includes/class-urlsniff-scanner.php';
require_once URLSNIFF_DIR . 'includes/class-urlsniff-admin.php';

register_activation_hook( __FILE__, array( 'UrlSniff\\Database', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'UrlSniff\\Scanner', 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function () {
		UrlSniff\Database::maybe_upgrade();
		UrlSniff\Scanner::instance();
		UrlSniff\Admin::instance();
	}
);
