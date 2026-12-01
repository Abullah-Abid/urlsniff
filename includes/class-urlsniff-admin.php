<?php
/** Dashboard, settings, exports, and authenticated actions. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Admin {
	private static $instance;
	public static function instance() {
		if ( ! self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}
	private function __construct() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_post_urlsniff_export', array( $this, 'export_csv' ) );
		foreach ( array( 'start_scan', 'progress', 'recheck', 'unlink', 'edit_url', 'delete_result' ) as $action ) {
			add_action( 'wp_ajax_urlsniff_' . $action, array( $this, $action ) );
		}
		add_action( 'admin_post_urlsniff_save_settings', array( $this, 'save_settings' ) );
	}
	public function menu() {
		add_menu_page( __( 'UrlSniff', 'urlsniff' ), __( 'UrlSniff', 'urlsniff' ), 'manage_options', 'urlsniff', array( $this, 'render' ), 'dashicons-admin-links', 81 );
		add_submenu_page( 'urlsniff', __( 'Settings', 'urlsniff' ), __( 'Settings', 'urlsniff' ), 'manage_options', 'urlsniff-settings', array( $this, 'render_settings' ) );
	}
	public function assets( $hook ) {
		if ( false === strpos( $hook, 'urlsniff' ) ) {
			return;
		}
		wp_enqueue_style( 'urlsniff-admin', URLSNIFF_URL . 'assets/admin.css', array(), URLSNIFF_VERSION );
		wp_enqueue_script( 'urlsniff-admin', URLSNIFF_URL . 'assets/admin.js', array(), URLSNIFF_VERSION, true );
		wp_localize_script( 'urlsniff-admin', 'urlsniffConfig', array( 'ajaxUrl' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'urlsniff_action' ), 'strings' => array( 'working' => __( 'Working…', 'urlsniff' ), 'confirmUnlink' => __( 'Remove this link while keeping its text?', 'urlsniff' ), 'confirmDelete' => __( 'Delete this result?', 'urlsniff' ), 'confirmScan' => __( 'Start a new scan? This replaces the current scan queue.', 'urlsniff' ) ) ) );
	}
	private function authorize() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to do that.', 'urlsniff' ) ), 403 );
		}
	}
	public function start_scan() {
		$this->authorize();
		wp_send_json_success( Scanner::instance()->start() );
	}
	public function progress() {
		$this->authorize();
		wp_send_json_success( Scanner::instance()->get_progress() );
	}
	private function get_result( $id ) {
		global $wpdb;
		$table = Database::table_name();
		return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id=%d", absint( $id ) ) );
	}
	public function recheck() {
		$this->authorize();
		$row = $this->get_result( $_POST['id'] ?? 0 );
		if ( ! $row ) {
			wp_send_json_error( array( 'message' => __( 'Result not found.', 'urlsniff' ) ), 404 );
		}
		wp_send_json_success( Scanner::instance()->recheck( $row ) );
	}
	public function unlink() {
		$this->authorize();
		$row = $this->get_result( $_POST['id'] ?? 0 );
		if ( ! $row || ! current_user_can( 'edit_post', $row->post_id ) ) {
			wp_send_json_error( array( 'message' => __( 'Content is unavailable or you cannot edit it.', 'urlsniff' ) ), 403 );
		}
		if ( 'image' === $row->link_type ) {
			wp_send_json_error( array( 'message' => __( 'Image removal is not supported from this screen.', 'urlsniff' ) ), 400 );
		}
		$updated = $this->update_content_url( $row, '', true );
		if ( is_wp_error( $updated ) ) {
			wp_send_json_error( array( 'message' => $updated->get_error_message() ), 400 );
		}
		$this->delete_row( $row->id );
		wp_send_json_success( array( 'message' => __( 'Link removed.', 'urlsniff' ) ) );
	}
	public function edit_url() {
		$this->authorize();
		$row = $this->get_result( $_POST['id'] ?? 0 );
		$url = esc_url_raw( wp_unslash( $_POST['url'] ?? '' ), array( 'http', 'https' ) );
		if ( ! $row || ! $url || ! current_user_can( 'edit_post', $row->post_id ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid URL or insufficient permissions.', 'urlsniff' ) ), 400 );
		}
		$updated = $this->update_content_url( $row, $url, false );
		if ( is_wp_error( $updated ) ) {
			wp_send_json_error( array( 'message' => $updated->get_error_message() ), 400 );
		}
		$this->delete_row( $row->id );
		wp_send_json_success( array( 'message' => __( 'Content updated. The new URL will be checked on the next scan.', 'urlsniff' ), 'url' => $url ) );
	}
	private function update_content_url( $row, $new_url, $unlink ) {
		$post = get_post( $row->post_id );
		if ( ! $post || ! current_user_can( 'edit_post', $post->ID ) || ! class_exists( '\WP_HTML_Tag_Processor' ) ) {
			return new \WP_Error( 'urlsniff_edit_unavailable', __( 'This WordPress version cannot safely edit this content.', 'urlsniff' ) );
		}
		$processor = new \WP_HTML_Tag_Processor( $post->post_content );
		$attribute = 'image' === $row->link_type ? 'src' : 'href';
		$changed = false;
		while ( $processor->next_tag() ) {
			$tag = strtolower( (string) $processor->get_tag() );
			if ( ( 'image' === $row->link_type && 'IMG' !== $tag ) || ( 'link' === $row->link_type && 'A' !== $tag ) ) {
				continue;
			}
			$value = $processor->get_attribute( $attribute );
			if ( ! is_string( $value ) || Scanner::absolute_url( $value ) !== $row->url ) {
				continue;
			}
			if ( $unlink ) {
				$processor->remove_attribute( $attribute );
			} else {
				$processor->set_attribute( $attribute, $new_url );
			}
			$changed = true;
		}
		if ( ! $changed ) {
			return new \WP_Error( 'urlsniff_link_missing', __( 'The matching link could not be found in the current content.', 'urlsniff' ) );
		}
		$result = wp_update_post( wp_slash( array( 'ID' => $post->ID, 'post_content' => $processor->get_updated_html() ) ), true );
		return is_wp_error( $result ) ? $result : true;
	}
	private function delete_row( $id ) {
		global $wpdb;
		$wpdb->delete( Database::table_name(), array( 'id' => absint( $id ) ), array( '%d' ) );
	}
	public function delete_result() {
		$this->authorize();
		$row = $this->get_result( $_POST['id'] ?? 0 );
		if ( ! $row ) {
			wp_send_json_error( array( 'message' => __( 'Result not found.', 'urlsniff' ) ), 404 );
		}
		$this->delete_row( $row->id );
		wp_send_json_success();
	}
	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		global $wpdb;
		$table = Database::table_name();
		$page = max( 1, absint( $_GET['paged'] ?? 1 ) );
		$per_page = 20;
		$search = sanitize_text_field( wp_unslash( $_GET['s'] ?? '' ) );
		$status = sanitize_key( $_GET['status'] ?? '' );
		$where = 'WHERE 1=1';
		$args = array();
		if ( '' !== $search ) {
			$where .= ' AND (r.url LIKE %s OR r.link_text LIKE %s OR p.post_title LIKE %s)';
			$like = '%' . $wpdb->esc_like( $search ) . '%';
			array_push( $args, $like, $like, $like );
		}
		if ( in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ) {
			$where .= ' AND r.status=%s';
			$args[] = $status;
		}
		$count_sql = "SELECT COUNT(*) FROM {$table} r LEFT JOIN {$wpdb->posts} p ON p.ID=r.post_id {$where}";
		$total = (int) $wpdb->get_var( empty( $args ) ? $count_sql : $wpdb->prepare( $count_sql, $args ) );
		$query = "SELECT r.*,p.post_title FROM {$table} r LEFT JOIN {$wpdb->posts} p ON p.ID=r.post_id {$where} ORDER BY r.checked_at DESC,r.id DESC LIMIT %d OFFSET %d";
		$query_args = array_merge( $args, array( $per_page, ( $page - 1 ) * $per_page ) );
		$rows = $wpdb->get_results( $wpdb->prepare( $query, $query_args ) );
		$progress = Scanner::instance()->get_progress();
		?>
		<div class="wrap urlsniff-wrap">
			<header class="urlsniff-header"><div><p class="urlsniff-eyebrow"><?php esc_html_e( 'SITE HEALTH', 'urlsniff' ); ?></p><h1><?php esc_html_e( 'Link audit', 'urlsniff' ); ?></h1><p><?php esc_html_e( 'Find and resolve broken links and images across your published content.', 'urlsniff' ); ?></p></div><button type="button" class="button button-primary urlsniff-start"><?php esc_html_e( 'Start scan', 'urlsniff' ); ?></button></header>
			<section class="urlsniff-progress" aria-live="polite"><div><strong><?php esc_html_e( 'Scan progress', 'urlsniff' ); ?></strong><span class="urlsniff-progress-label"><?php echo esc_html( $progress['active'] ? sprintf( __( '%1$d of %2$d items', 'urlsniff' ), $progress['done'], $progress['total'] ) : __( 'Ready to scan', 'urlsniff' ) ); ?></span></div><progress max="100" value="<?php echo esc_attr( $progress['percent'] ); ?>"></progress></section>
			<div class="urlsniff-toolbar"><form method="get"><input type="hidden" name="page" value="urlsniff"><label class="screen-reader-text" for="urlsniff-search"><?php esc_html_e( 'Search results', 'urlsniff' ); ?></label><input id="urlsniff-search" type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'Search URLs or content…', 'urlsniff' ); ?>"><select name="status" aria-label="<?php esc_attr_e( 'Filter by status', 'urlsniff' ); ?>"><option value=""><?php esc_html_e( 'All statuses', 'urlsniff' ); ?></option><?php foreach ( array( 'broken', 'ok', 'error', 'blocked', 'redirect_error' ) as $option ) : ?><option value="<?php echo esc_attr( $option ); ?>" <?php selected( $status, $option ); ?>><?php echo esc_html( ucfirst( str_replace( '_', ' ', $option ) ) ); ?></option><?php endforeach; ?></select><button class="button"><?php esc_html_e( 'Filter', 'urlsniff' ); ?></button></form><a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=urlsniff_export' ), 'urlsniff_export' ) ); ?>"><?php esc_html_e( 'Export CSV', 'urlsniff' ); ?></a></div>
			<div class="urlsniff-table-wrap"><table class="widefat striped urlsniff-table"><thead><tr><th><?php esc_html_e( 'URL', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Content', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Type', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Result', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Checked', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Actions', 'urlsniff' ); ?></th></tr></thead><tbody>
			<?php if ( $rows ) : foreach ( $rows as $row ) : ?><tr data-result-id="<?php echo esc_attr( $row->id ); ?>"><td><a class="urlsniff-url" href="<?php echo esc_url( $row->url ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $row->url ); ?></a><?php if ( $row->final_url && $row->final_url !== $row->url ) : ?><small><?php esc_html_e( 'Redirects to', 'urlsniff' ); ?> <?php echo esc_html( $row->final_url ); ?></small><?php endif; ?></td><td><?php if ( $row->post_title ) : ?><a href="<?php echo esc_url( get_edit_post_link( $row->post_id ) ); ?>"><?php echo esc_html( $row->post_title ); ?></a><?php else : esc_html_e( 'Content removed', 'urlsniff' ); endif; ?></td><td><?php echo esc_html( ucfirst( $row->link_type ) ); ?></td><td><span class="urlsniff-badge urlsniff-status-<?php echo esc_attr( $row->status ); ?>"><?php echo esc_html( $row->status_code ? $row->status_code . ' · ' . ucfirst( str_replace( '_', ' ', $row->status ) ) : ucfirst( $row->status ) ); ?></span><?php if ( $row->error ) : ?><small><?php echo esc_html( $row->error ); ?></small><?php endif; ?></td><td><?php echo $row->checked_at ? esc_html( get_date_from_gmt( $row->checked_at, 'M j, Y H:i' ) ) : '—'; ?></td><td class="urlsniff-actions"><button type="button" class="button-link urlsniff-recheck"><?php esc_html_e( 'Recheck', 'urlsniff' ); ?></button><?php if ( 'link' === $row->link_type ) : ?><button type="button" class="button-link urlsniff-edit"><?php esc_html_e( 'Edit URL', 'urlsniff' ); ?></button><button type="button" class="button-link urlsniff-unlink"><?php esc_html_e( 'Unlink', 'urlsniff' ); ?></button><?php endif; ?><button type="button" class="button-link-delete urlsniff-delete"><?php esc_html_e( 'Dismiss', 'urlsniff' ); ?></button></td></tr><?php endforeach; else : ?><tr><td colspan="6" class="urlsniff-empty"><?php esc_html_e( 'No results match your filters. Start a scan to audit your content.', 'urlsniff' ); ?></td></tr><?php endif; ?>
			</tbody></table></div>
			<?php $pages = (int) ceil( $total / $per_page ); if ( $pages > 1 ) : ?><div class="tablenav"><div class="tablenav-pages"><?php echo wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => $page, 'total' => $pages ) ) ); ?></div></div><?php endif; ?>
			<p class="urlsniff-footnote"><?php echo esc_html( sprintf( __( '%d results · Checks run from your server. External sites receive standard HTTP requests; no audit data leaves this site.', 'urlsniff' ), $total ) ); ?></p>
		</div>
		<?php
	}
	public function render_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		?>
		<div class="wrap urlsniff-wrap"><header class="urlsniff-header"><div><p class="urlsniff-eyebrow"><?php esc_html_e( 'PREFERENCES', 'urlsniff' ); ?></p><h1><?php esc_html_e( 'UrlSniff settings', 'urlsniff' ); ?></h1><p><?php esc_html_e( 'Tune scan behavior for your site.', 'urlsniff' ); ?></p></div></header><form class="urlsniff-settings" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><?php wp_nonce_field( 'urlsniff_save_settings' ); ?><input type="hidden" name="action" value="urlsniff_save_settings"><label><?php esc_html_e( 'URLs per background batch (maximum 5)', 'urlsniff' ); ?><input type="number" name="batch_size" min="1" max="5" value="<?php echo esc_attr( min( 5, $settings['batch_size'] ) ); ?>"></label><label><?php esc_html_e( 'Request timeout (seconds)', 'urlsniff' ); ?><input type="number" name="timeout" min="3" max="15" value="<?php echo esc_attr( $settings['timeout'] ); ?>"></label><label class="urlsniff-check"><input type="checkbox" name="check_external" value="1" <?php checked( $settings['check_external'] ); ?>> <?php esc_html_e( 'Check external links', 'urlsniff' ); ?></label><label class="urlsniff-check"><input type="checkbox" name="check_images" value="1" <?php checked( $settings['check_images'] ); ?>> <?php esc_html_e( 'Check image URLs', 'urlsniff' ); ?></label><label class="urlsniff-check"><input type="checkbox" name="keep_results" value="1" <?php checked( $settings['keep_results'] ); ?>> <?php esc_html_e( 'Keep results after scans', 'urlsniff' ); ?></label><?php submit_button( __( 'Save settings', 'urlsniff' ) ); ?></form></div>
		<?php
	}
	public function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_save_settings' );
		$settings = array(
			'batch_size'       => min( 5, max( 1, absint( $_POST['batch_size'] ?? 5 ) ) ),
			'timeout'          => min( 15, max( 3, absint( $_POST['timeout'] ?? 8 ) ) ),
			'check_external'   => isset( $_POST['check_external'] ) ? 1 : 0,
			'check_images'     => isset( $_POST['check_images'] ) ? 1 : 0,
			'keep_results'     => isset( $_POST['keep_results'] ) ? 1 : 0,
		);
		update_option( 'urlsniff_settings', $settings, false );
		wp_safe_redirect( add_query_arg( array( 'page' => 'urlsniff-settings', 'updated' => 'true' ), admin_url( 'admin.php' ) ) );
		exit;
	}
	public function export_csv() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_export' );
		global $wpdb;
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=urlsniff-results-' . gmdate( 'Y-m-d' ) . '.csv' );
		$output = fopen( 'php://output', 'w' );
		fputcsv( $output, array( 'URL', 'Final URL', 'Content', 'Post ID', 'Type', 'HTTP status', 'Result', 'Error', 'Checked at' ), ',', '"', '' );
		$last_id = 0;
		do {
			$query = 'SELECT r.*,p.post_title FROM ' . Database::table_name() . ' r LEFT JOIN ' . $wpdb->posts . ' p ON p.ID=r.post_id WHERE r.id>%d ORDER BY r.id ASC LIMIT 500';
			$rows = $wpdb->get_results( $wpdb->prepare( $query, $last_id ), ARRAY_A );
			foreach ( $rows as $row ) {
				$last_id = absint( $row['id'] );
				fputcsv( $output, array_map( array( $this, 'csv_safe' ), array( $row['url'], $row['final_url'], $row['post_title'], $row['post_id'], $row['link_type'], $row['status_code'], $row['status'], $row['error'], $row['checked_at'] ) ), ',', '"', '' );
			}
		} while ( count( $rows ) === 500 );
		fclose( $output );
		exit;
	}
	private function csv_safe( $value ) {
		$value = (string) $value;
		return preg_match( '/^[\s]*[=+\-@]/', $value ) ? "'" . $value : $value;
	}
}
