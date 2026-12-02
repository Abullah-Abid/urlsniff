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
		foreach ( array( 'start_scan', 'progress', 'clear_history', 'bulk_fix', 'recheck', 'unlink', 'edit_url', 'delete_result' ) as $action ) {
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
		wp_localize_script( 'urlsniff-admin', 'urlsniffConfig', array( 'ajaxUrl' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'urlsniff_action' ), 'strings' => array( 'working' => __( 'Working…', 'urlsniff' ), 'waitingForScan' => __( 'Waiting for the current scan batch to finish before starting the new scan…', 'urlsniff' ), 'confirmUnlink' => __( 'Remove this link while keeping its text?', 'urlsniff' ), 'confirmDelete' => __( 'Delete this result?', 'urlsniff' ), 'confirmScan' => __( 'Start a new scan? This replaces the current scan queue.', 'urlsniff' ), 'confirmClearHistory' => __( 'Clear all scan history? Current scan results will be kept.', 'urlsniff' ), 'historyCleared' => __( 'Scan history cleared. Current results were kept.', 'urlsniff' ), 'startScan' => __( 'Start scan', 'urlsniff' ), 'preparing' => __( 'Preparing…', 'urlsniff' ), 'scanning' => __( 'Scanning…', 'urlsniff' ), 'fixesApplied' => __( 'Selected link fixes were processed.', 'urlsniff' ), 'fixesSelectionRequired' => __( 'Select broken links and enter a proposed replacement URL for each one.', 'urlsniff' ) ) ) );
	}
	private function authorize() {
		check_ajax_referer( 'urlsniff_action', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to do that.', 'urlsniff' ) ), 403 );
		}
	}
	public function start_scan() {
		$this->authorize();
		$state = Scanner::instance()->start();
		if ( is_wp_error( $state ) ) {
			wp_send_json_error( array( 'message' => $state->get_error_message(), 'code' => $state->get_error_code() ), 409 );
		}
		$state['snapshot'] = $this->get_results_snapshot();
		$state['history'] = $this->get_history_snapshot();
		wp_send_json_success( $state );
	}
	public function progress() {
		$this->authorize();
		$state = Scanner::instance()->get_progress();
		$state['snapshot'] = $this->get_results_snapshot();
		$state['history'] = $this->get_history_snapshot();
		$state['schedule_error'] = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
		wp_send_json_success( $state );
	}
	public function clear_history() {
		$this->authorize();
		$deleted = Scanner::instance()->clear_history();
		if ( is_wp_error( $deleted ) ) {
			$status = in_array( $deleted->get_error_code(), array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ? 409 : 500;
			wp_send_json_error( array( 'message' => $deleted->get_error_message(), 'code' => $deleted->get_error_code() ), $status );
		}
		wp_send_json_success( array( 'history' => $this->get_history_snapshot(), 'message' => __( 'Scan history cleared. Current results were kept.', 'urlsniff' ) ) );
	}
	public function bulk_fix() {
		$this->authorize();
		$raw_fixes = $_POST['fixes'] ?? '';
		if ( ! is_string( $raw_fixes ) || strlen( $raw_fixes ) > 65536 ) {
			wp_send_json_error( array( 'message' => __( 'The selected fixes could not be read.', 'urlsniff' ) ), 400 );
		}
		$fixes = is_string( $raw_fixes ) ? json_decode( wp_unslash( $raw_fixes ), true ) : null;
		if ( ! is_array( $fixes ) || empty( $fixes ) || count( $fixes ) > 20 ) {
			wp_send_json_error( array( 'message' => __( 'Select between 1 and 20 fixes to review.', 'urlsniff' ) ), 400 );
		}
		$validated = array();
		$seen = array();
		foreach ( $fixes as $fix ) {
			$id_value = is_array( $fix ) ? ( $fix['id'] ?? null ) : null;
			if ( ! is_array( $fix ) || ! is_string( $fix['url'] ?? null ) || strlen( $fix['url'] ) > 2048 || ( ! is_int( $id_value ) && ! is_string( $id_value ) ) || ! preg_match( '/^[0-9]+$/D', (string) $id_value ) ) {
				wp_send_json_error( array( 'message' => __( 'One or more replacement URLs are invalid.', 'urlsniff' ) ), 400 );
			}
			$id = absint( $fix['id'] ?? 0 );
			$url = esc_url_raw( $fix['url'], array( 'http', 'https' ) );
			$parts = wp_parse_url( $url );
			if ( ! $id || ! $url || ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) || isset( $seen[ $id ] ) ) {
				wp_send_json_error( array( 'message' => __( 'One or more replacement URLs are invalid.', 'urlsniff' ) ), 400 );
			}
			$row = $this->get_result( $id );
			if ( ! $row || 'broken' !== $row->status || 'link' !== $row->link_type ) {
				wp_send_json_error( array( 'message' => __( 'A selected result is no longer an editable broken link.', 'urlsniff' ) ), 409 );
			}
			if ( ! current_user_can( 'edit_post', $row->post_id ) ) {
				wp_send_json_error( array( 'message' => __( 'You cannot edit one or more selected posts.', 'urlsniff' ) ), 403 );
			}
			if ( Scanner::absolute_url( $url ) === $row->url ) {
				wp_send_json_error( array( 'message' => __( 'A replacement URL must differ from the broken URL.', 'urlsniff' ) ), 400 );
			}
			$seen[ $id ] = true;
			$validated[] = array( 'id' => $id, 'url' => $url );
		}
		$results = Scanner::instance()->when_idle(
			function () use ( $validated ) {
				$results = array();
				foreach ( $validated as $fix ) {
					$row = $this->get_result( $fix['id'] );
					if ( ! $row || 'broken' !== $row->status || 'link' !== $row->link_type || ! current_user_can( 'edit_post', $row->post_id ) ) {
						$results[] = array( 'id' => $fix['id'], 'url' => $fix['url'], 'success' => false, 'message' => __( 'The link changed or is no longer editable.', 'urlsniff' ) );
						continue;
					}
					$updated = $this->update_content_url( $row, $fix['url'], false );
					if ( is_wp_error( $updated ) ) {
						$results[] = array( 'id' => $fix['id'], 'url' => $fix['url'], 'success' => false, 'message' => $updated->get_error_message() );
						continue;
					}
					if ( ! $this->delete_row( $row->id ) ) {
						$results[] = array( 'id' => $fix['id'], 'url' => $fix['url'], 'success' => false, 'message' => __( 'The content was updated, but its old result could not be removed.', 'urlsniff' ) );
						continue;
					}
					$results[] = array( 'id' => $fix['id'], 'url' => $fix['url'], 'success' => true, 'message' => __( 'Replacement applied. It will be checked on the next scan.', 'urlsniff' ) );
				}
				return $results;
			}
		);
		if ( is_wp_error( $results ) ) {
			$status = in_array( $results->get_error_code(), array( 'urlsniff_scan_busy', 'urlsniff_scan_active' ), true ) ? 409 : 500;
			wp_send_json_error( array( 'message' => $results->get_error_message(), 'code' => $results->get_error_code() ), $status );
		}
		$state = Scanner::instance()->get_progress();
		$state['snapshot'] = $this->get_results_snapshot();
		$state['history'] = $this->get_history_snapshot();
		$state['fix_results'] = $results;
		$state['message'] = __( 'Selected link fixes were processed.', 'urlsniff' );
		wp_send_json_success( $state );
	}

	private function get_history_snapshot() {
		$rows = Database::get_scan_history();
		if ( ! is_array( $rows ) ) {
			return array();
		}
		$history = array();
		foreach ( $rows as $row ) {
			$history[] = array(
				'status'          => in_array( $row['status'], array( 'completed', 'interrupted' ), true ) ? $row['status'] : 'interrupted',
				'finished_at'     => $row['finished_at'] ? get_date_from_gmt( $row['finished_at'], 'M j, Y H:i' ) : '',
				'total_posts'     => absint( $row['total_posts'] ),
				'completed_posts' => absint( $row['completed_posts'] ),
				'result_count'    => absint( $row['result_count'] ),
				'broken_count'    => absint( $row['broken_count'] ),
				'error_count'     => absint( $row['error_count'] ),
			);
		}
		return $history;
	}
	private function get_results_snapshot() {
		global $wpdb;
		$table = Database::table_name();
		$page = max( 1, absint( $_POST['page'] ?? 1 ) );
		$per_page = 20;
		$search = sanitize_text_field( wp_unslash( $_POST['s'] ?? '' ) );
		$status = sanitize_key( wp_unslash( $_POST['status'] ?? '' ) );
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
		$pages = max( 1, (int) ceil( $total / $per_page ) );
		$page = min( $page, $pages );
		$query = "SELECT r.*,p.post_title FROM {$table} r LEFT JOIN {$wpdb->posts} p ON p.ID=r.post_id {$where} ORDER BY r.checked_at DESC,r.id DESC LIMIT %d OFFSET %d";
		$query_args = array_merge( $args, array( $per_page, ( $page - 1 ) * $per_page ) );
		$rows = $wpdb->get_results( $wpdb->prepare( $query, $query_args ) );
		$all_total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
		$items = array();
		foreach ( $rows as $row ) {
			$items[] = array(
				'id'          => absint( $row->id ),
				'url'         => esc_url_raw( $row->url, array( 'http', 'https' ) ),
				'final_url'   => esc_url_raw( $row->final_url, array( 'http', 'https' ) ),
				'post_title'  => sanitize_text_field( $row->post_title ?? '' ),
				'post_id'     => absint( $row->post_id ),
				'edit_link'   => $row->post_title ? esc_url_raw( get_edit_post_link( $row->post_id ) ) : '',
				'link_type'   => sanitize_key( $row->link_type ),
				'status_code' => absint( $row->status_code ),
				'status'      => sanitize_key( $row->status ),
				'error'       => sanitize_text_field( $row->error ),
				'checked_at'  => $row->checked_at ? get_date_from_gmt( $row->checked_at, 'M j, Y H:i' ) : '',
			);
		}
		$counts = array_fill_keys( array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), 0 );
		$counts_sql = "SELECT r.status,COUNT(*) AS item_count FROM {$table} r LEFT JOIN {$wpdb->posts} p ON p.ID=r.post_id {$where} GROUP BY r.status";
		$counts_rows = empty( $args ) ? $wpdb->get_results( $counts_sql, ARRAY_A ) : $wpdb->get_results( $wpdb->prepare( $counts_sql, $args ), ARRAY_A );
		foreach ( $counts_rows as $count ) {
			if ( isset( $counts[ $count['status'] ] ) ) {
				$counts[ $count['status'] ] = absint( $count['item_count'] );
			}
		}
		$pagination = '';
		if ( $pages > 1 ) {
			$base_args = array( 'page' => 'urlsniff', 'paged' => '%#%' );
			if ( '' !== $search ) {
				$base_args['s'] = $search;
			}
			if ( in_array( $status, array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), true ) ) {
				$base_args['status'] = $status;
			}
			$links = paginate_links( array( 'base' => add_query_arg( $base_args, admin_url( 'admin.php' ) ), 'format' => '', 'current' => $page, 'total' => $pages, 'type' => 'plain' ) );
			$pagination = '<div class="tablenav-pages">' . $links . '</div>';
		}
		return array( 'rows' => $items, 'total' => $total, 'all_total' => $all_total, 'page' => $page, 'pages' => $pages, 'counts' => $counts, 'pagination' => $pagination );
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
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $result ? true : new \WP_Error( 'urlsniff_content_update_failed', __( 'The content update did not succeed.', 'urlsniff' ) );
	}
	private function delete_row( $id ) {
		global $wpdb;
		return false !== $wpdb->delete( Database::table_name(), array( 'id' => absint( $id ) ), array( '%d' ) );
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
		$all_results_total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
		$progress = Scanner::instance()->get_progress();
		$show_progress = $progress['active'] || in_array( $progress['status'], array( 'completed', 'interrupted' ), true );
		$history = $this->get_history_snapshot();
		$schedule_error = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) );
		$result_counts = array_fill_keys( array( 'ok', 'broken', 'error', 'blocked', 'redirect_error' ), 0 );
		$counts_sql = "SELECT r.status,COUNT(*) AS item_count FROM {$table} r LEFT JOIN {$wpdb->posts} p ON p.ID=r.post_id {$where} GROUP BY r.status";
		$counts_rows = empty( $args ) ? $wpdb->get_results( $counts_sql, ARRAY_A ) : $wpdb->get_results( $wpdb->prepare( $counts_sql, $args ), ARRAY_A );
		foreach ( $counts_rows as $count ) {
			if ( isset( $result_counts[ $count['status'] ] ) ) {
				$result_counts[ $count['status'] ] = absint( $count['item_count'] );
			}
		}
		$progress_labels = array(
			'ready'       => __( 'Ready to scan', 'urlsniff' ),
			'preparing'   => __( 'Preparing scan', 'urlsniff' ),
			'scanning'    => sprintf( __( 'Scanning %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
			'completed'   => sprintf( __( 'Completed · %1$d posts', 'urlsniff' ), $progress['done'] ),
			'interrupted' => sprintf( __( 'Interrupted · %1$d of %2$d posts', 'urlsniff' ), $progress['done'], $progress['total'] ),
		);
		$progress_label = $progress_labels[ $progress['status'] ] ?? $progress_labels['ready'];
		$export_url = wp_nonce_url( admin_url( 'admin-post.php?action=urlsniff_export' ), 'urlsniff_export' );
		?>
		<div class="wrap urlsniff-wrap">
			<?php if ( $schedule_error ) : ?><div class="notice notice-error"><p><?php echo esc_html( $schedule_error ); ?></p></div><?php endif; ?>
			<header class="urlsniff-header"><div><p class="urlsniff-eyebrow"><?php esc_html_e( 'UrlSniff', 'urlsniff' ); ?></p><h1><?php esc_html_e( 'UrlSniff Link Audit', 'urlsniff' ); ?></h1><p><?php esc_html_e( 'Find and resolve broken links and images across your published content.', 'urlsniff' ); ?></p></div><div class="urlsniff-header-actions"><a class="button" href="mailto:hello.codedbyabdullah@gmail.com"><?php esc_html_e( 'Email support · hello.codedbyabdullah@gmail.com', 'urlsniff' ); ?></a><button type="button" class="button button-primary urlsniff-start" <?php disabled( $progress['active'] ); ?> aria-busy="<?php echo $progress['active'] ? 'true' : 'false'; ?>"><?php echo esc_html( $progress['active'] ? ( 'preparing' === $progress['status'] ? __( 'Preparing…', 'urlsniff' ) : __( 'Scanning…', 'urlsniff' ) ) : __( 'Start scan', 'urlsniff' ) ); ?></button></div></header>
			<section class="urlsniff-progress" aria-live="polite" <?php if ( ! $show_progress ) : ?>hidden<?php endif; ?>><div><strong><?php esc_html_e( 'Scan status', 'urlsniff' ); ?></strong><span class="urlsniff-progress-label"><?php echo esc_html( $progress_label ); ?></span></div><progress max="100" value="<?php echo esc_attr( null === $progress['percent'] ? 0 : $progress['percent'] ); ?>" aria-label="<?php esc_attr_e( 'Completed posts', 'urlsniff' ); ?>" <?php if ( 0 === $progress['total'] ) : ?>hidden<?php endif; ?>></progress></section>
			<section class="urlsniff-results" <?php if ( 0 === $all_results_total ) : ?>hidden<?php endif; ?>><h2><?php esc_html_e( 'Latest scan results', 'urlsniff' ); ?></h2>
			<div class="urlsniff-toolbar"><form method="get"><input type="hidden" name="page" value="urlsniff"><label class="screen-reader-text" for="urlsniff-search"><?php esc_html_e( 'Search results', 'urlsniff' ); ?></label><input id="urlsniff-search" type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'Search URLs or content…', 'urlsniff' ); ?>"><select name="status" aria-label="<?php esc_attr_e( 'Filter by status', 'urlsniff' ); ?>"><option value=""><?php esc_html_e( 'All statuses', 'urlsniff' ); ?></option><?php foreach ( array( 'broken', 'ok', 'error', 'blocked', 'redirect_error' ) as $option ) : ?><option value="<?php echo esc_attr( $option ); ?>" <?php selected( $status, $option ); ?>><?php echo esc_html( ucfirst( str_replace( '_', ' ', $option ) ) ); ?></option><?php endforeach; ?></select><button class="button"><?php esc_html_e( 'Filter', 'urlsniff' ); ?></button></form><span class="urlsniff-result-count" aria-live="polite"><?php echo esc_html( sprintf( __( '%1$d results · %2$d broken', 'urlsniff' ), $total, $result_counts['broken'] ) ); ?></span><button type="button" class="button urlsniff-review-fixes" disabled><?php esc_html_e( 'Preview selected fixes', 'urlsniff' ); ?></button><a class="button urlsniff-export" data-urlsniff-href="<?php echo esc_url( $export_url ); ?>" <?php if ( $progress['active'] ) : ?>aria-disabled="true" tabindex="-1"<?php else : ?>href="<?php echo esc_url( $export_url ); ?>"<?php endif; ?>><?php esc_html_e( 'Export CSV', 'urlsniff' ); ?></a></div>
			<div class="urlsniff-table-wrap"><table class="widefat striped urlsniff-table"><thead><tr><th><input type="checkbox" class="urlsniff-select-all" aria-label="<?php esc_attr_e( 'Select all broken links on this page', 'urlsniff' ); ?>" <?php disabled( $progress['active'] ); ?>></th><th><?php esc_html_e( 'URL', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Content', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Type', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Result', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Checked', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Proposed replacement', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Actions', 'urlsniff' ); ?></th></tr></thead><tbody>
			<?php if ( $rows ) : foreach ( $rows as $row ) : $fixable = 'broken' === $row->status && 'link' === $row->link_type && current_user_can( 'edit_post', $row->post_id ); ?><tr data-result-id="<?php echo esc_attr( $row->id ); ?>"><td><?php if ( $fixable ) : ?><input type="checkbox" class="urlsniff-select-fix" aria-label="<?php echo esc_attr( sprintf( __( 'Select broken link %s', 'urlsniff' ), $row->url ) ); ?>" <?php disabled( $progress['active'] ); ?>><?php endif; ?></td><td><a class="urlsniff-url" href="<?php echo esc_url( $row->url ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $row->url ); ?></a><?php if ( $row->final_url && $row->final_url !== $row->url ) : ?><small><?php esc_html_e( 'Redirects to', 'urlsniff' ); ?> <?php echo esc_html( $row->final_url ); ?></small><?php endif; ?></td><td><?php if ( $row->post_title ) : ?><a href="<?php echo esc_url( get_edit_post_link( $row->post_id ) ); ?>"><?php echo esc_html( $row->post_title ); ?></a><?php else : esc_html_e( 'Content removed', 'urlsniff' ); endif; ?></td><td><?php echo esc_html( ucfirst( $row->link_type ) ); ?></td><td><span class="urlsniff-badge urlsniff-status-<?php echo esc_attr( $row->status ); ?>"><?php echo esc_html( $row->status_code ? $row->status_code . ' · ' . ucfirst( str_replace( '_', ' ', $row->status ) ) : ucfirst( $row->status ) ); ?></span><?php if ( $row->error ) : ?><small><?php echo esc_html( $row->error ); ?></small><?php endif; ?></td><td><?php echo $row->checked_at ? esc_html( get_date_from_gmt( $row->checked_at, 'M j, Y H:i' ) ) : '—'; ?></td><td><?php if ( $fixable ) : ?><input type="url" class="urlsniff-fix-url" placeholder="<?php esc_attr_e( 'Enter a replacement URL', 'urlsniff' ); ?>" aria-label="<?php echo esc_attr( sprintf( __( 'Proposed replacement for %s', 'urlsniff' ), $row->url ) ); ?>" <?php disabled( $progress['active'] ); ?>><?php endif; ?></td><td class="urlsniff-actions"><button type="button" class="button-link urlsniff-recheck"><?php esc_html_e( 'Recheck', 'urlsniff' ); ?></button><?php if ( 'link' === $row->link_type ) : ?><button type="button" class="button-link urlsniff-edit"><?php esc_html_e( 'Edit URL', 'urlsniff' ); ?></button><button type="button" class="button-link urlsniff-unlink"><?php esc_html_e( 'Unlink', 'urlsniff' ); ?></button><?php endif; ?><button type="button" class="button-link-delete urlsniff-delete"><?php esc_html_e( 'Dismiss', 'urlsniff' ); ?></button></td></tr><?php endforeach; else : ?><tr><td colspan="8" class="urlsniff-empty"><?php esc_html_e( 'No results match your filters. Start a scan to audit your content.', 'urlsniff' ); ?></td></tr><?php endif; ?>
			</tbody></table></div>
			<?php $pages = (int) ceil( $total / $per_page ); if ( $pages > 1 ) : ?><div class="tablenav urlsniff-pagination"><div class="tablenav-pages"><?php echo wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => $page, 'total' => $pages ) ) ); ?></div></div><?php else : ?><div class="tablenav urlsniff-pagination"></div><?php endif; ?>
			<p class="urlsniff-footnote"><?php echo esc_html( sprintf( __( '%d results · Checks run from your server. External sites receive standard HTTP requests; no audit data leaves this site.', 'urlsniff' ), $total ) ); ?></p></section>
			<section class="urlsniff-history"><div class="urlsniff-history-heading"><h2><?php esc_html_e( 'Scan history', 'urlsniff' ); ?></h2><button type="button" class="button urlsniff-clear-history" <?php disabled( $progress['active'] ); ?>><?php esc_html_e( 'Clear History', 'urlsniff' ); ?></button></div><div class="urlsniff-table-wrap"><table class="widefat striped urlsniff-table"><thead><tr><th><?php esc_html_e( 'Completed', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Status', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Posts', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Results', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Broken', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Change', 'urlsniff' ); ?></th><th><?php esc_html_e( 'Errors', 'urlsniff' ); ?></th></tr></thead><tbody class="urlsniff-history-body"><?php foreach ( $history as $index => $scan ) : $older_scan = $history[ $index + 1 ] ?? null; $change = $older_scan ? sprintf( '%+d', $scan['broken_count'] - $older_scan['broken_count'] ) : '—'; ?><tr><td><?php echo esc_html( $scan['finished_at'] ); ?></td><td><?php echo esc_html( ucfirst( $scan['status'] ) ); ?></td><td><?php echo esc_html( $scan['completed_posts'] . ' / ' . $scan['total_posts'] ); ?></td><td><?php echo esc_html( $scan['result_count'] ); ?></td><td><?php echo esc_html( $scan['broken_count'] ); ?></td><td><?php echo esc_html( $change ); ?></td><td><?php echo esc_html( $scan['error_count'] ); ?></td></tr><?php endforeach; if ( empty( $history ) ) : ?><tr><td colspan="7" class="urlsniff-empty"><?php esc_html_e( 'Completed scans will appear here.', 'urlsniff' ); ?></td></tr><?php endif; ?></tbody></table></div><p class="urlsniff-footnote"><?php esc_html_e( 'Scan summaries are retained until cleared; historical URLs are not stored.', 'urlsniff' ); ?></p></section>
			<dialog class="urlsniff-fix-dialog" aria-labelledby="urlsniff-fix-title"><h2 id="urlsniff-fix-title"><?php esc_html_e( 'Review proposed link fixes', 'urlsniff' ); ?></h2><p><?php esc_html_e( 'Review each replacement. Content changes only after you apply these fixes.', 'urlsniff' ); ?></p><ol class="urlsniff-fix-preview"></ol><div class="urlsniff-dialog-actions"><button type="button" class="button urlsniff-cancel-fixes"><?php esc_html_e( 'Cancel', 'urlsniff' ); ?></button><button type="button" class="button button-primary urlsniff-apply-fixes"><?php esc_html_e( 'Apply reviewed fixes', 'urlsniff' ); ?></button></div></dialog>
		</div>
		<?php
	}
	public function render_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$next_scan = wp_next_scheduled( Scanner::SCHEDULE_HOOK );
		?>
		<div class="wrap urlsniff-wrap">
			<header class="urlsniff-header"><div><p class="urlsniff-eyebrow"><?php esc_html_e( 'PREFERENCES', 'urlsniff' ); ?></p><h1><?php esc_html_e( 'UrlSniff settings', 'urlsniff' ); ?></h1><p><?php esc_html_e( 'Tune scan behavior for your site.', 'urlsniff' ); ?></p></div></header>
			<?php $schedule_error = sanitize_text_field( get_option( 'urlsniff_schedule_error', '' ) ); if ( $schedule_error ) : ?><div class="notice notice-error"><p><?php echo esc_html( $schedule_error ); ?></p></div><?php endif; ?>
			<form class="urlsniff-settings" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php wp_nonce_field( 'urlsniff_save_settings' ); ?>
				<input type="hidden" name="action" value="urlsniff_save_settings">
				<label><?php esc_html_e( 'URLs per background batch (maximum 5)', 'urlsniff' ); ?><input type="number" name="batch_size" min="1" max="5" value="<?php echo esc_attr( min( 5, $settings['batch_size'] ) ); ?>"></label>
				<label><?php esc_html_e( 'Request timeout (seconds)', 'urlsniff' ); ?><input type="number" name="timeout" min="3" max="15" value="<?php echo esc_attr( $settings['timeout'] ); ?>"></label>
				<label><?php esc_html_e( 'Automatic scans', 'urlsniff' ); ?><select name="scan_frequency"><option value="off" <?php selected( $settings['scan_frequency'], 'off' ); ?>><?php esc_html_e( 'Disabled', 'urlsniff' ); ?></option><option value="daily" <?php selected( $settings['scan_frequency'], 'daily' ); ?>><?php esc_html_e( 'Daily', 'urlsniff' ); ?></option><option value="weekly" <?php selected( $settings['scan_frequency'], 'weekly' ); ?>><?php esc_html_e( 'Weekly', 'urlsniff' ); ?></option><option value="monthly" <?php selected( $settings['scan_frequency'], 'monthly' ); ?>><?php esc_html_e( 'Every 30 days', 'urlsniff' ); ?></option></select></label>
				<?php if ( $next_scan ) : ?><p class="description"><?php echo esc_html( sprintf( __( 'Next automatic scan: %s', 'urlsniff' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $next_scan ) ) ); ?></p><?php endif; ?>
				<label class="urlsniff-check"><input type="checkbox" name="check_external" value="1" <?php checked( $settings['check_external'] ); ?>> <?php esc_html_e( 'Check external links', 'urlsniff' ); ?></label>
				<label class="urlsniff-check"><input type="checkbox" name="check_images" value="1" <?php checked( $settings['check_images'] ); ?>> <?php esc_html_e( 'Check image URLs', 'urlsniff' ); ?></label>
				<label><?php esc_html_e( 'Ignore exact URLs (one HTTP or HTTPS URL per line)', 'urlsniff' ); ?><textarea name="ignore_urls" rows="4"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_urls'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore domains (their subdomains are included)', 'urlsniff' ); ?><textarea name="ignore_domains" rows="3" placeholder="example.com"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_domains'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore URL prefixes (full HTTP or HTTPS URL per line)', 'urlsniff' ); ?><textarea name="ignore_paths" rows="3" placeholder="https://example.com/archive/"><?php echo esc_textarea( implode( "\n", (array) $settings['ignore_paths'] ) ); ?></textarea></label>
				<label><?php esc_html_e( 'Ignore post IDs (one numeric ID per line)', 'urlsniff' ); ?><textarea name="ignore_post_ids" rows="3"><?php echo esc_textarea( implode( "\n", array_map( 'absint', (array) $settings['ignore_post_ids'] ) ) ); ?></textarea></label>
				<p class="description"><?php esc_html_e( 'Automatic scans replace the current result set. Scan summaries are kept until you clear history. WP-Cron must run for scheduled scans to start.', 'urlsniff' ); ?></p>
				<?php submit_button( __( 'Save settings', 'urlsniff' ) ); ?>
			</form>
		</div>
		<?php
	}
	public function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_save_settings' );
		$frequency_value = $_POST['scan_frequency'] ?? 'off';
		if ( ! is_string( $frequency_value ) ) {
			wp_die( esc_html__( 'Choose a supported automatic scan frequency.', 'urlsniff' ), '', array( 'response' => 400 ) );
		}
		$frequency = sanitize_key( wp_unslash( $frequency_value ) );
		if ( ! in_array( $frequency, array( 'off', 'daily', 'weekly', 'monthly' ), true ) ) {
			wp_die( esc_html__( 'Choose a supported automatic scan frequency.', 'urlsniff' ), '', array( 'response' => 400 ) );
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$settings = array_merge( $settings, array(
			'batch_size'       => min( 5, max( 1, absint( $_POST['batch_size'] ?? 5 ) ) ),
			'timeout'          => min( 15, max( 3, absint( $_POST['timeout'] ?? 8 ) ) ),
			'check_external'   => isset( $_POST['check_external'] ) ? 1 : 0,
			'check_images'     => isset( $_POST['check_images'] ) ? 1 : 0,
			'scan_frequency'   => $frequency,
			'ignore_urls'      => $this->sanitize_url_lines( 'ignore_urls' ),
			'ignore_domains'   => $this->sanitize_domain_lines( 'ignore_domains' ),
			'ignore_paths'     => $this->sanitize_url_lines( 'ignore_paths' ),
			'ignore_post_ids'  => $this->sanitize_id_lines( 'ignore_post_ids' ),
		) );
		update_option( 'urlsniff_settings', $settings, false );
		$scheduled = Scanner::instance()->configure_schedule( $frequency );
		if ( is_wp_error( $scheduled ) ) {
			update_option( 'urlsniff_schedule_error', $scheduled->get_error_message(), false );
			wp_die( esc_html( $scheduled->get_error_message() ), '', array( 'response' => 500 ) );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'urlsniff-settings', 'updated' => 'true' ), admin_url( 'admin.php' ) ) );
		exit;
	}
	private function posted_lines( $key ) {
		$value = $_POST[ $key ] ?? '';
		if ( ! is_string( $value ) ) {
			return array();
		}
		$value = sanitize_textarea_field( wp_unslash( $value ) );
		return array_values( array_filter( array_map( 'trim', preg_split( '/\r\n|\r|\n/', $value ) ) ) );
	}
	private function sanitize_url_lines( $key ) {
		$urls = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$url = esc_url_raw( $line, array( 'http', 'https' ) );
			$parts = wp_parse_url( $url );
			if ( $url && is_array( $parts ) && ! empty( $parts['host'] ) && in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) ) {
				$urls[] = $url;
			}
		}
		return array_values( array_unique( $urls ) );
	}
	private function sanitize_domain_lines( $key ) {
		$domains = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$domain = strtolower( trim( ltrim( $line, '.' ), '.' ) );
			$valid_host = filter_var( $domain, FILTER_VALIDATE_IP ) || preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain );
			if ( $valid_host ) {
				$domains[] = $domain;
			}
		}
		return array_values( array_unique( $domains ) );
	}
	private function sanitize_id_lines( $key ) {
		$ids = array();
		foreach ( $this->posted_lines( $key ) as $line ) {
			$id = absint( $line );
			if ( $id ) {
				$ids[] = $id;
			}
		}
		return array_values( array_unique( $ids ) );
	}
	public function export_csv() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'urlsniff' ), 403 );
		}
		check_admin_referer( 'urlsniff_export' );
		if ( Scanner::instance()->get_progress()['active'] ) {
			wp_die( esc_html__( 'CSV export is available after the current scan finishes.', 'urlsniff' ), '', array( 'response' => 409 ) );
		}
		global $wpdb;
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=urlsniff-results-' . gmdate( 'Y-m-d' ) . '.csv' );
		$output = fopen( 'php://output', 'w' );
		fputcsv( $output, array( 'URL', 'Final URL', 'Content', 'Post ID', 'Type', 'HTTP status', 'Result', 'Error', 'Checked at (UTC)' ), ',', '"', '' );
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
