<?php
/** Scheduled, bounded content scanning. */
namespace UrlSniff;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Scanner {
	private static $instance;
	const STATE_OPTION = 'urlsniff_scan_state';

	public static function instance() {
		if ( ! self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_filter( 'cron_schedules', array( $this, 'cron_schedules' ) );
		add_action( 'urlsniff_process_batch', array( $this, 'process_batch' ) );
	}

	public function cron_schedules( $schedules ) {
		$schedules['urlsniff_minute'] = array( 'interval' => 60, 'display' => __( 'Every minute (UrlSniff)', 'urlsniff' ) );
		return $schedules;
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( 'urlsniff_process_batch' );
	}

	public function start() {
		global $wpdb;
		$post_types = array_values( get_post_types( array( 'public' => true ), 'names' ) );
		if ( empty( $post_types ) ) {
			$post_types = array( 'post', 'page' );
		}
		$type_marks = implode( ',', array_fill( 0, count( $post_types ), '%s' ) );
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN ({$type_marks}) AND post_status IN ('publish','private')", $post_types ) );
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		if ( empty( $settings['keep_results'] ) ) {
			$wpdb->query( 'TRUNCATE TABLE ' . Database::table_name() );
		}
		$state = array( 'active' => true, 'cursor' => 0, 'current_post' => 0, 'items' => array(), 'item_cursor' => 0, 'total' => $total, 'done' => 0, 'post_types' => $post_types, 'started' => time() );
		update_option( self::STATE_OPTION, $state, false );
		wp_clear_scheduled_hook( 'urlsniff_process_batch' );
		wp_schedule_single_event( time() + 5, 'urlsniff_process_batch' );
		return $this->get_progress();
	}

	public function process_batch() {
		$state = get_option( self::STATE_OPTION, array() );
		if ( empty( $state['active'] ) ) {
			return;
		}
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		global $wpdb;
		// Keep each cron request bounded even when the user selects a larger batch.
		$batch_size = min( 5, max( 1, absint( $settings['batch_size'] ) ) );
		$settings['timeout'] = min( 8, max( 3, absint( $settings['timeout'] ) ) );
		$post_types = array_map( 'sanitize_key', $state['post_types'] ?? array( 'post', 'page' ) );
		$type_marks = implode( ',', array_fill( 0, count( $post_types ), '%s' ) );
		$requests = 0;
		$work_units = 0;
		while ( $requests < $batch_size && $work_units < ( $batch_size * 25 ) ) {
			if ( empty( $state['current_post'] ) ) {
				$query_args = array_merge( array( absint( $state['cursor'] ) ), $post_types, array( 1 ) );
				$post_id = $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE ID > %d AND post_type IN ({$type_marks}) AND post_status IN ('publish','private') ORDER BY ID ASC LIMIT %d", $query_args ) );
				if ( ! $post_id ) {
					$state['active'] = false;
					$state['finished'] = time();
					break;
				}
				++$work_units;
				$post = get_post( $post_id );
				$state['current_post'] = absint( $post_id );
				$state['items'] = $post ? self::extract_links( $post->post_content ) : array();
				$state['item_cursor'] = 0;
			}
			if ( $state['item_cursor'] >= count( $state['items'] ) ) {
				$state['cursor'] = absint( $state['current_post'] );
				$state['current_post'] = 0;
				$state['items'] = array();
				$state['item_cursor'] = 0;
				++$state['done'];
				continue;
			}
			$item = $state['items'][ $state['item_cursor']++ ];
			++$work_units;
			if ( ( 'image' === $item['type'] && empty( $settings['check_images'] ) ) || ( ! $this->is_internal( $item['url'] ) && empty( $settings['check_external'] ) ) ) {
				continue;
			}
			$result = Url_Checker::check( $item['url'], $settings );
			Database::save_result( $state['current_post'], $item, $result );
			++$requests;
		}
		if ( ! empty( $state['active'] ) ) {
			wp_schedule_single_event( time() + 5, 'urlsniff_process_batch' );
		}
		update_option( self::STATE_OPTION, $state, false );
	}

	public static function extract_links( $content ) {
		$links = array();
		if ( ! class_exists( '\DOMDocument' ) ) {
			return $links;
		}
		$previous = libxml_use_internal_errors( true );
		$dom = new \DOMDocument();
		$dom->loadHTML( '<?xml encoding="utf-8" ?><div>' . $content . '</div>', LIBXML_NONET | LIBXML_HTML_NODEFDTD | LIBXML_HTML_NOIMPLIED );
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );
		foreach ( $dom->getElementsByTagName( '*' ) as $node ) {
			$attribute = 'img' === strtolower( $node->nodeName ) ? 'src' : ( 'a' === strtolower( $node->nodeName ) ? 'href' : '' );
			if ( ! $attribute || ! $node->hasAttribute( $attribute ) ) {
				continue;
			}
			$raw = trim( $node->getAttribute( $attribute ) );
			if ( '' === $raw || 0 === strpos( $raw, '#' ) || 0 === stripos( $raw, 'mailto:' ) || 0 === stripos( $raw, 'tel:' ) || 0 === stripos( $raw, 'javascript:' ) || 0 === stripos( $raw, 'data:' ) ) {
				continue;
			}
			$url = self::absolute_url( $raw );
			if ( ! $url ) {
				continue;
			}
			$type = 'img' === strtolower( $node->nodeName ) ? 'image' : 'link';
			$key  = $type . '|' . $url;
			$links[ $key ] = array(
				'url'      => $url,
				'text'     => 'image' === $type ? sanitize_text_field( $node->getAttribute( 'alt' ) ) : sanitize_text_field( trim( $node->textContent ) ),
				'type'     => $type,
				'nofollow' => $node->hasAttribute( 'rel' ) && false !== stripos( $node->getAttribute( 'rel' ), 'nofollow' ),
			);
		}
		return array_values( $links );
	}

	public static function absolute_url( $url ) {
		if ( 0 === strpos( $url, '//' ) ) {
			$url = ( is_ssl() ? 'https:' : 'http:' ) . $url;
		} elseif ( ! preg_match( '#^https?://#i', $url ) ) {
			$url = home_url( '/' . ltrim( $url, '/' ) );
		}
		return esc_url_raw( $url, array( 'http', 'https' ) );
	}

	private function is_internal( $url ) {
		$home = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$host = wp_parse_url( $url, PHP_URL_HOST );
		return $home && $host && strtolower( $home ) === strtolower( $host );
	}

	public function recheck( $row ) {
		$settings = wp_parse_args( get_option( 'urlsniff_settings', array() ), Database::default_settings() );
		$result = Url_Checker::check( $row->url, $settings );
		Database::save_result( $row->post_id, array( 'url' => $row->url, 'text' => $row->link_text, 'type' => $row->link_type ), $result );
		return $result;
	}

	public function get_progress() {
		$state = get_option( self::STATE_OPTION, array() );
		return array( 'active' => ! empty( $state['active'] ), 'total' => absint( $state['total'] ?? 0 ), 'done' => absint( $state['done'] ?? 0 ), 'percent' => empty( $state['total'] ) ? 0 : min( 100, (int) floor( 100 * $state['done'] / $state['total'] ) ) );
	}
}
