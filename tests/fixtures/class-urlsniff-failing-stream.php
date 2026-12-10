<?php
/**
 * In-memory stream wrapper whose writes can be made to fail, for the CSV export tests.
 *
 * @package UrlSniff
 */

// phpcs:disable WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- PHP stream wrapper method names are dictated by PHP.
// phpcs:disable Squiz.Commenting.FunctionComment.Missing -- Stream wrapper callbacks are documented by PHP.

/**
 * A writable stream registered as urlsniffbad://. It can fail every write after a number of bytes, or accept writes
 * without storing them, so a test can simulate full disks and broken storage.
 */
class UrlSniff_Failing_Stream {
	/**
	 * Stream context (set by PHP).
	 *
	 * @var resource|null
	 */
	public $context;

	/**
	 * Bytes after which every write fails, or -1 for never.
	 *
	 * @var int
	 */
	public static $fail_after = -1;

	/**
	 * Whether writes report success without storing anything.
	 *
	 * @var bool
	 */
	public static $swallow = false;

	/**
	 * Stored data.
	 *
	 * @var string
	 */
	private $data = '';

	/**
	 * Read position.
	 *
	 * @var int
	 */
	private $position = 0;

	/**
	 * Register the wrapper and reset its behaviour.
	 *
	 * @return void
	 */
	public static function register() {
		if ( ! in_array( 'urlsniffbad', stream_get_wrappers(), true ) ) {
			stream_wrapper_register( 'urlsniffbad', __CLASS__ );
		}
		self::$fail_after = -1;
		self::$swallow    = false;
	}

	/**
	 * Remove the wrapper.
	 *
	 * @return void
	 */
	public static function unregister() {
		if ( in_array( 'urlsniffbad', stream_get_wrappers(), true ) ) {
			stream_wrapper_unregister( 'urlsniffbad' );
		}
	}

	public function stream_open() {
		return true;
	}

	public function stream_write( $data ) {
		if ( self::$swallow ) {
			return strlen( $data );
		}
		if ( self::$fail_after >= 0 && strlen( $this->data ) >= self::$fail_after ) {
			return false;
		}
		$this->data .= $data;
		return strlen( $data );
	}

	public function stream_read( $count ) {
		$chunk           = substr( $this->data, $this->position, $count );
		$this->position += strlen( $chunk );
		return $chunk;
	}

	public function stream_eof() {
		return $this->position >= strlen( $this->data );
	}

	public function stream_tell() {
		return $this->position;
	}

	public function stream_seek( $offset, $whence ) {
		if ( SEEK_SET === $whence ) {
			$this->position = $offset;
			return true;
		}
		return false;
	}

	public function stream_flush() {
		return true;
	}

	public function stream_stat() {
		return array( 'size' => strlen( $this->data ) );
	}
}
