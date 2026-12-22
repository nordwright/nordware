<?php
/**
 * PSR-4 style autoloader using WordPress class filename conventions.
 *
 * Maps Nordwright\Nordware\Modules\Stealth_Login to
 * includes/modules/class-stealth-login.php.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Autoloader {

	/**
	 * Namespace prefix handled by this autoloader.
	 */
	private const PREFIX = 'Nordwright\\Nordware\\';

	/**
	 * Register the autoloader callback.
	 */
	public static function register(): void {
		spl_autoload_register( array( __CLASS__, 'load' ) );
	}

	/**
	 * Load a class file if it belongs to Nordwright\Nordware.
	 *
	 * @param string $class_name Fully qualified class name.
	 */
	public static function load( string $class_name ): void {
		if ( 0 !== strpos( $class_name, self::PREFIX ) ) {
			return;
		}

		$relative = substr( $class_name, strlen( self::PREFIX ) );
		$parts    = explode( '\\', $relative );
		$class    = array_pop( $parts );

		$subdir = '';
		if ( ! empty( $parts ) ) {
			$subdir = strtolower( implode( '/', $parts ) ) . '/';
		}

		$filename = 'class-' . strtolower( str_replace( '_', '-', $class ) ) . '.php';
		$path     = NORDWARE_DIR . 'includes/' . $subdir . $filename;

		if ( is_readable( $path ) ) {
			require_once $path;
		}
	}
}
