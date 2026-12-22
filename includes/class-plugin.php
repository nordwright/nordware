<?php
/**
 * Core plugin orchestrator for Nordware.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware;

use Nordwright\Nordware\Admin\Admin_Page;
use Nordwright\Nordware\Audit\Security_Audit;
use Nordwright\Nordware\Modules\Hardening;
use Nordwright\Nordware\Modules\Login_Limiter;
use Nordwright\Nordware\Modules\Security_Headers;
use Nordwright\Nordware\Modules\Stealth_Login;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var self|null
	 */
	private static ?self $instance = null;

	/**
	 * Whether init() has already executed.
	 *
	 * @var bool
	 */
	private bool $initialized = false;

	/**
	 * Get singleton instance.
	 *
	 * @return self
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Boot all plugin modules and hooks.
	 */
	public function init(): void {
		if ( $this->initialized ) {
			return;
		}
		$this->initialized = true;

		add_action( 'init', array( $this, 'load_textdomain' ) );

		$stealth = new Stealth_Login();
		$stealth->register();

		$headers = new Security_Headers();
		$headers->register();

		$hardening = new Hardening();
		$hardening->register();

		$limiter = new Login_Limiter();
		$limiter->register();

		$audit = new Security_Audit();
		$audit->register();

		if ( is_admin() ) {
			$admin_page = new Admin_Page( $headers, $audit );
			$admin_page->register();
		}
	}

	/**
	 * Load plugin translation files.
	 */
	public function load_textdomain(): void {
		load_plugin_textdomain(
			'nordware',
			false,
			dirname( plugin_basename( NORDWARE_FILE ) ) . '/languages'
		);
	}
}
