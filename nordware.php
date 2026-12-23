<?php
/**
 * Plugin Name:       Nordware
 * Plugin URI:        https://nordwright.com/plugins
 * Description:       Zero-bloat WordPress security suite by Nordwright: stealth login URL, hardened HTTP security headers, core attack surface reduction, login rate limiting, and live security auditing.
 * Version:           1.0.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Nordwright
 * Author URI:        https://nordwright.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       nordware
 * Domain Path:       /languages
 *
 * @package Nordwright\Nordware
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'NORDWARE_VERSION', '1.0.0' );
define( 'NORDWARE_FILE', __FILE__ );
define( 'NORDWARE_DIR', plugin_dir_path( __FILE__ ) );
define( 'NORDWARE_URL', plugin_dir_url( __FILE__ ) );
define( 'NORDWARE_OPTION_KEY', 'nordware_settings' );

require_once NORDWARE_DIR . 'includes/class-autoloader.php';

\Nordwright\Nordware\Autoloader::register();

register_activation_hook(
	__FILE__,
	static function ( bool $network_wide = false ) {
		$seed_site = static function () {
			if ( false === get_option( NORDWARE_OPTION_KEY, false ) ) {
				add_option( NORDWARE_OPTION_KEY, \Nordwright\Nordware\Settings::defaults(), '', true );
			}
		};

		if ( is_multisite() && $network_wide ) {
			$site_ids = get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			);
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				$seed_site();
				restore_current_blog();
			}
			return;
		}

		$seed_site();
	}
);

register_deactivation_hook(
	__FILE__,
	static function () {
		// Intentionally preserve settings on deactivation; uninstall.php handles full removal.
		// Flush rewrite rules so no stale routes remain cached.
		flush_rewrite_rules();
	}
);

add_filter(
	'plugin_action_links_' . plugin_basename( __FILE__ ),
	static function ( array $links ): array {
		$settings_url = admin_url( 'options-general.php?page=nordware' );
		$settings_link = sprintf(
			'<a href="%s">%s</a>',
			esc_url( $settings_url ),
			esc_html__( 'Settings', 'nordware' )
		);
		array_unshift( $links, $settings_link );
		return $links;
	}
);

\Nordwright\Nordware\Plugin::instance()->init();
