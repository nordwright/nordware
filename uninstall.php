<?php
/**
 * Uninstall handler for Nordware.
 *
 * Removes all plugin options and rate-limiter transients cleanly across
 * single-site and Multisite installations.
 *
 * @package Nordwright\Nordware
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$nordware_cleanup_site = static function () {
	delete_option( 'nordware_settings' );

	global $wpdb;
	if ( isset( $wpdb ) ) {
		$transient_like = $wpdb->esc_like( '_transient_nordware_rl_' ) . '%';
		$timeout_like   = $wpdb->esc_like( '_transient_timeout_nordware_rl_' ) . '%';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				$transient_like,
				$timeout_like
			)
		);
	}
};

if ( is_multisite() ) {
	$nordware_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $nordware_site_ids as $nordware_site_id ) {
		switch_to_blog( (int) $nordware_site_id );
		$nordware_cleanup_site();
		restore_current_blog();
	}
	delete_site_option( 'nordware_settings' );
} else {
	$nordware_cleanup_site();
}
