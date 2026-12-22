<?php
/**
 * Uninstall handler for Nordware.
 *
 * Removes all plugin options and rate-limiter transients cleanly.
 *
 * @package Nordwright\Nordware
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'nordware_settings' );

if ( is_multisite() ) {
	delete_site_option( 'nordware_settings' );
}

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
