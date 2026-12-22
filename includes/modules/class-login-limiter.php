<?php
/**
 * Privacy-first transient-backed login rate limiter.
 *
 * Uses salted HMAC-SHA256 keys so raw IP addresses are never written to the database.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Modules;

use Nordwright\Nordware\Settings;
use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Login_Limiter {

	/**
	 * Register login throttling hooks.
	 */
	public function register(): void {
		if ( ! Settings::get( 'rate_limit_enabled', true ) ) {
			return;
		}

		add_filter( 'authenticate', array( $this, 'check_limit' ), 30, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failure' ), 10, 1 );
		add_action( 'wp_login', array( $this, 'clear_attempts' ), 10, 2 );
	}

	/**
	 * Reject login attempts while the caller is temporarily locked out.
	 *
	 * @param \WP_User|WP_Error|null $user     Authenticated user or error.
	 * @param string                 $username Submitted username.
	 * @param string                 $password Submitted password.
	 * @return \WP_User|WP_Error|null
	 */
	public function check_limit( mixed $user, string $username, string $password ): mixed {
		if ( '' === $username && '' === $password ) {
			return $user;
		}

		$key     = $this->get_transient_key();
		$record  = get_transient( $key );
		$max     = (int) Settings::get( 'rate_limit_max_attempts', 5 );
		$window  = (int) Settings::get( 'rate_limit_window_minutes', 15 );

		if ( is_array( $record ) && isset( $record['count'] ) && (int) $record['count'] >= $max ) {
			$expires_at = isset( $record['expires_at'] ) ? (int) $record['expires_at'] : ( time() + ( $window * MINUTE_IN_SECONDS ) );
			$remaining  = max( 1, (int) ceil( ( $expires_at - time() ) / MINUTE_IN_SECONDS ) );

			return new WP_Error(
				'nordware_rate_limited',
				sprintf(
					/* translators: %d: minutes remaining before retry */
					_n(
						'Too many failed login attempts. Please try again in %d minute.',
						'Too many failed login attempts. Please try again in %d minutes.',
						$remaining,
						'nordware'
					),
					$remaining
				)
			);
		}

		return $user;
	}

	/**
	 * Increment failed attempt counter for the current caller.
	 *
	 * @param string $username Failed username (unused for privacy).
	 */
	public function record_failure( string $username ): void {
		unset( $username );

		$key    = $this->get_transient_key();
		$window = (int) Settings::get( 'rate_limit_window_minutes', 15 );
		$ttl    = $window * MINUTE_IN_SECONDS;
		$now    = time();

		$record = get_transient( $key );
		if ( is_array( $record ) && isset( $record['count'], $record['expires_at'] ) && (int) $record['expires_at'] > $now ) {
			$count      = (int) $record['count'] + 1;
			$expires_at = (int) $record['expires_at'];
			$ttl        = max( 60, $expires_at - $now );
		} else {
			$count      = 1;
			$expires_at = $now + $ttl;
		}

		set_transient(
			$key,
			array(
				'count'      => $count,
				'expires_at' => $expires_at,
			),
			$ttl
		);
	}

	/**
	 * Reset failed login counter on successful authentication.
	 *
	 * @param string   $user_login Authenticated username.
	 * @param \WP_User $user       Authenticated user object.
	 */
	public function clear_attempts( string $user_login, mixed $user ): void {
		unset( $user_login, $user );
		delete_transient( $this->get_transient_key() );
	}

	/**
	 * Compute privacy-preserving transient key from the client IP.
	 *
	 * @return string
	 */
	private function get_transient_key(): string {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';

		/**
		 * Filter the client IP address used by Nordware's login rate limiter.
		 * Useful behind a trusted reverse proxy or load balancer.
		 *
		 * @param string $ip Default REMOTE_ADDR value.
		 */
		$ip = (string) apply_filters( 'nordware_client_ip', $ip );

		$hash = hash_hmac( 'sha256', $ip, wp_salt( 'auth' ) );
		return 'nordware_rl_' . substr( $hash, 0, 24 );
	}
}
