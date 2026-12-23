<?php
/**
 * Privacy-first transient-backed login rate limiter.
 *
 * Uses dual salted HMAC-SHA256 buckets (Account+IP and broad IP) so raw IP
 * addresses are never written to the database and shared NAT networks are not
 * locked out by a single user's typos. Runs at authenticate priority 5 to reject
 * blocked requests before WordPress executes bcrypt password hashing.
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
	 * Tracks whether the current request was already rejected by check_limit().
	 *
	 * @var bool
	 */
	private bool $blocked_current_request = false;

	/**
	 * Register login throttling hooks.
	 */
	public function register(): void {
		if ( ! Settings::get( 'rate_limit_enabled', true ) ) {
			return;
		}

		// Priority 5 executes before wp_authenticate_username_password / email_password (priority 20).
		add_filter( 'authenticate', array( $this, 'check_limit' ), 5, 3 );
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

		$max    = (int) Settings::get( 'rate_limit_max_attempts', 5 );
		$ip_max = $max * 3;
		$window = (int) Settings::get( 'rate_limit_window_minutes', 15 );
		$now    = time();

		$ip_remaining   = $this->get_lockout_remaining_minutes( $this->get_ip_transient_key(), $ip_max, $window, $now );
		$user_remaining = '' !== trim( $username )
			? $this->get_lockout_remaining_minutes( $this->get_user_transient_key( $username ), $max, $window, $now )
			: 0;

		$remaining = max( $ip_remaining, $user_remaining );
		if ( $remaining > 0 ) {
			$this->blocked_current_request = true;

			// Prevent WordPress core from running expensive password hashing or overriding this error.
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );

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
	 * Increment failed attempt counters for the current caller.
	 *
	 * @param string $username Failed username (hashed with IP for privacy).
	 */
	public function record_failure( string $username ): void {
		if ( $this->blocked_current_request ) {
			return;
		}

		$window = (int) Settings::get( 'rate_limit_window_minutes', 15 );
		$now    = time();

		if ( '' !== trim( $username ) ) {
			$this->increment_bucket( $this->get_user_transient_key( $username ), $window, $now );
		}

		$this->increment_bucket( $this->get_ip_transient_key(), $window, $now );
	}

	/**
	 * Reset the Account+IP failed login counter on successful authentication.
	 *
	 * @param string   $user_login Authenticated username.
	 * @param \WP_User $user       Authenticated user object.
	 */
	public function clear_attempts( string $user_login, mixed $user ): void {
		unset( $user );
		delete_transient( $this->get_user_transient_key( $user_login ) );
	}

	/**
	 * Check remaining lockout minutes for a bucket, or 0 if not locked out.
	 *
	 * @param string $key    Transient key.
	 * @param int    $max    Maximum allowed failures in the window.
	 * @param int    $window Window length in minutes.
	 * @param int    $now    Current Unix timestamp.
	 * @return int
	 */
	private function get_lockout_remaining_minutes( string $key, int $max, int $window, int $now ): int {
		$record = get_transient( $key );
		if ( ! is_array( $record ) || ! isset( $record['count'] ) || (int) $record['count'] < $max ) {
			return 0;
		}

		$expires_at = isset( $record['expires_at'] ) ? (int) $record['expires_at'] : ( $now + ( $window * MINUTE_IN_SECONDS ) );
		if ( $expires_at <= $now ) {
			return 0;
		}

		return max( 1, (int) ceil( ( $expires_at - $now ) / MINUTE_IN_SECONDS ) );
	}

	/**
	 * Increment a rate-limit transient bucket.
	 *
	 * @param string $key    Transient key.
	 * @param int    $window Window length in minutes.
	 * @param int    $now    Current Unix timestamp.
	 */
	private function increment_bucket( string $key, int $window, int $now ): void {
		$ttl    = $window * MINUTE_IN_SECONDS;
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
	 * Return the resolved client IP address (REMOTE_ADDR by default).
	 *
	 * @return string
	 */
	private function get_client_ip(): string {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';

		/**
		 * Filter the client IP address used by Nordware's login rate limiter.
		 * Useful behind a trusted reverse proxy or load balancer (e.g. Cloudflare).
		 *
		 * @param string $ip Default REMOTE_ADDR value.
		 */
		return (string) apply_filters( 'nordware_client_ip', $ip );
	}

	/**
	 * Compute privacy-preserving transient key for the broad IP bucket.
	 *
	 * @return string
	 */
	private function get_ip_transient_key(): string {
		$hash = hash_hmac( 'sha256', $this->get_client_ip(), wp_salt( 'auth' ) );
		return 'nordware_rl_i_' . substr( $hash, 0, 24 );
	}

	/**
	 * Compute privacy-preserving transient key for the Account+IP bucket.
	 *
	 * @param string $username Submitted username or email.
	 * @return string
	 */
	private function get_user_transient_key( string $username ): string {
		$normalized = strtolower( trim( $username ) );
		$hash       = hash_hmac( 'sha256', $this->get_client_ip() . '|' . $normalized, wp_salt( 'auth' ) );
		return 'nordware_rl_u_' . substr( $hash, 0, 24 );
	}
}
