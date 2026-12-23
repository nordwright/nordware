<?php
/**
 * Settings schema, validation, and storage for Nordware.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Settings {

	/**
	 * Slugs that must never be used as the custom Stealth Login URL.
	 *
	 * @var string[]
	 */
	private const RESERVED_SLUGS = array(
		'wp-admin',
		'wp-login',
		'wp-login.php',
		'wp-register',
		'wp-register.php',
		'wp-content',
		'wp-includes',
		'wp-json',
		'wp-cron',
		'admin',
		'login',
		'dashboard',
		'feed',
		'rss',
		'rss2',
		'atom',
		'xmlrpc',
		'xmlrpc.php',
		'register',
		'logout',
		'lostpassword',
		'sitemap',
		'robots',
		'favicon',
	);

	/**
	 * Allowed values for X-Frame-Options.
	 *
	 * @var string[]
	 */
	public const X_FRAME_OPTIONS = array( 'off', 'SAMEORIGIN', 'DENY' );

	/**
	 * Allowed values for Referrer-Policy.
	 *
	 * @var string[]
	 */
	public const REFERRER_POLICIES = array(
		'strict-origin-when-cross-origin',
		'strict-origin',
		'same-origin',
		'no-referrer-when-downgrade',
		'no-referrer',
	);

	/**
	 * Allowed values for CSP mode.
	 *
	 * @var string[]
	 */
	public const CSP_MODES = array( 'off', 'report-only', 'enforce' );

	/**
	 * Allowed values for CSP preset.
	 *
	 * @var string[]
	 */
	public const CSP_PRESETS = array( 'balanced', 'strict', 'custom' );

	/**
	 * Return default plugin settings.
	 *
	 * Stealth Login starts disabled so activation can never lock out an administrator.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults(): array {
		return array(
			// Stealth Login.
			'stealth_enabled'           => false,
			'stealth_slug'              => 'nord-access',

			// Security Headers.
			'headers_enabled'           => true,
			'header_hsts'               => false,
			'header_hsts_subdomains'    => false,
			'header_x_frame'            => 'SAMEORIGIN',
			'header_nosniff'            => true,
			'header_referrer'           => 'strict-origin-when-cross-origin',
			'header_permissions'        => true,
			'header_coop'               => true,
			'csp_mode'                  => 'off',
			'csp_preset'                => 'balanced',
			'csp_custom'                => '',

			// Core Hardening.
			'disable_xmlrpc'            => true,
			'block_user_enumeration'    => true,
			'hide_wp_version'           => true,
			'disable_file_editor'       => true,
			'disable_rest_users'        => true,

			// Login Rate Limiter.
			'rate_limit_enabled'        => true,
			'rate_limit_max_attempts'   => 5,
			'rate_limit_window_minutes' => 15,
		);
	}

	/**
	 * Get all settings merged with defaults.
	 *
	 * @return array<string, mixed>
	 */
	public static function get_all(): array {
		$stored = get_option( NORDWARE_OPTION_KEY, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		return wp_parse_args( $stored, self::defaults() );
	}

	/**
	 * Get a single setting value.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback value if key is missing.
	 * @return mixed
	 */
	public static function get( string $key, mixed $default = null ): mixed {
		$all = self::get_all();
		if ( array_key_exists( $key, $all ) ) {
			return $all[ $key ];
		}
		return $default;
	}

	/**
	 * Sanitize and persist settings.
	 *
	 * @param array<string, mixed> $input Raw input values.
	 * @return array{settings: array<string, mixed>, notices: array<int, array{type: string, message: string}>}
	 */
	public static function update( array $input ): array {
		$result = self::sanitize( $input );
		update_option( NORDWARE_OPTION_KEY, $result['settings'], true );
		return $result;
	}

	/**
	 * Return the recommended hardening preset while preserving current Stealth Login state.
	 *
	 * @return array<string, mixed>
	 */
	public static function recommended_preset(): array {
		$current = self::get_all();

		return array(
			'stealth_enabled'           => (bool) $current['stealth_enabled'],
			'stealth_slug'              => (string) $current['stealth_slug'],
			'headers_enabled'           => true,
			'header_hsts'               => (bool) $current['header_hsts'],
			'header_hsts_subdomains'    => (bool) $current['header_hsts_subdomains'],
			'header_x_frame'            => 'SAMEORIGIN',
			'header_nosniff'            => true,
			'header_referrer'           => 'strict-origin-when-cross-origin',
			'header_permissions'        => true,
			'header_coop'               => true,
			'csp_mode'                  => (string) ( 'off' === $current['csp_mode'] ? 'report-only' : $current['csp_mode'] ),
			'csp_preset'                => (string) $current['csp_preset'],
			'csp_custom'                => (string) $current['csp_custom'],
			'disable_xmlrpc'            => true,
			'block_user_enumeration'    => true,
			'hide_wp_version'           => true,
			'disable_file_editor'       => true,
			'disable_rest_users'        => true,
			'rate_limit_enabled'        => true,
			'rate_limit_max_attempts'   => 5,
			'rate_limit_window_minutes' => 15,
		);
	}

	/**
	 * Check whether a slug is reserved or collides with an existing page.
	 *
	 * @param string $slug Candidate slug.
	 * @return bool
	 */
	public static function is_reserved_slug( string $slug ): bool {
		if ( in_array( $slug, self::RESERVED_SLUGS, true ) ) {
			return true;
		}

		if ( function_exists( 'get_page_by_path' ) ) {
			$existing = get_page_by_path( $slug, OBJECT, array( 'page', 'post' ) );
			if ( null !== $existing ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Validate and sanitize raw settings input.
	 *
	 * @param array<string, mixed> $raw Raw input.
	 * @return array{settings: array<string, mixed>, notices: array<int, array{type: string, message: string}>}
	 */
	public static function sanitize( array $raw ): array {
		$defaults = self::defaults();
		$current  = self::get_all();
		$notices  = array();

		// Validate Stealth Login slug.
		$raw_slug   = isset( $raw['stealth_slug'] ) ? (string) $raw['stealth_slug'] : (string) $current['stealth_slug'];
		$clean_slug = strtolower( trim( $raw_slug, " \t\n\r\0\x0B/" ) );
		$clean_slug = preg_replace( '/[^a-z0-9-]/', '', $clean_slug ) ?? '';
		$clean_slug = trim( preg_replace( '/-+/', '-', $clean_slug ) ?? '', '-' );

		$stealth_enabled = ! empty( $raw['stealth_enabled'] );

		if ( strlen( $clean_slug ) < 3 || strlen( $clean_slug ) > 48 ) {
			$notices[]  = array(
				'type'    => 'warning',
				'message' => __( 'Stealth Login slug must be between 3 and 48 lowercase letters, numbers, or hyphens. Keeping the previous slug.', 'nordware' ),
			);
			$clean_slug = (string) $current['stealth_slug'];
		} elseif ( self::is_reserved_slug( $clean_slug ) ) {
			$notices[]  = array(
				'type'    => 'warning',
				'message' => sprintf(
					/* translators: %s: rejected login slug */
					__( 'The slug "%s" is reserved or matches an existing page/post. Keeping the previous slug.', 'nordware' ),
					$clean_slug
				),
			);
			$clean_slug = (string) $current['stealth_slug'];
		}

		// Enum checks for headers and CSP.
		$x_frame = isset( $raw['header_x_frame'] ) ? (string) $raw['header_x_frame'] : (string) $defaults['header_x_frame'];
		if ( ! in_array( $x_frame, self::X_FRAME_OPTIONS, true ) ) {
			$x_frame = (string) $defaults['header_x_frame'];
		}

		$referrer = isset( $raw['header_referrer'] ) ? (string) $raw['header_referrer'] : (string) $defaults['header_referrer'];
		if ( ! in_array( $referrer, self::REFERRER_POLICIES, true ) ) {
			$referrer = (string) $defaults['header_referrer'];
		}

		$csp_mode = isset( $raw['csp_mode'] ) ? (string) $raw['csp_mode'] : (string) $defaults['csp_mode'];
		if ( ! in_array( $csp_mode, self::CSP_MODES, true ) ) {
			$csp_mode = (string) $defaults['csp_mode'];
		}

		$csp_preset = isset( $raw['csp_preset'] ) ? (string) $raw['csp_preset'] : (string) $defaults['csp_preset'];
		if ( ! in_array( $csp_preset, self::CSP_PRESETS, true ) ) {
			$csp_preset = (string) $defaults['csp_preset'];
		}

		// Strip CR/LF and control characters to prevent HTTP header injection.
		$csp_custom = isset( $raw['csp_custom'] ) ? (string) $raw['csp_custom'] : '';
		$csp_custom = preg_replace( '/[\r\n\0-\x1F\x7F]+/', ' ', $csp_custom ) ?? '';
		$csp_custom = trim( $csp_custom );

		if ( strlen( $csp_custom ) > 2000 ) {
			$csp_custom = substr( $csp_custom, 0, 2000 );
		}

		// Numeric bounds for Login Rate Limiter.
		$max_attempts   = isset( $raw['rate_limit_max_attempts'] ) ? absint( $raw['rate_limit_max_attempts'] ) : (int) $defaults['rate_limit_max_attempts'];
		$window_minutes = isset( $raw['rate_limit_window_minutes'] ) ? absint( $raw['rate_limit_window_minutes'] ) : (int) $defaults['rate_limit_window_minutes'];

		$max_attempts   = max( 3, min( 20, $max_attempts ) );
		$window_minutes = max( 5, min( 120, $window_minutes ) );

		$settings = array(
			'stealth_enabled'           => $stealth_enabled,
			'stealth_slug'              => $clean_slug,

			'headers_enabled'           => ! empty( $raw['headers_enabled'] ),
			'header_hsts'               => ! empty( $raw['header_hsts'] ),
			'header_hsts_subdomains'    => ! empty( $raw['header_hsts_subdomains'] ),
			'header_x_frame'            => $x_frame,
			'header_nosniff'            => ! empty( $raw['header_nosniff'] ),
			'header_referrer'           => $referrer,
			'header_permissions'        => ! empty( $raw['header_permissions'] ),
			'header_coop'               => ! empty( $raw['header_coop'] ),
			'csp_mode'                  => $csp_mode,
			'csp_preset'                => $csp_preset,
			'csp_custom'                => $csp_custom,

			'disable_xmlrpc'            => ! empty( $raw['disable_xmlrpc'] ),
			'block_user_enumeration'    => ! empty( $raw['block_user_enumeration'] ),
			'hide_wp_version'           => ! empty( $raw['hide_wp_version'] ),
			'disable_file_editor'       => ! empty( $raw['disable_file_editor'] ),
			'disable_rest_users'        => ! empty( $raw['disable_rest_users'] ),

			'rate_limit_enabled'        => ! empty( $raw['rate_limit_enabled'] ),
			'rate_limit_max_attempts'   => $max_attempts,
			'rate_limit_window_minutes' => $window_minutes,
		);

		return array(
			'settings' => $settings,
			'notices'  => $notices,
		);
	}
}
