<?php
/**
 * Hardened HTTP Security Headers module.
 *
 * Emits configured security headers safely via send_headers, keeping HSTS
 * strictly HTTPS-only and CSP scoped to front-end responses so wp-admin never breaks.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Modules;

use Nordwright\Nordware\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Security_Headers {

	/**
	 * Built-in Content Security Policy presets.
	 *
	 * @var array<string, string>
	 */
	private const CSP_PRESET_VALUES = array(
		'balanced' => "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: blob: https:; font-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
		'strict'   => "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'",
	);

	/**
	 * Register module hooks.
	 */
	public function register(): void {
		if ( ! Settings::get( 'headers_enabled', true ) ) {
			return;
		}

		add_action( 'send_headers', array( $this, 'emit_headers' ), 10 );
	}

	/**
	 * Detect whether the site is running inside WordPress Playground's hosted preview sandbox.
	 *
	 * Playground frames wpsandbox.wordpress.net inside playground.wordpress.net (cross-origin),
	 * so strict SAMEORIGIN framing headers would block browsing the front-end preview.
	 *
	 * @return bool
	 */
	public static function is_playground_sandbox(): bool {
		$raw_host = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) : '';
		$host     = preg_replace( '/:\d+$/', '', $raw_host ) ?? $raw_host;
		$uri      = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

		$home      = function_exists( 'home_url' ) ? home_url() : '';
		$home_host = '' !== $home ? strtolower( (string) wp_parse_url( $home, PHP_URL_HOST ) ) : '';

		$is_sandbox_host = static function ( string $candidate ): bool {
			return 'wpsandbox.wordpress.net' === $candidate
				|| 'playground.wordpress.net' === $candidate
				|| str_ends_with( $candidate, '.wordpress.net' );
		};

		$is_sandbox = $is_sandbox_host( $host )
			|| $is_sandbox_host( $home_host )
			|| false !== strpos( $uri, '/scope:' )
			|| false !== strpos( $home, '/scope:' );

		/**
		 * Filter whether Nordware treats the current host as a WordPress Playground sandbox.
		 *
		 * @param bool $is_sandbox Detected sandbox state.
		 */
		return (bool) apply_filters( 'nordware_is_playground_sandbox', $is_sandbox );
	}

	/**
	 * Send active HTTP security headers on the current response.
	 */
	public function emit_headers(): void {
		if ( headers_sent() ) {
			return;
		}

		$settings = Settings::get_all();
		$headers  = $this->build_headers( $settings, is_admin(), is_ssl(), self::is_playground_sandbox() );

		$existing = array();
		if ( function_exists( 'headers_list' ) ) {
			foreach ( headers_list() as $sent ) {
				$pos = strpos( $sent, ':' );
				if ( false !== $pos ) {
					$existing[ strtolower( trim( substr( $sent, 0, $pos ) ) ) ] = true;
				}
			}
		}

		foreach ( $headers as $name => $value ) {
			if ( isset( $existing[ strtolower( $name ) ] ) ) {
				continue;
			}
			header( $name . ': ' . $value );
		}
	}

	/**
	 * Build an associative map of header names to values for the given settings.
	 *
	 * @param array<string, mixed> $settings   Plugin settings.
	 * @param bool                 $is_admin   Whether the response is in wp-admin.
	 * @param bool                 $is_ssl     Whether the request is served over HTTPS.
	 * @param bool|null            $is_sandbox Optional Playground sandbox override.
	 * @return array<string, string>
	 */
	public function build_headers( array $settings, bool $is_admin = false, bool $is_ssl = false, ?bool $is_sandbox = null ): array {
		if ( empty( $settings['headers_enabled'] ) ) {
			return array();
		}

		$is_sandbox = $is_sandbox ?? self::is_playground_sandbox();
		$headers    = array();

		// HSTS must only be sent over HTTPS and outside Playground's temporary preview domain.
		// includeSubDomains is strictly opt-in so unencrypted subdomains are never locked out.
		if ( ! empty( $settings['header_hsts'] ) && $is_ssl && ! $is_sandbox ) {
			$hsts_value = 'max-age=31536000';
			if ( ! empty( $settings['header_hsts_subdomains'] ) ) {
				$hsts_value .= '; includeSubDomains';
			}
			$headers['Strict-Transport-Security'] = $hsts_value;
		}

		$x_frame = isset( $settings['header_x_frame'] ) ? (string) $settings['header_x_frame'] : 'SAMEORIGIN';
		if ( ! $is_sandbox && in_array( $x_frame, array( 'SAMEORIGIN', 'DENY' ), true ) ) {
			$headers['X-Frame-Options'] = $x_frame;
		}

		if ( ! empty( $settings['header_nosniff'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}

		$referrer = isset( $settings['header_referrer'] ) ? (string) $settings['header_referrer'] : 'strict-origin-when-cross-origin';
		if ( in_array( $referrer, Settings::REFERRER_POLICIES, true ) ) {
			$headers['Referrer-Policy'] = $referrer;
		}

		if ( ! empty( $settings['header_permissions'] ) ) {
			$headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()';
		}

		if ( ! empty( $settings['header_coop'] ) && ! $is_sandbox ) {
			$headers['Cross-Origin-Opener-Policy'] = 'same-origin-allow-popups';
		}

		// CSP is applied strictly to front-end responses so wp-admin editors remain unaffected.
		$csp_mode = isset( $settings['csp_mode'] ) ? (string) $settings['csp_mode'] : 'off';
		if ( ! $is_admin && 'off' !== $csp_mode ) {
			$policy = $this->resolve_csp_policy( $settings );
			if ( '' !== $policy ) {
				if ( $is_sandbox ) {
					$policy = preg_replace(
						'/frame-ancestors\s+[^;]+/i',
						"frame-ancestors 'self' https://playground.wordpress.net https://*.wordpress.net",
						$policy
					) ?? $policy;
				}
				$header_name             = 'enforce' === $csp_mode
					? 'Content-Security-Policy'
					: 'Content-Security-Policy-Report-Only';
				$headers[ $header_name ] = $policy;
			}
		}

		return $headers;
	}

	/**
	 * Resolve the active CSP directive string based on preset or custom input.
	 *
	 * @param array<string, mixed> $settings Plugin settings.
	 * @return string
	 */
	public function resolve_csp_policy( array $settings ): string {
		$preset = isset( $settings['csp_preset'] ) ? (string) $settings['csp_preset'] : 'balanced';

		if ( 'custom' === $preset ) {
			$custom = isset( $settings['csp_custom'] ) ? (string) $settings['csp_custom'] : '';
			$custom = preg_replace( '/[\r\n\0-\x1F\x7F]+/', ' ', $custom ) ?? '';
			return trim( $custom );
		}

		return self::CSP_PRESET_VALUES[ $preset ] ?? self::CSP_PRESET_VALUES['balanced'];
	}

	/**
	 * Return front-end headers preview for the wp-admin live preview panel.
	 *
	 * @return array<string, string>
	 */
	public function get_active_headers_preview(): array {
		return $this->build_headers( Settings::get_all(), false, is_ssl(), self::is_playground_sandbox() );
	}

	/**
	 * Return preset map for client-side live preview rendering.
	 *
	 * @return array<string, string>
	 */
	public static function get_presets(): array {
		return self::CSP_PRESET_VALUES;
	}
}
