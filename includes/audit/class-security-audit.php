<?php
/**
 * Live security posture scoring engine and WordPress Site Health integration.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Audit;

use Nordwright\Nordware\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Security_Audit {

	/**
	 * Register native WordPress Site Health integration.
	 */
	public function register(): void {
		add_filter( 'site_status_tests', array( $this, 'register_site_health_test' ) );
	}

	/**
	 * Evaluate all 10 security posture checks and return total score + details.
	 *
	 * @return array{score: int, status: string, status_label: string, passed: int, total: int, checks: array<int, array<string, mixed>>}
	 */
	public function evaluate(): array {
		$settings = Settings::get_all();

		$https_ok          = is_ssl();
		$headers_ok        = ! empty( $settings['headers_enabled'] );
		$stealth_ok        = ! empty( $settings['stealth_enabled'] ) && ! ( defined( 'NORDWARE_DISABLE_STEALTH' ) && NORDWARE_DISABLE_STEALTH );
		$xmlrpc_ok         = ! empty( $settings['disable_xmlrpc'] );
		$enum_ok           = ! empty( $settings['block_user_enumeration'] ) && ! empty( $settings['disable_rest_users'] );
		$rate_limit_ok     = ! empty( $settings['rate_limit_enabled'] );
		$file_editor_ok    = ! empty( $settings['disable_file_editor'] ) || ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT );
		$debug_display_off = ! ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY );
		$no_admin_user     = ! function_exists( 'username_exists' ) || ! username_exists( 'admin' );
		$version_hidden    = ! empty( $settings['hide_wp_version'] );

		$checks = array(
			array(
				'id'     => 'https',
				'label'  => __( 'HTTPS Encryption Active', 'nordware' ),
				'status' => $https_ok ? 'pass' : 'fail',
				'weight' => 15,
				'detail' => $https_ok
					? __( 'Traffic is encrypted with TLS. HSTS header emission is enabled safely.', 'nordware' )
					: __( 'Site is not currently served over HTTPS. HSTS is paused automatically.', 'nordware' ),
			),
			array(
				'id'     => 'headers',
				'label'  => __( 'HTTP Security Headers Enabled', 'nordware' ),
				'status' => $headers_ok ? 'pass' : 'fail',
				'weight' => 15,
				'detail' => $headers_ok
					? __( 'Clickjacking, MIME-sniffing, referrer, and origin policies are active.', 'nordware' )
					: __( 'Security headers are turned off. Enable them in the Security Headers tab.', 'nordware' ),
			),
			array(
				'id'     => 'stealth',
				'label'  => __( 'Stealth Login Active', 'nordware' ),
				'status' => $stealth_ok ? 'pass' : 'warn',
				'weight' => 10,
				'detail' => $stealth_ok
					? sprintf(
						/* translators: %s: custom login slug */
						__( 'Default login URLs return 404. Login is routed through /%s.', 'nordware' ),
						(string) $settings['stealth_slug']
					)
					: __( 'Default /wp-login.php is exposed. Optional: enable Stealth Login once you bookmark your new URL.', 'nordware' ),
			),
			array(
				'id'     => 'xmlrpc',
				'label'  => __( 'XML-RPC Disabled', 'nordware' ),
				'status' => $xmlrpc_ok ? 'pass' : 'warn',
				'weight' => 10,
				'detail' => $xmlrpc_ok
					? __( 'XML-RPC and pingback headers are blocked.', 'nordware' )
					: __( 'XML-RPC is enabled, which increases brute-force and pingback abuse risk.', 'nordware' ),
			),
			array(
				'id'     => 'enumeration',
				'label'  => __( 'User Enumeration Blocked', 'nordware' ),
				'status' => $enum_ok ? 'pass' : 'warn',
				'weight' => 10,
				'detail' => $enum_ok
					? __( 'Anonymous ?author=N scans and REST user listing are blocked.', 'nordware' )
					: __( 'Enable both author scan blocking and REST user endpoint restrictions.', 'nordware' ),
			),
			array(
				'id'     => 'rate_limit',
				'label'  => __( 'Login Rate Limiting Active', 'nordware' ),
				'status' => $rate_limit_ok ? 'pass' : 'fail',
				'weight' => 10,
				'detail' => $rate_limit_ok
					? sprintf(
						/* translators: 1: max attempts, 2: window in minutes */
						__( 'Locked after %1$d failed attempts within %2$d minutes (HMAC-hashed keys).', 'nordware' ),
						(int) $settings['rate_limit_max_attempts'],
						(int) $settings['rate_limit_window_minutes']
					)
					: __( 'Login rate limiting is disabled.', 'nordware' ),
			),
			array(
				'id'     => 'file_editor',
				'label'  => __( 'Theme & Plugin Editor Restricted', 'nordware' ),
				'status' => $file_editor_ok ? 'pass' : 'warn',
				'weight' => 10,
				'detail' => $file_editor_ok
					? __( 'In-dashboard PHP file editing is blocked.', 'nordware' )
					: __( 'Dashboard PHP editors remain enabled for administrators.', 'nordware' ),
			),
			array(
				'id'     => 'debug_display',
				'label'  => __( 'Debug Output Hidden', 'nordware' ),
				'status' => $debug_display_off ? 'pass' : 'fail',
				'weight' => 8,
				'detail' => $debug_display_off
					? __( 'WP_DEBUG_DISPLAY is disabled, preventing path and stack leaks.', 'nordware' )
					: __( 'WP_DEBUG_DISPLAY is enabled. Disable it in wp-config.php on production sites.', 'nordware' ),
			),
			array(
				'id'     => 'admin_user',
				'label'  => __( 'No Default "admin" Username', 'nordware' ),
				'status' => $no_admin_user ? 'pass' : 'warn',
				'weight' => 7,
				'detail' => $no_admin_user
					? __( 'No account uses the predictable "admin" username.', 'nordware' )
					: __( 'An account named "admin" exists. Consider migrating to a unique username.', 'nordware' ),
			),
			array(
				'id'     => 'wp_version',
				'label'  => __( 'WordPress Version Concealed', 'nordware' ),
				'status' => $version_hidden ? 'pass' : 'warn',
				'weight' => 5,
				'detail' => $version_hidden
					? __( 'Generator meta tags and core asset version query strings are stripped.', 'nordware' )
					: __( 'WordPress version is visible in HTML head and asset URLs.', 'nordware' ),
			),
		);

		$score  = 0;
		$passed = 0;
		foreach ( $checks as $check ) {
			if ( 'pass' === $check['status'] ) {
				$score += (int) $check['weight'];
				++$passed;
			}
		}

		if ( $score >= 85 ) {
			$status       = 'good';
			$status_label = __( 'Strong', 'nordware' );
		} elseif ( $score >= 60 ) {
			$status       = 'recommended';
			$status_label = __( 'Moderate', 'nordware' );
		} else {
			$status       = 'critical';
			$status_label = __( 'Needs Attention', 'nordware' );
		}

		return array(
			'score'        => $score,
			'status'       => $status,
			'status_label' => $status_label,
			'passed'       => $passed,
			'total'        => count( $checks ),
			'checks'       => $checks,
		);
	}

	/**
	 * Register Nordware posture test in WordPress Tools -> Site Health.
	 *
	 * @param array<string, array<string, mixed>> $tests Existing Site Health tests.
	 * @return array<string, array<string, mixed>>
	 */
	public function register_site_health_test( array $tests ): array {
		$tests['direct']['nordware_posture'] = array(
			'label' => __( 'Nordware Security Posture', 'nordware' ),
			'test'  => array( $this, 'run_site_health_test' ),
		);
		return $tests;
	}

	/**
	 * Execute the direct Site Health check.
	 *
	 * @return array<string, mixed>
	 */
	public function run_site_health_test(): array {
		$result = $this->evaluate();

		$color = 'good' === $result['status'] ? 'green' : ( 'recommended' === $result['status'] ? 'orange' : 'red' );

		return array(
			'label'       => sprintf(
				/* translators: 1: score, 2: status label */
				__( 'Nordware Security Posture: %1$d/100 (%2$s)', 'nordware' ),
				$result['score'],
				$result['status_label']
			),
			'status'      => $result['status'],
			'badge'       => array(
				'label' => __( 'Security', 'nordware' ),
				'color' => $color,
			),
			'description' => sprintf(
				'<p>%s</p>',
				esc_html(
					sprintf(
						/* translators: 1: passed checks, 2: total checks */
						__( '%1$d of %2$d Nordware security checks are currently passing.', 'nordware' ),
						$result['passed'],
						$result['total']
					)
				)
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'options-general.php?page=nordware' ) ),
				esc_html__( 'Open Nordware settings', 'nordware' )
			),
			'test'        => 'nordware_posture',
		);
	}
}
