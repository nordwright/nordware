<?php
/**
 * WordPress admin settings screen for Nordware.
 *
 * Registered under Settings -> Nordware with strict capability checks,
 * nonces on every mutation, and a scoped Apple HIG-inspired interface.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Admin;

use Nordwright\Nordware\Audit\Security_Audit;
use Nordwright\Nordware\Modules\Security_Headers;
use Nordwright\Nordware\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Admin_Page {

	/**
	 * Page slug.
	 */
	private const PAGE_SLUG = 'nordware';

	/**
	 * Security headers module reference.
	 *
	 * @var Security_Headers
	 */
	private Security_Headers $headers;

	/**
	 * Security audit module reference.
	 *
	 * @var Security_Audit
	 */
	private Security_Audit $audit;

	/**
	 * Constructor.
	 *
	 * @param Security_Headers $headers Security headers instance.
	 * @param Security_Audit   $audit   Security audit instance.
	 */
	public function __construct( Security_Headers $headers, Security_Audit $audit ) {
		$this->headers = $headers;
		$this->audit   = $audit;
	}

	/**
	 * Register WordPress admin hooks.
	 */
	public function register(): void {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_nordware_save_settings', array( $this, 'handle_save_settings' ) );
		add_action( 'admin_post_nordware_apply_preset', array( $this, 'handle_apply_preset' ) );
	}

	/**
	 * Add Settings -> Nordware menu entry.
	 */
	public function register_menu(): void {
		add_options_page(
			__( 'Nordware Security', 'nordware' ),
			__( 'Nordware', 'nordware' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' )
		);
	}

	/**
	 * Enqueue CSS and JS strictly on the Nordware settings page.
	 *
	 * @param string $hook Current admin screen hook suffix.
	 */
	public function enqueue_assets( string $hook ): void {
		if ( 'settings_page_' . self::PAGE_SLUG !== $hook ) {
			return;
		}

		wp_enqueue_style(
			'nordware-admin',
			NORDWARE_URL . 'assets/admin.css',
			array(),
			NORDWARE_VERSION
		);

		wp_enqueue_script(
			'nordware-admin',
			NORDWARE_URL . 'assets/admin.js',
			array(),
			NORDWARE_VERSION,
			true
		);

		wp_localize_script(
			'nordware-admin',
			'nordwareAdmin',
			array(
				'homeUrl'      => trailingslashit( home_url() ),
				'isSsl'        => is_ssl(),
				'isPlayground' => Security_Headers::is_playground_sandbox(),
				'cspPresets'   => Security_Headers::get_presets(),
				'copiedText'    => __( 'Copied', 'nordware' ),
				'copyText'      => __( 'Copy URL', 'nordware' ),
				'noHeadersText' => __( '(No security headers currently enabled)', 'nordware' ),
			)
		);
	}

	/**
	 * Handle settings form submission.
	 */
	public function handle_save_settings(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to modify Nordware settings.', 'nordware' ) );
		}

		check_admin_referer( 'nordware_save_settings_action', 'nordware_nonce' );

		$raw = isset( $_POST['nordware'] ) && is_array( $_POST['nordware'] )
			? map_deep( wp_unslash( $_POST['nordware'] ), 'sanitize_textarea_field' )
			: array();

		$clean_input = $this->unslash_and_prepare( $raw );
		$result      = Settings::update( $clean_input );

		$notices = array(
			array(
				'type'    => 'success',
				'message' => __( 'Settings saved.', 'nordware' ),
			),
		);
		if ( ! empty( $result['notices'] ) ) {
			$notices = array_merge( $notices, $result['notices'] );
		}
		set_transient( 'nordware_notices_' . get_current_user_id(), $notices, 60 );

		$tab = isset( $_POST['active_tab'] ) ? sanitize_key( wp_unslash( $_POST['active_tab'] ) ) : 'overview';
		if ( ! in_array( $tab, array( 'overview', 'stealth', 'headers', 'hardening' ), true ) ) {
			$tab = 'overview';
		}

		$redirect_url = add_query_arg(
			array(
				'page' => self::PAGE_SLUG,
			),
			admin_url( 'options-general.php' )
		) . '#' . $tab;

		wp_safe_redirect( $redirect_url );
		exit;
	}

	/**
	 * Handle one-click "Apply Recommended" preset button.
	 */
	public function handle_apply_preset(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to modify Nordware settings.', 'nordware' ) );
		}

		check_admin_referer( 'nordware_apply_preset_action', 'nordware_preset_nonce' );

		Settings::update( Settings::recommended_preset() );

		set_transient(
			'nordware_notices_' . get_current_user_id(),
			array(
				array(
					'type'    => 'success',
					'message' => __( 'Recommended hardening preset applied. Stealth Login status was left unchanged to prevent lockouts.', 'nordware' ),
				),
			),
			60
		);

		$redirect_url = add_query_arg(
			array(
				'page' => self::PAGE_SLUG,
			),
			admin_url( 'options-general.php' )
		) . '#overview';

		wp_safe_redirect( $redirect_url );
		exit;
	}

	/**
	 * Prepare posted array fields before Settings::sanitize().
	 *
	 * @param array<string, mixed> $raw Unslashed POST array.
	 * @return array<string, mixed>
	 */
	private function unslash_and_prepare( array $raw ): array {
		return array(
			'stealth_enabled'           => ! empty( $raw['stealth_enabled'] ),
			'stealth_slug'              => isset( $raw['stealth_slug'] ) ? sanitize_text_field( (string) $raw['stealth_slug'] ) : '',
			'headers_enabled'           => ! empty( $raw['headers_enabled'] ),
			'header_hsts'               => ! empty( $raw['header_hsts'] ),
			'header_hsts_subdomains'    => ! empty( $raw['header_hsts_subdomains'] ),
			'header_x_frame'            => isset( $raw['header_x_frame'] ) ? sanitize_text_field( (string) $raw['header_x_frame'] ) : 'SAMEORIGIN',
			'header_nosniff'            => ! empty( $raw['header_nosniff'] ),
			'header_referrer'           => isset( $raw['header_referrer'] ) ? sanitize_text_field( (string) $raw['header_referrer'] ) : 'strict-origin-when-cross-origin',
			'header_permissions'        => ! empty( $raw['header_permissions'] ),
			'header_coop'               => ! empty( $raw['header_coop'] ),
			'csp_mode'                  => isset( $raw['csp_mode'] ) ? sanitize_key( (string) $raw['csp_mode'] ) : 'off',
			'csp_preset'                => isset( $raw['csp_preset'] ) ? sanitize_key( (string) $raw['csp_preset'] ) : 'balanced',
			'csp_custom'                => isset( $raw['csp_custom'] ) ? sanitize_textarea_field( (string) $raw['csp_custom'] ) : '',
			'disable_xmlrpc'            => ! empty( $raw['disable_xmlrpc'] ),
			'block_user_enumeration'    => ! empty( $raw['block_user_enumeration'] ),
			'hide_wp_version'           => ! empty( $raw['hide_wp_version'] ),
			'disable_file_editor'       => ! empty( $raw['disable_file_editor'] ),
			'disable_rest_users'        => ! empty( $raw['disable_rest_users'] ),
			'rate_limit_enabled'        => ! empty( $raw['rate_limit_enabled'] ),
			'rate_limit_max_attempts'   => isset( $raw['rate_limit_max_attempts'] ) ? absint( $raw['rate_limit_max_attempts'] ) : 5,
			'rate_limit_window_minutes' => isset( $raw['rate_limit_window_minutes'] ) ? absint( $raw['rate_limit_window_minutes'] ) : 15,
		);
	}

	/**
	 * Render the Nordware settings screen.
	 */
	public function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'nordware' ) );
		}

		$settings       = Settings::get_all();
		$audit          = $this->audit->evaluate();
		$header_preview = $this->headers->get_active_headers_preview();
		$login_url      = trailingslashit( home_url() ) . ltrim( (string) $settings['stealth_slug'], '/' ) . '/';

		$transient_key = 'nordware_notices_' . get_current_user_id();
		$notices       = get_transient( $transient_key );
		if ( is_array( $notices ) ) {
			delete_transient( $transient_key );
		} else {
			$notices = array();
		}

		$circumference = 2 * M_PI * 46;
		$dash_offset   = $circumference * ( 1 - ( max( 0, min( 100, (int) $audit['score'] ) ) / 100 ) );
		$score_class   = 'good' === $audit['status'] ? 'nwsh-score-good' : ( 'recommended' === $audit['status'] ? 'nwsh-score-warn' : 'nwsh-score-fail' );
		?>
		<div class="wrap nwsh-wrap">
			<div class="nwsh-app">
				<header class="nwsh-header">
					<div class="nwsh-brand">
						<div class="nwsh-logo" aria-hidden="true">
							<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
								<path d="M12 2.5L4 6v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5V6l-8-3.5z" />
								<path d="M9 12l2 2 4-4" />
							</svg>
						</div>
						<div>
							<div class="nwsh-title-row">
								<h1 class="nwsh-title"><?php esc_html_e( 'Nordware', 'nordware' ); ?></h1>
								<span class="nwsh-pill nwsh-pill-mono">v<?php echo esc_html( NORDWARE_VERSION ); ?></span>
							</div>
							<p class="nwsh-subtitle"><?php esc_html_e( 'Zero-bloat WordPress security suite by Nordwright.', 'nordware' ); ?></p>
						</div>
					</div>

					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="nwsh-preset-form">
						<input type="hidden" name="action" value="nordware_apply_preset" />
						<?php wp_nonce_field( 'nordware_apply_preset_action', 'nordware_preset_nonce' ); ?>
						<button type="submit" class="nwsh-btn nwsh-btn-secondary">
							<?php esc_html_e( 'Apply Recommended', 'nordware' ); ?>
						</button>
					</form>
				</header>

				<?php foreach ( $notices as $notice ) : ?>
					<?php
					$notice_type  = isset( $notice['type'] ) && 'success' === $notice['type'] ? 'success' : 'warning';
					$notice_class = 'success' === $notice_type ? 'nwsh-notice-success' : 'nwsh-notice-warning';
					$notice_role  = 'success' === $notice_type ? 'status' : 'alert';
					?>
					<div class="nwsh-notice <?php echo esc_attr( $notice_class ); ?>" role="<?php echo esc_attr( $notice_role ); ?>">
						<?php echo esc_html( (string) ( $notice['message'] ?? '' ) ); ?>
					</div>
				<?php endforeach; ?>

				<?php if ( defined( 'NORDWARE_DISABLE_STEALTH' ) && NORDWARE_DISABLE_STEALTH ) : ?>
					<div class="nwsh-notice nwsh-notice-warning" role="alert">
						<?php esc_html_e( 'Emergency recovery active: NORDWARE_DISABLE_STEALTH is set to true in wp-config.php. Default /wp-login.php is temporarily restored.', 'nordware' ); ?>
					</div>
				<?php endif; ?>

				<nav class="nwsh-tabs" role="tablist" aria-label="<?php esc_attr_e( 'Nordware sections', 'nordware' ); ?>">
					<button type="button" class="nwsh-tab is-active" role="tab" aria-selected="true" data-tab="overview">
						<?php esc_html_e( 'Overview', 'nordware' ); ?>
					</button>
					<button type="button" class="nwsh-tab" role="tab" aria-selected="false" data-tab="stealth">
						<?php esc_html_e( 'Stealth Login', 'nordware' ); ?>
					</button>
					<button type="button" class="nwsh-tab" role="tab" aria-selected="false" data-tab="headers">
						<?php esc_html_e( 'Security Headers', 'nordware' ); ?>
					</button>
					<button type="button" class="nwsh-tab" role="tab" aria-selected="false" data-tab="hardening">
						<?php esc_html_e( 'Hardening', 'nordware' ); ?>
					</button>
				</nav>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" id="nwsh-settings-form">
					<input type="hidden" name="action" value="nordware_save_settings" />
					<input type="hidden" name="active_tab" id="nwsh-active-tab" value="overview" />
					<?php wp_nonce_field( 'nordware_save_settings_action', 'nordware_nonce' ); ?>

					<!-- Overview Panel -->
					<section class="nwsh-panel is-active" data-panel="overview" role="tabpanel">
						<div class="nwsh-overview-grid">
							<div class="nwsh-card nwsh-score-card">
								<div class="nwsh-ring-wrap <?php echo esc_attr( $score_class ); ?>">
									<svg class="nwsh-ring" width="112" height="112" viewBox="0 0 112 112" aria-hidden="true">
										<circle class="nwsh-ring-track" cx="56" cy="56" r="46" />
										<circle
											class="nwsh-ring-value"
											cx="56"
											cy="56"
											r="46"
											stroke-dasharray="<?php echo esc_attr( sprintf( '%.2f', $circumference ) ); ?>"
											stroke-dashoffset="<?php echo esc_attr( sprintf( '%.2f', $dash_offset ) ); ?>"
										/>
									</svg>
									<div class="nwsh-ring-label">
										<span class="nwsh-ring-number"><?php echo esc_html( (string) $audit['score'] ); ?></span>
										<span class="nwsh-ring-denom">/100</span>
									</div>
								</div>
								<div class="nwsh-score-meta">
									<span class="nwsh-pill <?php echo esc_attr( $score_class ); ?>"><?php echo esc_html( $audit['status_label'] ); ?></span>
									<h2><?php esc_html_e( 'Security Posture', 'nordware' ); ?></h2>
									<p>
										<?php
										echo esc_html(
											sprintf(
												/* translators: 1: passed checks, 2: total checks */
												__( '%1$d of %2$d core checks passing on this WordPress installation.', 'nordware' ),
												$audit['passed'],
												$audit['total']
											)
										);
										?>
									</p>
								</div>
							</div>

							<div class="nwsh-metrics-grid">
								<div class="nwsh-card nwsh-metric-card">
									<span class="nwsh-metric-label"><?php esc_html_e( 'Stealth Login', 'nordware' ); ?></span>
									<strong class="nwsh-metric-value">
										<?php echo ! empty( $settings['stealth_enabled'] ) ? esc_html__( 'Active', 'nordware' ) : esc_html__( 'Off', 'nordware' ); ?>
									</strong>
									<span class="nwsh-metric-note">
										<?php echo esc_html( '/' . (string) $settings['stealth_slug'] ); ?>
									</span>
								</div>
								<div class="nwsh-card nwsh-metric-card">
									<span class="nwsh-metric-label"><?php esc_html_e( 'Active Headers', 'nordware' ); ?></span>
									<strong class="nwsh-metric-value"><?php echo esc_html( (string) count( $header_preview ) ); ?></strong>
									<span class="nwsh-metric-note">
										<?php echo is_ssl() ? esc_html__( 'HTTPS detected', 'nordware' ) : esc_html__( 'HTTP (HSTS paused)', 'nordware' ); ?>
									</span>
								</div>
								<div class="nwsh-card nwsh-metric-card">
									<span class="nwsh-metric-label"><?php esc_html_e( 'Rate Limit', 'nordware' ); ?></span>
									<strong class="nwsh-metric-value">
										<?php echo ! empty( $settings['rate_limit_enabled'] ) ? esc_html( (int) $settings['rate_limit_max_attempts'] . ' / ' . (int) $settings['rate_limit_window_minutes'] . 'm' ) : esc_html__( 'Off', 'nordware' ); ?>
									</strong>
									<span class="nwsh-metric-note"><?php esc_html_e( 'Hashed HMAC keys', 'nordware' ); ?></span>
								</div>
							</div>
						</div>

						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<h3><?php esc_html_e( 'Live Audit Checklist', 'nordware' ); ?></h3>
								<span class="nwsh-muted"><?php esc_html_e( 'Synced with Tools -> Site Health', 'nordware' ); ?></span>
							</div>
							<ul class="nwsh-checklist">
								<?php foreach ( $audit['checks'] as $check ) : ?>
									<?php $is_pass = 'pass' === $check['status']; ?>
									<li class="nwsh-check-item">
										<span class="nwsh-status-dot nwsh-status-<?php echo esc_attr( (string) $check['status'] ); ?>" aria-hidden="true"></span>
										<div class="nwsh-check-copy">
											<strong><?php echo esc_html( (string) $check['label'] ); ?></strong>
											<span><?php echo esc_html( (string) $check['detail'] ); ?></span>
										</div>
										<span class="nwsh-check-weight <?php echo esc_attr( $is_pass ? 'nwsh-check-weight-pass' : 'nwsh-check-weight-miss' ); ?>">
											<?php echo esc_html( $is_pass ? '+' . (string) $check['weight'] : '0 / ' . (string) $check['weight'] ); ?>
										</span>
									</li>
								<?php endforeach; ?>
							</ul>
						</div>
					</section>

					<!-- Stealth Login Panel -->
					<section class="nwsh-panel" data-panel="stealth" role="tabpanel" hidden>
						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<div>
									<h3><?php esc_html_e( 'Stealth Login & 404 Concealment', 'nordware' ); ?></h3>
									<p class="nwsh-muted"><?php esc_html_e( 'Move your login screen away from /wp-login.php and return a real 404 page to unauthenticated visitors hitting /wp-login.php, /wp-register.php, or /wp-admin.', 'nordware' ); ?></p>
								</div>
							</div>

							<div class="nwsh-rows">
								<?php
								$this->render_toggle_row(
									'stealth_enabled',
									__( 'Enable Stealth Login', 'nordware' ),
									__( 'Off by default so activation never locks you out. Bookmark your new URL below before turning this on.', 'nordware' ),
									! empty( $settings['stealth_enabled'] )
								);
								?>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-stealth-slug" class="nwsh-row-title"><?php esc_html_e( 'Custom Login Slug', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( '3 to 48 lowercase letters, numbers, or hyphens. Reserved WordPress paths are automatically rejected.', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control nwsh-slug-control">
										<input
											type="text"
											id="nwsh-stealth-slug"
											name="nordware[stealth_slug]"
											value="<?php echo esc_attr( (string) $settings['stealth_slug'] ); ?>"
											pattern="[a-z0-9-]{3,48}"
											class="nwsh-input nwsh-input-mono"
											autocomplete="off"
											spellcheck="false"
										/>
									</div>
								</div>

								<div class="nwsh-callout">
									<div class="nwsh-callout-label"><?php esc_html_e( 'Your Login URL', 'nordware' ); ?></div>
									<div class="nwsh-url-bar">
										<code id="nwsh-login-url-preview"><?php echo esc_html( $login_url ); ?></code>
										<button type="button" class="nwsh-btn nwsh-btn-secondary nwsh-btn-sm" id="nwsh-copy-url">
											<?php esc_html_e( 'Copy URL', 'nordware' ); ?>
										</button>
									</div>
								</div>
							</div>
						</div>

						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<h3><?php esc_html_e( 'Emergency Recovery', 'nordware' ); ?></h3>
							</div>
							<p class="nwsh-muted">
								<?php esc_html_e( 'If you ever forget your custom login slug, add this line to wp-config.php to restore /wp-login.php immediately without losing your settings:', 'nordware' ); ?>
							</p>
							<pre class="nwsh-code-block"><code>define( 'NORDWARE_DISABLE_STEALTH', true );</code></pre>
						</div>
					</section>

					<!-- Security Headers Panel -->
					<section class="nwsh-panel" data-panel="headers" role="tabpanel" hidden>
						<?php if ( Security_Headers::is_playground_sandbox() ) : ?>
							<div class="nwsh-notice nwsh-notice-info" role="status">
								<?php esc_html_e( 'WordPress Playground sandbox detected: X-Frame-Options and CSP frame-ancestors are relaxed inside this preview iframe so you can browse the front-end. On a real WordPress host, they are enforced normally.', 'nordware' ); ?>
							</div>
						<?php endif; ?>

						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<div>
									<h3><?php esc_html_e( 'HTTP Security Headers', 'nordware' ); ?></h3>
									<p class="nwsh-muted"><?php esc_html_e( 'Sent cleanly via WordPress send_headers with zero .htaccess or Nginx edits. Disable any header here if your web server or CDN (such as Cloudflare) already emits it.', 'nordware' ); ?></p>
								</div>
							</div>

							<div class="nwsh-rows">
								<?php
								$this->render_toggle_row(
									'headers_enabled',
									__( 'Enable Security Headers Module', 'nordware' ),
									__( 'Master switch for all outgoing security headers below.', 'nordware' ),
									! empty( $settings['headers_enabled'] )
								);

								$this->render_toggle_row(
									'header_hsts',
									__( 'Strict-Transport-Security (HSTS)', 'nordware' ),
									__( 'Off by default. Enable only when the entire site is stable on HTTPS. Emitted strictly when is_ssl() is true.', 'nordware' ),
									! empty( $settings['header_hsts'] )
								);

								$this->render_toggle_row(
									'header_hsts_subdomains',
									__( 'Include Subdomains (HSTS)', 'nordware' ),
									__( 'Adds includeSubDomains to HSTS. Enable only if every subdomain (staging, mail, etc.) serves valid HTTPS.', 'nordware' ),
									! empty( $settings['header_hsts_subdomains'] )
								);
								?>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-header-x-frame" class="nwsh-row-title"><?php esc_html_e( 'X-Frame-Options', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Defends against clickjacking attacks inside iframes.', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<select id="nwsh-header-x-frame" name="nordware[header_x_frame]" class="nwsh-select">
											<option value="SAMEORIGIN" <?php selected( $settings['header_x_frame'], 'SAMEORIGIN' ); ?>>SAMEORIGIN</option>
											<option value="DENY" <?php selected( $settings['header_x_frame'], 'DENY' ); ?>>DENY</option>
											<option value="off" <?php selected( $settings['header_x_frame'], 'off' ); ?>><?php esc_html_e( 'Off', 'nordware' ); ?></option>
										</select>
									</div>
								</div>

								<?php
								$this->render_toggle_row(
									'header_nosniff',
									__( 'X-Content-Type-Options: nosniff', 'nordware' ),
									__( 'Stops browsers from MIME-sniffing responses away from declared content types.', 'nordware' ),
									! empty( $settings['header_nosniff'] )
								);
								?>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-header-referrer" class="nwsh-row-title"><?php esc_html_e( 'Referrer-Policy', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Controls how much referrer URL information is shared on outbound links.', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<select id="nwsh-header-referrer" name="nordware[header_referrer]" class="nwsh-select">
											<?php foreach ( Settings::REFERRER_POLICIES as $policy ) : ?>
												<option value="<?php echo esc_attr( $policy ); ?>" <?php selected( $settings['header_referrer'], $policy ); ?>>
													<?php echo esc_html( $policy ); ?>
												</option>
											<?php endforeach; ?>
										</select>
									</div>
								</div>

								<?php
								$this->render_toggle_row(
									'header_permissions',
									__( 'Permissions-Policy', 'nordware' ),
									__( 'Disables camera, microphone, and geolocation APIs by default.', 'nordware' ),
									! empty( $settings['header_permissions'] )
								);

								$this->render_toggle_row(
									'header_coop',
									__( 'Cross-Origin-Opener-Policy', 'nordware' ),
									__( 'Sets same-origin-allow-popups to isolate browsing contexts while keeping payment popups working.', 'nordware' ),
									! empty( $settings['header_coop'] )
								);
								?>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-csp-mode" class="nwsh-row-title"><?php esc_html_e( 'Content Security Policy (CSP)', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Front-end only so wp-admin editors never break. Start with Report-Only before enforcing.', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<select id="nwsh-csp-mode" name="nordware[csp_mode]" class="nwsh-select">
											<option value="off" <?php selected( $settings['csp_mode'], 'off' ); ?>><?php esc_html_e( 'Off', 'nordware' ); ?></option>
											<option value="report-only" <?php selected( $settings['csp_mode'], 'report-only' ); ?>><?php esc_html_e( 'Report-Only (Recommended)', 'nordware' ); ?></option>
											<option value="enforce" <?php selected( $settings['csp_mode'], 'enforce' ); ?>><?php esc_html_e( 'Enforce', 'nordware' ); ?></option>
										</select>
									</div>
								</div>

								<div class="nwsh-row" id="nwsh-csp-preset-row">
									<div class="nwsh-row-info">
										<label for="nwsh-csp-preset" class="nwsh-row-title"><?php esc_html_e( 'CSP Preset', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Choose a baseline policy or supply your own directive string.', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<select id="nwsh-csp-preset" name="nordware[csp_preset]" class="nwsh-select">
											<option value="balanced" <?php selected( $settings['csp_preset'], 'balanced' ); ?>><?php esc_html_e( 'Balanced', 'nordware' ); ?></option>
											<option value="strict" <?php selected( $settings['csp_preset'], 'strict' ); ?>><?php esc_html_e( 'Strict', 'nordware' ); ?></option>
											<option value="custom" <?php selected( $settings['csp_preset'], 'custom' ); ?>><?php esc_html_e( 'Custom', 'nordware' ); ?></option>
										</select>
									</div>
								</div>

								<div class="nwsh-row nwsh-row-stack" id="nwsh-csp-custom-row">
									<label for="nwsh-csp-custom" class="nwsh-row-title"><?php esc_html_e( 'Custom CSP Header Value', 'nordware' ); ?></label>
									<textarea
										id="nwsh-csp-custom"
										name="nordware[csp_custom]"
										rows="3"
										class="nwsh-textarea nwsh-input-mono"
										placeholder="default-src 'self'; img-src 'self' data: https:;"
									><?php echo esc_textarea( (string) $settings['csp_custom'] ); ?></textarea>
								</div>
							</div>
						</div>

						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<h3><?php esc_html_e( 'Live Front-End Header Preview', 'nordware' ); ?></h3>
								<span class="nwsh-muted"><?php esc_html_e( 'Updates live as you toggle settings', 'nordware' ); ?></span>
							</div>
							<pre class="nwsh-code-block" id="nwsh-headers-preview"><code><?php
							if ( empty( $header_preview ) ) {
								echo esc_html__( '(No security headers currently enabled)', 'nordware' );
							} else {
								$lines = array();
								foreach ( $header_preview as $name => $value ) {
									$lines[] = $name . ': ' . $value;
								}
								echo esc_html( implode( "\n", $lines ) );
							}
							?></code></pre>
						</div>
					</section>

					<!-- Hardening Panel -->
					<section class="nwsh-panel" data-panel="hardening" role="tabpanel" hidden>
						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<div>
									<h3><?php esc_html_e( 'Core Attack Surface Hardening', 'nordware' ); ?></h3>
									<p class="nwsh-muted"><?php esc_html_e( 'Disable legacy endpoints and noisy leaks without affecting content editors or public visitors.', 'nordware' ); ?></p>
								</div>
							</div>

							<div class="nwsh-rows">
								<?php
								$this->render_toggle_row(
									'disable_xmlrpc',
									__( 'Disable XML-RPC & Pingbacks', 'nordware' ),
									__( 'Blocks xmlrpc.php with 403 and removes the X-Pingback header.', 'nordware' ),
									! empty( $settings['disable_xmlrpc'] )
								);

								$this->render_toggle_row(
									'block_user_enumeration',
									__( 'Block Author Scan Enumeration', 'nordware' ),
									__( 'Returns 404 for anonymous ?author=N probing requests.', 'nordware' ),
									! empty( $settings['block_user_enumeration'] )
								);

								$this->render_toggle_row(
									'disable_rest_users',
									__( 'Restrict REST Users Endpoint', 'nordware' ),
									__( 'Hides /wp-json/wp/v2/users from anonymous callers while keeping authenticated admin tools working.', 'nordware' ),
									! empty( $settings['disable_rest_users'] )
								);

								$this->render_toggle_row(
									'hide_wp_version',
									__( 'Hide WordPress Version', 'nordware' ),
									__( 'Removes generator meta tags, RSS version output, and core ?ver= query strings.', 'nordware' ),
									! empty( $settings['hide_wp_version'] )
								);

								$this->render_toggle_row(
									'disable_file_editor',
									__( 'Restrict Theme & Plugin File Editor', 'nordware' ),
									__( 'Removes edit_plugins and edit_themes capabilities at runtime inside wp-admin.', 'nordware' ),
									! empty( $settings['disable_file_editor'] )
								);
								?>
							</div>
						</div>

						<div class="nwsh-card">
							<div class="nwsh-card-head">
								<div>
									<h3><?php esc_html_e( 'Login Rate Limiter', 'nordware' ); ?></h3>
									<p class="nwsh-muted"><?php esc_html_e( 'Dual-bucket (Account+IP and broad IP) brute-force throttling using salted HMAC keys before password hashing. Zero raw IP addresses are stored. Behind Cloudflare or a reverse proxy, ensure real client IPs are forwarded or use the nordware_client_ip filter.', 'nordware' ); ?></p>
								</div>
							</div>

							<div class="nwsh-rows">
								<?php
								$this->render_toggle_row(
									'rate_limit_enabled',
									__( 'Enable Login Rate Limiting', 'nordware' ),
									__( 'Locks an account+IP pair at the configured limit (and broad IP at 3x) so shared NAT networks stay usable.', 'nordware' ),
									! empty( $settings['rate_limit_enabled'] )
								);
								?>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-max-attempts" class="nwsh-row-title"><?php esc_html_e( 'Max Failed Attempts', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Allowed failed attempts before temporary lockout (3 to 20).', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<input
											type="number"
											id="nwsh-max-attempts"
											name="nordware[rate_limit_max_attempts]"
											min="3"
											max="20"
											value="<?php echo esc_attr( (string) (int) $settings['rate_limit_max_attempts'] ); ?>"
											class="nwsh-input nwsh-input-number"
										/>
									</div>
								</div>

								<div class="nwsh-row">
									<div class="nwsh-row-info">
										<label for="nwsh-window-minutes" class="nwsh-row-title"><?php esc_html_e( 'Lockout Window (Minutes)', 'nordware' ); ?></label>
										<p class="nwsh-row-desc"><?php esc_html_e( 'Duration of the temporary throttle window (5 to 120 minutes).', 'nordware' ); ?></p>
									</div>
									<div class="nwsh-row-control">
										<input
											type="number"
											id="nwsh-window-minutes"
											name="nordware[rate_limit_window_minutes]"
											min="5"
											max="120"
											value="<?php echo esc_attr( (string) (int) $settings['rate_limit_window_minutes'] ); ?>"
											class="nwsh-input nwsh-input-number"
										/>
									</div>
								</div>
							</div>
						</div>
					</section>

					<div class="nwsh-save-bar" id="nwsh-save-bar" hidden>
						<span class="nwsh-muted"><?php esc_html_e( 'All changes are stored in a single option (nordware_settings).', 'nordware' ); ?></span>
						<button type="submit" class="nwsh-btn nwsh-btn-primary">
							<?php esc_html_e( 'Save Changes', 'nordware' ); ?>
						</button>
					</div>
				</form>

				<footer class="nwsh-footer">
					<span>
						<?php
						echo esc_html(
							sprintf(
								/* translators: %s: plugin version */
								__( 'Nordware v%s by Nordwright', 'nordware' ),
								NORDWARE_VERSION
							)
						);
						?>
					</span>
					<a href="https://nordwright.com/plugins" target="_blank" rel="noopener noreferrer">nordwright.com/plugins</a>
				</footer>
			</div>
		</div>
		<?php
	}

	/**
	 * Render a reusable tactile toggle switch row.
	 *
	 * @param string $key     Setting key.
	 * @param string $title   Row heading.
	 * @param string $desc    Row description.
	 * @param bool   $checked Current checked state.
	 */
	private function render_toggle_row( string $key, string $title, string $desc, bool $checked ): void {
		$id = 'nwsh-field-' . str_replace( '_', '-', $key );
		?>
		<div class="nwsh-row">
			<div class="nwsh-row-info">
				<label for="<?php echo esc_attr( $id ); ?>" class="nwsh-row-title"><?php echo esc_html( $title ); ?></label>
				<p class="nwsh-row-desc"><?php echo esc_html( $desc ); ?></p>
			</div>
			<div class="nwsh-row-control">
				<label class="nwsh-switch" for="<?php echo esc_attr( $id ); ?>">
					<input
						type="checkbox"
						id="<?php echo esc_attr( $id ); ?>"
						name="nordware[<?php echo esc_attr( $key ); ?>]"
						value="1"
						<?php checked( $checked ); ?>
					/>
					<span class="nwsh-switch-slider" aria-hidden="true"></span>
				</label>
			</div>
		</div>
		<?php
	}
}
