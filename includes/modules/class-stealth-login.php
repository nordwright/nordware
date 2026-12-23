<?php
/**
 * Stealth Login & Admin Concealment module.
 *
 * Replaces /wp-login.php with a configurable slug using native WordPress hooks
 * (zero .htaccess or Nginx edits). Unauthenticated requests to wp-login.php,
 * wp-register.php, and wp-admin return a real 404 response.
 *
 * Emergency recovery: define( 'NORDWARE_DISABLE_STEALTH', true ); in wp-config.php.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Modules;

use Nordwright\Nordware\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Stealth_Login {

	/**
	 * True when the current request matched the configured custom login slug.
	 *
	 * @var bool
	 */
	private bool $is_custom_login = false;

	/**
	 * Cached custom login slug for this request.
	 *
	 * @var string
	 */
	private string $slug = '';

	/**
	 * True when the current request directly hit wp-login.php / wp-register.php.
	 *
	 * @var bool
	 */
	private bool $block_login = false;

	/**
	 * Register module hooks.
	 */
	public function register(): void {
		if ( defined( 'NORDWARE_DISABLE_STEALTH' ) && NORDWARE_DISABLE_STEALTH ) {
			return;
		}

		if ( ! Settings::get( 'stealth_enabled', false ) ) {
			return;
		}

		$slug = (string) Settings::get( 'stealth_slug', '' );
		if ( '' === $slug || Settings::is_reserved_slug( $slug ) ) {
			return;
		}

		$this->slug = $slug;

		// Skip CLI, cron, AJAX, and REST requests so background tasks stay intact.
		if ( $this->is_bypass_context() ) {
			return;
		}

		add_action( 'plugins_loaded', array( $this, 'inspect_request' ), 2 );
		add_action( 'wp_loaded', array( $this, 'handle_wp_loaded' ), 1 );

		add_filter( 'site_url', array( $this, 'rewrite_login_url' ), 10, 4 );
		add_filter( 'network_site_url', array( $this, 'rewrite_login_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( $this, 'rewrite_redirect_url' ), 10, 2 );
		add_filter( 'logout_url', array( $this, 'rewrite_logout_url' ), 10, 2 );
		add_filter( 'login_url', array( $this, 'rewrite_filtered_login_url' ), 10, 3 );
		add_filter( 'lostpassword_url', array( $this, 'rewrite_filtered_login_url' ), 10, 2 );
	}

	/**
	 * Check whether the request should never be intercepted by Stealth Login.
	 *
	 * @return bool
	 */
	private function is_bypass_context(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
			return true;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}

		$path = $this->get_relative_request_path();
		if ( preg_match( '#/(admin-ajax\.php|admin-post\.php|async-upload\.php|wp-cron\.php)$#i', $path ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Return normalized request path relative to the site home path.
	 *
	 * @return string
	 */
	private function get_relative_request_path(): string {
		$raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$req_path = wp_parse_url( $raw_uri, PHP_URL_PATH );
		$req_path = is_string( $req_path ) ? $req_path : '/';

		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? rtrim( $home_path, '/' ) : '';

		if ( '' !== $home_path && 0 === strpos( $req_path, $home_path ) ) {
			$req_path = substr( $req_path, strlen( $home_path ) );
		}

		return '/' . ltrim( rawurldecode( $req_path ), '/' );
	}

	/**
	 * Inspect the incoming URL early on plugins_loaded.
	 */
	public function inspect_request(): void {
		if ( $this->is_bypass_context() ) {
			return;
		}

		$relative = rtrim( $this->get_relative_request_path(), '/' );
		$target   = '/' . $this->slug;

		// Custom login endpoint hit.
		if ( $relative === $target ) {
			$this->is_custom_login = true;

			// Prevent canonical redirect from altering the login route.
			remove_filter( 'template_redirect', 'redirect_canonical' );

			if ( ! defined( 'DONOTCACHEPAGE' ) ) {
				// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Standard caching-plugin opt-out constant to prevent caching the custom login route.
				define( 'DONOTCACHEPAGE', true );
			}
			return;
		}

		// Direct hit on default login or registration endpoints.
		$lower = strtolower( $relative );
		if ( in_array( $lower, array( '/wp-login.php', '/wp-login', '/wp-register.php', '/wp-signup.php' ), true ) ) {
			// Allow password-protected post submission (action=postpass).
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Inspects WordPress core action=postpass query parameter before login form redirect.
			$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
			if ( 'postpass' === $action ) {
				return;
			}

			$this->block_login = true;
		}
	}

	/**
	 * Serve custom wp-login.php or real 404 once WordPress is loaded.
	 */
	public function handle_wp_loaded(): void {
		// Re-check bypass context after REST_REQUEST may have been defined later in bootstrap.
		if ( $this->is_bypass_context() ) {
			return;
		}

		if ( $this->block_login ) {
			$this->render_404();
		}

		if ( $this->is_custom_login ) {
			global $pagenow, $error, $user_login, $interim_login, $action, $errors, $redirect_to, $requested_redirect_to, $user, $rememberme;
			$pagenow    = 'wp-login.php';
			$error      = '';
			$user_login = '';

			nocache_headers();
			require_once ABSPATH . 'wp-login.php';
			exit;
		}

		// Conceal /wp-admin from unauthenticated visitors instead of redirecting to wp-login.php.
		if ( is_admin() && ! is_user_logged_in() ) {
			$this->render_404();
		}
	}

	/**
	 * Render a safe, theme-independent HTTP 404 response.
	 *
	 * Avoids including the active theme's 404.php prematurely on wp_loaded
	 * before main WP_Query executes, preventing notices in classic and block themes.
	 */
	private function render_404(): void {
		status_header( 404 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-Robots-Tag: noindex, nofollow' );
		}

		/**
		 * Filter the heading and document title returned for Stealth Login 404 responses.
		 *
		 * @param string $title 404 heading and title text.
		 */
		$title = (string) apply_filters( 'nordware_stealth_404_title', __( '404 Not Found', 'nordware' ) );

		/**
		 * Filter the body message returned for Stealth Login 404 responses.
		 *
		 * @param string $message 404 body copy.
		 */
		$message = (string) apply_filters( 'nordware_stealth_404_message', __( 'The requested page could not be found.', 'nordware' ) );
		$lang    = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'language' ) : 'en';
		if ( '' === $lang ) {
			$lang = 'en';
		}
		?>
<!doctype html>
<html lang="<?php echo esc_attr( $lang ); ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo esc_html( $title ); ?></title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#f5f5f7;color:#1d1d1f;padding:24px}.box{max-width:420px;text-align:center}h1{margin:0 0 8px;font-size:28px;font-weight:700;letter-spacing:-.02em}p{margin:0;font-size:15px;color:#6e6e73;line-height:1.5}</style>
</head>
<body>
<main class="box">
<h1><?php echo esc_html( $title ); ?></h1>
<p><?php echo esc_html( $message ); ?></p>
</main>
</body>
</html>
		<?php
		exit;
	}

	/**
	 * Rewrite wp-login.php URLs generated by site_url() / network_site_url().
	 *
	 * @param string      $url    Full URL.
	 * @param string      $path   Path relative to site URL.
	 * @param string|null $scheme Optional URL scheme.
	 * @return string
	 */
	public function rewrite_login_url( string $url, string $path, ?string $scheme = null ): string {
		if ( '' === $this->slug ) {
			return $url;
		}

		if ( false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}

		// Keep postpass action on native wp-login.php so password-protected posts work.
		if ( false !== strpos( $url, 'action=postpass' ) ) {
			return $url;
		}

		return $this->swap_login_endpoint( $url, $scheme );
	}

	/**
	 * Rewrite wp_redirect() targets pointing at wp-login.php.
	 *
	 * @param string $location Redirect URL.
	 * @param int    $status   HTTP status code.
	 * @return string
	 */
	public function rewrite_redirect_url( string $location, int $status = 302 ): string {
		if ( '' === $this->slug || false === strpos( $location, 'wp-login.php' ) ) {
			return $location;
		}

		if ( false !== strpos( $location, 'action=postpass' ) ) {
			return $location;
		}

		return $this->swap_login_endpoint( $location );
	}

	/**
	 * Ensure logout URLs route cleanly through the custom login slug.
	 *
	 * @param string $logout_url Default logout URL.
	 * @param string $redirect   Redirect URL after logout.
	 * @return string
	 */
	public function rewrite_logout_url( string $logout_url, string $redirect = '' ): string {
		unset( $redirect );
		if ( '' === $this->slug || false === strpos( $logout_url, 'wp-login.php' ) ) {
			return $logout_url;
		}

		return $this->swap_login_endpoint( $logout_url );
	}

	/**
	 * Rewrite login_url and lostpassword_url filter results to the custom slug.
	 *
	 * @param string $url Default login or lost-password URL.
	 * @return string
	 */
	public function rewrite_filtered_login_url( string $url ): string {
		if ( '' === $this->slug || false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}

		return $this->swap_login_endpoint( $url );
	}

	/**
	 * Replace the wp-login.php path with the custom slug while preserving query strings.
	 *
	 * @param string      $url    URL containing wp-login.php.
	 * @param string|null $scheme Optional URL scheme.
	 * @return string
	 */
	private function swap_login_endpoint( string $url, ?string $scheme = null ): string {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) ) {
			return $url;
		}

		$base = home_url( '/' . $this->slug . '/', $scheme );
		if ( isset( $parts['query'] ) && '' !== $parts['query'] ) {
			$base .= '?' . $parts['query'];
		}

		return $base;
	}
}
