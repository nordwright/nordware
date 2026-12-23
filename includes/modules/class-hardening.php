<?php
/**
 * Core attack surface hardening module.
 *
 * Covers XML-RPC lockdown, author enumeration blocking, REST user endpoint
 * restriction, WordPress version concealment, and built-in file editor restriction.
 *
 * @package Nordwright\Nordware
 */

namespace Nordwright\Nordware\Modules;

use Nordwright\Nordware\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Hardening {

	/**
	 * Register configured hardening hooks.
	 */
	public function register(): void {
		if ( Settings::get( 'disable_xmlrpc', true ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
			add_action( 'init', array( $this, 'block_xmlrpc_request' ), 1 );
		}

		if ( Settings::get( 'hide_wp_version', true ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( $this, 'strip_core_version_query' ), 100 );
			add_filter( 'script_loader_src', array( $this, 'strip_core_version_query' ), 100 );
		}

		if ( Settings::get( 'block_user_enumeration', true ) ) {
			add_action( 'template_redirect', array( $this, 'block_author_scan' ), 1 );
		}

		if ( Settings::get( 'disable_rest_users', true ) ) {
			add_filter( 'rest_endpoints', array( $this, 'restrict_rest_users_endpoint' ) );
		}

		if ( Settings::get( 'disable_file_editor', true ) ) {
			add_filter( 'user_has_cap', array( $this, 'block_file_editor_caps' ), 10, 1 );
		}
	}

	/**
	 * Strip X-Pingback HTTP header.
	 *
	 * @param array<string, string> $headers Outgoing WordPress headers.
	 * @return array<string, string>
	 */
	public function remove_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Block direct XML-RPC requests with HTTP 403 Forbidden.
	 */
	public function block_xmlrpc_request(): void {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			status_header( 403 );
			nocache_headers();
			wp_die(
				esc_html__( 'XML-RPC is disabled on this site.', 'nordware' ),
				esc_html__( 'Forbidden', 'nordware' ),
				array( 'response' => 403 )
			);
		}
	}

	/**
	 * Remove WordPress core version query arg (?ver=<wp_version>) from assets.
	 *
	 * @param string $src Asset URL.
	 * @return string
	 */
	public function strip_core_version_query( string $src ): string {
		global $wp_version;

		if ( ! is_string( $src ) || '' === $src || empty( $wp_version ) ) {
			return $src;
		}

		$query = wp_parse_url( $src, PHP_URL_QUERY );
		if ( ! is_string( $query ) ) {
			return $src;
		}

		parse_str( $query, $params );
		if ( isset( $params['ver'] ) && $params['ver'] === $wp_version ) {
			return remove_query_arg( 'ver', $src );
		}

		return $src;
	}

	/**
	 * Block ?author=N user enumeration scans for anonymous visitors.
	 */
	public function block_author_scan(): void {
		if ( is_admin() || current_user_can( 'edit_posts' ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Inspects public query argument to block anonymous author enumeration scans.
		$author_param = isset( $_GET['author'] ) ? sanitize_text_field( wp_unslash( $_GET['author'] ) ) : '';
		if ( '' !== $author_param && is_numeric( $author_param ) ) {
			global $wp_query;
			if ( isset( $wp_query ) && method_exists( $wp_query, 'set_404' ) ) {
				$wp_query->set_404();
			}
			status_header( 404 );
			nocache_headers();
			exit;
		}
	}

	/**
	 * Restrict REST API user endpoints when the caller lacks list_users permission.
	 *
	 * @param array<string, mixed> $endpoints Registered REST API routes.
	 * @return array<string, mixed>
	 */
	public function restrict_rest_users_endpoint( array $endpoints ): array {
		if ( is_user_logged_in() && current_user_can( 'list_users' ) ) {
			return $endpoints;
		}

		unset( $endpoints['/wp/v2/users'] );
		unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );

		return $endpoints;
	}

	/**
	 * Revoke built-in theme and plugin file editor capabilities at runtime.
	 *
	 * @param array<string, bool> $allcaps User capabilities.
	 * @return array<string, bool>
	 */
	public function block_file_editor_caps( array $allcaps ): array {
		$allcaps['edit_plugins'] = false;
		$allcaps['edit_themes']  = false;
		return $allcaps;
	}
}
