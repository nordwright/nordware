=== Nordware ===
Contributors: nordwright
Tags: security, stealth login, security headers, hardening, csp
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 1.0.1
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Zero-bloat WordPress security suite by Nordwright: stealth login URL, hardened HTTP headers, core hardening, login rate limiting, and live audit.

== Description ==

Nordware is a focused, zero-bloat WordPress security plugin built by Nordwright. It protects the essentials without bloated scanners, heavy custom database tables, external SaaS accounts, or upsell banners in your dashboard.

Everything is stored in a single `nordware_settings` option and cleaned up completely on uninstall.

**Included Modules:**

* **Stealth Login:** Replace `/wp-login.php` with a custom login path. Direct unauthenticated visits to `/wp-login.php`, `/wp-register.php`, and `/wp-admin` return a real `404` page instead of exposing your login screen.
* **Hardened HTTP Security Headers:** Configure `Strict-Transport-Security` (opt-in, HTTPS-only, with separate `includeSubDomains` toggle), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Content-Security-Policy` (Report-Only or Enforce mode with Balanced, Strict, or Custom presets). Skips headers already emitted by PHP to prevent duplicates.
* **Core Attack Surface Hardening:** Disable XML-RPC and pingbacks, block `?author=N` enumeration, restrict `/wp-json/wp/v2/users` for unauthenticated visitors, conceal the WordPress version, and block the built-in theme/plugin file editor.
* **Privacy-First Login Rate Limiter:** Dual-bucket (Account+IP and broad IP at 3x) transient throttling using salted HMAC keys before WordPress runs password hashing, so raw IP addresses are never stored and shared NAT networks stay usable. Configure reverse proxies with `nordware_client_ip`.
* **Live Security Posture & Site Health:** Real-time `0-100` score inside **Settings -> Nordware**, one-click **Apply Recommended** preset, and a native WordPress **Tools -> Site Health** check.

**Languages:** English (default) and Danish (`da_DK`).

== Installation ==

1. Upload `nordware.zip` via **Plugins -> Add New Plugin -> Upload Plugin**, or extract the `nordware` folder into `/wp-content/plugins/`.
2. Activate **Nordware** in the WordPress Plugins screen.
3. Open **Settings -> Nordware** to review your Security Posture score and configure each module.

Stealth Login is disabled by default on activation so you can never lock yourself out accidentally.

== Frequently Asked Questions ==

= What if I forget my custom Stealth Login URL? =

Add the following line to your `wp-config.php` file above the "That's all, stop editing!" comment:

`define( 'NORDWARE_DISABLE_STEALTH', true );`

This immediately restores `/wp-login.php` and `/wp-admin` without losing any other settings. Once signed in, check or update your slug in **Settings -> Nordware -> Stealth Login**, then remove the constant from `wp-config.php`.

= Does Nordware edit my `.htaccess` or Nginx config? =

No. Stealth Login and HTTP security headers run through native WordPress hooks, so Nordware works cleanly on Apache, Nginx, LiteSpeed, and WordPress Playground.

= Does Nordware create custom database tables or make external API calls? =

No. All settings live in a single WordPress option (`nordware_settings`). Login rate limits use temporary WordPress transients with hashed keys. There is zero telemetry and zero external requests.

= Will enabling HSTS break local HTTP sites or WordPress Playground? =

No. Nordware only emits `Strict-Transport-Security` when you explicitly enable it and `is_ssl()` returns true. `includeSubDomains` is a separate opt-in toggle so unencrypted subdomains are never locked out.

= Does Content Security Policy break my page builder or WooCommerce? =

Start with **Report-Only** mode and the **Balanced** preset to observe browser console reports before switching to **Enforce**.

== Screenshots ==

1. Overview tab showing the live 0-100 Security Posture score, key metrics, and Live Audit Checklist synced with Site Health.
2. Stealth Login tab with custom login slug validation, live URL preview, copy button, and wp-config.php emergency recovery switch.
3. Security Headers tab with HTTPS-only HSTS, includeSubDomains, CSP presets (Report-Only or Enforce), and live front-end header preview.
4. Hardening tab with core attack surface controls and the privacy-first dual-bucket HMAC login rate limiter.

== Changelog ==

= 1.0.1 =
* WordPress.org Plugin Guidelines and Plugin Check (PCP v2.2.0) compliance release.
* Replaced LICENSE summary notice with the full verbatim GNU General Public License v2.0 text.
* Removed manual `load_plugin_textdomain()` call (WordPress 6.5+ auto-loads translations).
* Hardened input sanitization (`map_deep` on POST arrays, sanitized author scan check) and output escaping (escaped 404 title/message filters, `wp_die()` on blocked XML-RPC, `esc_attr()` on status badges).
* Replaced query-string admin save/preset flags with user-scoped transient notices.
* Verified compatibility and Plugin Check status against WordPress 7.2 and PHP 8.2.
* Updated English and Danish (`da_DK`) translation catalogs.

= 1.0.0 =
* Initial public release.
* Added Stealth Login with real 404 concealment, reserved-slug protection, and `NORDWARE_DISABLE_STEALTH` emergency kill switch.
* Added HTTP Security Headers module with HSTS (HTTPS-only), X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP, and CSP (Report-Only/Enforce).
* Added Core Hardening module: XML-RPC lockdown, author enumeration block, REST users restriction, version hiding, and file editor restriction.
* Added privacy-first transient login rate limiter with HMAC-hashed keys.
* Added live 0-100 Security Posture audit and WordPress Site Health integration.
* Added Danish (`da_DK`) translation catalog.

== Upgrade Notice ==

= 1.0.1 =
WordPress.org Plugin Guidelines and Plugin Check (PCP) compliance update, full GPL-2.0 license text, stricter sanitization/escaping, and WordPress 7.2 verification.

= 1.0.0 =
Initial release of Nordware.
