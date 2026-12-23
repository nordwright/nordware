# Nordware

Zero-bloat WordPress security plugin by [Nordwright](https://nordwright.com) (`v1.0.0`).

Requires WordPress `6.5+` and PHP `8.1+`. Licensed under `GPL-2.0-or-later`.

- **Live Demo (WordPress Playground):** https://playground.wordpress.net/?blueprint-url=https://nordwright.com/playground/nordware.json
- **Direct Download (`.zip`):** https://nordwright.com/downloads/nordware.zip
- **Plugin Page:** https://nordwright.com/plugins

## Included Modules

- **Stealth Login:** Moves `/wp-login.php` to a custom slug using native WordPress hooks (zero `.htaccess` or Nginx edits). Unauthenticated requests to `/wp-login.php`, `/wp-register.php`, and `/wp-admin` return a real HTTP `404`. Starts **off** on activation and rejects reserved slugs and existing page/post paths.
- **Hardened HTTP Security Headers:** Sends `Strict-Transport-Security` (opt-in, HTTPS-only, with separate `includeSubDomains` toggle), `X-Frame-Options` (`SAMEORIGIN` / `DENY`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and front-end-only `Content-Security-Policy` (`Report-Only` or `Enforce` with `Balanced`, `Strict`, and `Custom` presets). Automatically skips duplicate PHP headers and relaxes framing headers inside WordPress Playground preview sandboxes while keeping strict enforcement on live hosts.
- **Core Attack Surface Hardening:** Blocks `xmlrpc.php` (`403`) and removes `X-Pingback`, blocks anonymous `?author=N` scanning (`404`), restricts `/wp-json/wp/v2/users` for unauthenticated callers, hides the WordPress version from HTML head/feeds/core `?ver=` URLs, and revokes the built-in theme/plugin file editor capabilities at runtime.
- **Privacy-First Login Rate Limiter:** Dual-bucket (Account+IP and broad IP at 3x) brute-force throttling at `authenticate` priority `5` (before password hashing) using salted HMAC-SHA256 keys so raw IP addresses are never written to the database and shared NAT networks stay usable. Reverse proxies / Cloudflare can supply trusted client IPs via the `nordware_client_ip` filter.
- **Live Security Posture Audit:** Real-time `0-100` score inside **Settings -> Nordware**, one-click **Apply Recommended** preset (leaves Stealth Login unchanged to prevent lockouts), and native **Tools -> Site Health** integration.

## Architecture

- Single option stored in `wp_options`: `nordware_settings`.
- Zero custom database tables, zero external API calls, zero telemetry, and zero `wp-admin` upsell banners.
- Complete cleanup on uninstall via `uninstall.php` across single-site and Multisite installations (deletes `nordware_settings` and `nordware_rl_*` transients).
- English (default) and Danish (`da_DK`) translation catalogs bundled.

```text
nordware/
├── nordware.php                  # Plugin bootstrap, constants, activation/deactivation hooks
├── uninstall.php                 # Removes nordware_settings and rate-limiter transients
├── readme.txt                    # WordPress.org plugin directory readme
├── LICENSE                       # GPL-2.0-or-later license notice
├── includes/
│   ├── class-autoloader.php      # PSR-4 style autoloader (Nordwright\Nordware\*)
│   ├── class-plugin.php          # Module wiring and textdomain loader
│   ├── class-settings.php        # Schema, defaults, sanitization, and reserved-slug validation
│   ├── modules/
│   │   ├── class-stealth-login.php
│   │   ├── class-security-headers.php
│   │   ├── class-hardening.php
│   │   └── class-login-limiter.php
│   ├── audit/
│   │   └── class-security-audit.php
│   └── admin/
│       └── class-admin-page.php
├── assets/
│   ├── admin.css                 # Scoped wp-admin settings UI styles
│   └── admin.js                  # Tabs, live login URL preview, live HTTP header preview
└── languages/
    ├── nordware.pot
    └── nordware-da_DK.po
```

## Installation

1. Download [nordware.zip](https://nordwright.com/downloads/nordware.zip) (or build from source via `scripts/build-zip.ps1`).
2. Upload via **Plugins -> Add New Plugin -> Upload Plugin** and activate **Nordware**.
3. Open **Settings -> Nordware** to review your Security Posture score and enable the modules you need.

## Emergency Recovery

If you enable Stealth Login and forget your custom slug, add this line to `wp-config.php`:

```php
define( 'NORDWARE_DISABLE_STEALTH', true );
```

This immediately restores `/wp-login.php` and `/wp-admin` without losing any other settings. Remove the constant after checking or updating your slug in **Settings -> Nordware -> Stealth Login**.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
