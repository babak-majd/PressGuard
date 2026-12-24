=== PressGuard ===
Contributors: babakmajd
Tags: security, firewall, waf, two-factor, malware-scanner
Requires at least: 5.6
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Complete, free WordPress security — firewall (WAF), login protection & 2FA, hardening, malware & integrity scanning, roles & activity, SSL, and more.

== Description ==

PressGuard is a complete, free and open-source WordPress security plugin. It aims to match the capability of the big paid plugins — with nothing locked behind a premium tier — while staying light and fully transparent.

**Firewall (WAF)**
* Two levels: an in-WordPress firewall and an optional Extended WAF that runs before WordPress via `auto_prepend_file`.
* Anomaly-scored rules (adapted from the OWASP Core Rule Set approach) for SQLi, XSS, LFI/traversal and RCE, with learning / detection / enabled modes.
* Per-IP rate limiting, User-Agent blocking (with verified good-bot allowlisting), and a local "Under Attack" JavaScript challenge.
* Behavioural per-IP risk scoring that blocks an address misbehaving across many signals.
* Custom rules and absolute IP allow/deny lists in Expert mode.

**Login protection**
* Custom login URL, progressive lockout, generic error messages, user-enumeration blocking.
* Two-factor authentication (TOTP) with backup codes and replay protection.
* Optional breached-password screening via HaveIBeenPwned (k-anonymity — your passwords never leave the site).

**Hardening**
* Disable the file editor and XML-RPC, hide the WordPress version, send security headers.
* Block PHP execution in uploads and deny access to sensitive files via `.htaccess`.

**Scanning & audit**
* Malware signature scan of every file (including all `.htaccess` files) plus WordPress core integrity against the official checksums.
* Resumable, AJAX-driven scan that keeps running on the server even if you close the tab.
* Security audit with a 0–100 score and actionable findings; file-permission checker with a confirmed, reversible fix.

**Internal protection**
* Custom roles & a full capability editor, plus per-plugin access control.
* Activity log (logins, content, plugins/themes, users/roles) with filters, and new-IP login observation.

**SSL / HTTPS**
* Force HTTPS, fix mixed content, HSTS.
* Free Let's Encrypt certificates via ACME (HTTP-01, or DNS-01 for wildcards — automatic with Cloudflare, or manual TXT records for any provider), with auto-renew.

**Integrations & compatibility**
* Optional Cloudflare integration (one-click free security settings, Under Attack sync).
* Works alongside WooCommerce, Elementor, Gutenberg, page-cache plugins, and PressPilot.

**Privacy & localization**
* No mandatory cloud service. Full import/export of settings (secrets excluded).
* Translation-ready; ships with English, Persian, Russian, Arabic, Hindi and German, with full RTL support.

== Installation ==

1. Upload the `pressguard` folder to `/wp-content/plugins/`, or install the ZIP from Plugins → Add New.
2. Activate the plugin.
3. Run the Setup Wizard (PressGuard → Setup Wizard) to apply a recommended secure baseline in one click.

== Frequently Asked Questions ==

= Is it really free? =
Yes. Every feature is free and open-source. There is no premium tier.

= Will the firewall break my site? =
The firewall defaults to "learning" mode, which only logs. Review the Activity Log, then switch to "enabled" when you are comfortable. Admin editing, WooCommerce, Elementor and Gutenberg are exempt from body rule-matching to avoid false positives.

= Does it send my data anywhere? =
No mandatory cloud. Optional lookups (breached-password, core checksums, geolocation) are explicitly opt-in or use privacy-preserving techniques.

== Changelog ==

= 1.2.0 =
* Updates: integrate GitHub releases with the WordPress Update URI and add a manual check with status messages to the Plugins screen and PressGuard dashboard.
* Dashboard: show recorded firewall blocks, failed login events, and security warnings from the last 24 hours, plus the latest scan status and totals.
* Add Persian translations for the new dashboard and update messages.

= 1.1.0 =
* Two-factor authentication: show one-time recovery codes in the user's own profile and allow regeneration.
* Scanner: coordinate AJAX and WP-Cron workers and report when official WordPress core checksums are unavailable.
* SSL: remind administrators when manual DNS certificate renewal is due and show the latest issuance or renewal outcome.
* Translations: complete the Persian catalog, make more interface messages translatable, and validate catalogs in CI.

= 1.0.0 =
* Login reliability hardening: authentication and firewall hooks now fail open on any internal error (a bug can never lock you out of your own login) — verified across 22 login scenarios.
* Fix: the firewall no longer inspects password/credential fields, so a password containing attack-like characters can never be blocked as a false positive.
* Fix: crafted array login fields can no longer cause an error.
* Admin: single-line footer with version + links (PressPilot-style); inline (?) help tooltips (e.g. the country-code list).
* Captures any PressGuard fatal to a readable record instead of failing silently.

= 0.1.2 =
* Fix: generic login-error message no longer replaces benign notices (logout, registration, password reset) — only real authentication failures.

= 0.1.1 =
* Scanner: quarantine/delete actions for flagged files; reinstall link for modified core files.
* Login: role-based 2FA enforcement with grace period; per-account lockout; breached-password notice; the 2FA code field now only appears for users who have 2FA.
* Firewall: learning-mode auto-allowlist to reduce false positives; behavioural per-IP risk scoring.
* New: Live Traffic logging/viewer; GeoLite2 (.mmdb) country lookup; Cloudflare Bot Fight Mode; plugin icon.
* Quality: PHPUnit test suite; PHPCS (WordPress) and PHPStan (level 5) clean; expanded translations (fa, de, ru, ar, hi).

= 0.1.0 =
* Initial release: firewall (basic + extended), login protection + TOTP 2FA, hardening, malware & integrity scanning, audit, file permissions, roles & access, activity log, SSL/ACME issuance, Cloudflare integration, alerts, country blocking, behavioural risk scoring, import/export, setup wizard, and WooCommerce/Elementor/Gutenberg/cache/PressPilot compatibility.
