=== DISCLOSE-MESH Receiver ===
Contributors:      disclose-mesh
Tags:              security, disclosure, vulnerability, advisory
Requires at least: 6.0
Tested up to:      6.5
Requires PHP:      7.4
Stable tag:        0.1.0
License:           MIT
License URI:       https://opensource.org/licenses/MIT

Subscribe this site to coordinated security advisories from attributed researchers.

== Description ==

DISCLOSE-MESH Receiver checks a public, signed advisory feed twice daily.
If an attributed independent researcher publishes a manifest naming your site's
domain, you are notified via WordPress admin notice + email to the site admin.

The plugin DOES NOT receive findings directly. It points you to the
researcher's per-token URL where you (a) prove domain ownership via DNS-TXT
and (b) initiate contact from a domain-bound senior mailbox. Findings are
released only after both gates pass.

This is the "subscribe-once" primitive that solves the SMB long-tail
disclosure delivery problem.

== Installation ==

1. Upload `disclose-mesh` to `/wp-content/plugins/`.
2. Activate.
3. Settings → DISCLOSE-MESH (optionally change the feed URL).

== Changelog ==

= 0.1.0 =
Initial release.
