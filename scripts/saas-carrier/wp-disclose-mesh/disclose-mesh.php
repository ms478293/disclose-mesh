<?php
/**
 * Plugin Name:       DISCLOSE-MESH Receiver
 * Plugin URI:        https://disclose-mesh.example
 * Description:       Subscribes this WordPress site to coordinated security
 *                    advisories under the DISCLOSE-MESH protocol. If an
 *                    attributed researcher publishes a manifest naming this
 *                    site's domain, the site administrator is notified via
 *                    admin notice + email.
 * Version:           0.1.0
 * Author:            DISCLOSE-MESH project
 * License:           MIT
 */

if (!defined('ABSPATH')) exit;

const DM_FEED_URL_OPT = 'dm_feed_url';
const DM_LAST_CHECK   = 'dm_last_check';
const DM_LAST_HIT     = 'dm_last_hit';
const DM_INTERVAL     = 'twicedaily';

register_activation_hook(__FILE__, function() {
    if (!wp_next_scheduled('dm_check_event')) {
        wp_schedule_event(time() + 60, DM_INTERVAL, 'dm_check_event');
    }
    if (!get_option(DM_FEED_URL_OPT)) {
        update_option(DM_FEED_URL_OPT, 'https://disclose-mesh.example/feed/v1.json');
    }
});
register_deactivation_hook(__FILE__, function() {
    wp_clear_scheduled_hook('dm_check_event');
});

add_action('dm_check_event', 'dm_check_feed');

function dm_check_feed() {
    $url = get_option(DM_FEED_URL_OPT);
    if (!$url) return;
    $resp = wp_remote_get($url, ['timeout' => 15]);
    if (is_wp_error($resp)) return;
    $body = wp_remote_retrieve_body($resp);
    $j = json_decode($body, true);
    if (!is_array($j) || empty($j['index'])) return;

    $home = wp_parse_url(home_url(), PHP_URL_HOST);
    if (!$home) return;
    $home_hash = hash('sha256', strtolower($home));
    update_option(DM_LAST_CHECK, time());

    foreach ($j['index'] as $entry) {
        if (!empty($entry['domain_hash']) && $entry['domain_hash'] === $home_hash) {
            update_option(DM_LAST_HIT, [
                'when' => time(),
                'manifest' => $entry['manifest'] ?? '',
                'token_url' => $entry['token_url'] ?? '',
            ]);
            $admin = get_option('admin_email');
            wp_mail($admin,
                'Security advisory pending for ' . $home,
                "An attributed independent researcher has published a coordinated security advisory referencing your site.\n\n"
                ."Researcher manifest: " . ($entry['manifest'] ?? '') . "\n"
                ."Token URL:           " . ($entry['token_url'] ?? '') . "\n\n"
                ."To receive your finding: prove domain ownership via DNS-TXT challenge at the token URL, then have a senior contact (CISO/CTO/owner) email security@ from a domain-bound mailbox.\n\n"
                ."— DISCLOSE-MESH Receiver plugin"
            );
            break;
        }
    }
}

add_action('admin_notices', function() {
    $hit = get_option(DM_LAST_HIT);
    if (!is_array($hit) || empty($hit['token_url'])) return;
    echo '<div class="notice notice-warning"><p><strong>DISCLOSE-MESH:</strong> '
        . 'a coordinated security advisory has been published referencing this site. '
        . '<a href="' . esc_url($hit['token_url']) . '" target="_blank" rel="noopener">View token URL</a> · '
        . '<a href="' . esc_url($hit['manifest']) . '" target="_blank" rel="noopener">Manifest</a>.</p></div>';
});

add_action('admin_menu', function() {
    add_options_page('DISCLOSE-MESH', 'DISCLOSE-MESH', 'manage_options', 'disclose-mesh', function() {
        if (!current_user_can('manage_options')) return;
        if (!empty($_POST['dm_feed_url']) && check_admin_referer('dm_save')) {
            update_option(DM_FEED_URL_OPT, esc_url_raw(wp_unslash($_POST['dm_feed_url'])));
            echo '<div class="updated"><p>Saved.</p></div>';
        }
        $url = esc_attr(get_option(DM_FEED_URL_OPT));
        $last = (int) get_option(DM_LAST_CHECK);
        echo '<div class="wrap"><h1>DISCLOSE-MESH Receiver</h1><form method="post">';
        wp_nonce_field('dm_save');
        echo '<p><label>Feed URL: <input style="width:480px" name="dm_feed_url" value="' . $url . '"></label></p>';
        echo '<p>Last check: ' . ($last ? esc_html(gmdate('c', $last)) : 'never') . '</p>';
        submit_button('Save');
        echo '</form></div>';
    });
});
