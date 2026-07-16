package pers.clare.firewall;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FirewallServiceUnitTest {

    @Test
    void block_rule_has_priority_over_allow_rule() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"127.0.0.1"});
        properties.setBlockIp(new String[]{"127.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertEquals(FirewallType.DENIED, firewallService.parse("/", "", "", "127.0.0.1"));
    }

    @Test
    void allow_remote_ip_requires_both_client_and_remote_ip_to_match() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"192.168.1.10"});
        properties.setAllowRemoteIp(new String[]{"10.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertEquals(FirewallType.ALLOWED, firewallService.parse("/", "", "", "192.168.1.10", "10.0.0.1"));
        assertEquals(FirewallType.DENIED, firewallService.parse("/", "", "", "192.168.1.10", "10.0.0.2"));
        assertEquals(FirewallType.DENIED, firewallService.parse("/", "", "", "192.168.1.11", "10.0.0.1"));
    }

    @Test
    void defend_path_returns_defend_denied_for_untrusted_ip() {
        FirewallProperties properties = new FirewallProperties();
        properties.setDefendPath(new String[]{"regex:^/admin(/.*)?$"});
        properties.setDefendAllowIp(new String[]{"127.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertEquals(FirewallType.DEFEND_PATH_DENIED, firewallService.parse("/admin/users", "", "", "192.168.1.10"));
        assertEquals(FirewallType.ALLOWED, firewallService.parse("/admin/users", "", "", "127.0.0.1"));
    }

    @Test
    void cross_domain_ignore_path_returns_ignore_path_cross_access() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"127.0.0.1"});
        properties.setAllowCrossDomain(new String[]{"frontend.example.com"});
        properties.setIgnorePath(new String[]{"regex:^/assets/.*$"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertEquals(
                FirewallType.IGNORED_PATH_CROSS_ORIGIN_ALLOWED,
                firewallService.parse("/assets/app.js", "https://api.example.com/assets/app.js", "https://frontend.example.com", "127.0.0.1")
        );
    }

    @Test
    void reset_replaces_existing_rules() {
        FirewallProperties initial = new FirewallProperties();
        initial.setAllowIp(new String[]{"127.0.0.1"});

        FirewallProperties replacement = new FirewallProperties();
        replacement.setAllowIp(new String[]{"10.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(initial);

        assertEquals(FirewallType.ALLOWED, firewallService.parse("/", "", "", "127.0.0.1"));
        assertEquals(FirewallType.DENIED, firewallService.parse("/", "", "", "10.0.0.1"));

        firewallService.reset(replacement);

        assertEquals(FirewallType.DENIED, firewallService.parse("/", "", "", "127.0.0.1"));
        assertEquals(FirewallType.ALLOWED, firewallService.parse("/", "", "", "10.0.0.1"));
    }

    @Test
    void reset_without_properties_clears_all_rules() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"127.0.0.1"});
        properties.setBlockIp(new String[]{"10.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        firewallService.reset();

        assertEquals(FirewallType.ALLOWED, firewallService.parse("/", "", "", "127.0.0.1"));
        assertEquals(FirewallType.ALLOWED, firewallService.parse("/", "", "", "10.0.0.1"));
    }
}
