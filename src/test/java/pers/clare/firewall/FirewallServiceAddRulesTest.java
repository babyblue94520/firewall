package pers.clare.firewall;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallServiceAddRulesTest {

    @Test
    void add_rules_loads_defend_allow_remote_ip_from_dedicated_property() {
        FirewallProperties properties = new FirewallProperties();
        properties.setDefendAllowIp(new String[]{"192.168.1.10"});
        properties.setDefendAllowRemoteIp(new String[]{"10.0.0.10"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertTrue(firewallService.getDefendAllowRemoteIp().match("10.0.0.10"));
        assertFalse(firewallService.getDefendAllowRemoteIp().match("192.168.1.10"));
    }

    @Test
    void firewall_rule_match_returns_false_for_null_input() {
        FirewallRule firewallRule = new FirewallRule("regex:^/admin(/.*)?$");

        assertFalse(firewallRule.match(null));
    }

    @Test
    void parse_handles_origin_without_scheme() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"127.0.0.1"});
        properties.setAllowCrossDomain(new String[]{"localhost:8080"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertDoesNotThrow(() -> firewallService.parse("/", "http://service.local/api", "localhost:8080", "127.0.0.1"));
        assertEquals(FirewallType.CROSS_ORIGIN_ALLOWED, firewallService.parse("/", "http://service.local/api", "localhost:8080", "127.0.0.1"));
    }

    @Test
    void parse_handles_null_path_when_regex_ignore_rule_exists() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowIp(new String[]{"127.0.0.1"});
        properties.setIgnorePath(new String[]{"regex:^/assets/.*$"});

        FirewallService firewallService = new FirewallService();
        firewallService.addRules(properties);

        assertDoesNotThrow(() -> firewallService.parse(null, "", "", "127.0.0.1"));
        assertEquals(FirewallType.ALLOWED, firewallService.parse(null, "", "", "127.0.0.1"));
    }
}
