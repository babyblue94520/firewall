package pers.clare.firewall;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallRuleTest {

    @Test
    void matches_fixed_rule_exactly() {
        FirewallRule firewallRule = new FirewallRule("/admin");

        assertTrue(firewallRule.match("/admin"));
        assertFalse(firewallRule.match("/admin/users"));
    }

    @Test
    void matches_regex_rule_by_pattern() {
        FirewallRule firewallRule = new FirewallRule("regex:^/admin(/.*)?$");

        assertTrue(firewallRule.match("/admin"));
        assertTrue(firewallRule.match("/admin/users"));
        assertFalse(firewallRule.match("/user/admin"));
    }

    @Test
    void supports_mixed_fixed_and_regex_rules() {
        FirewallRule firewallRule = new FirewallRule("/health", "regex:^/assets/.*$");

        assertTrue(firewallRule.match("/health"));
        assertTrue(firewallRule.match("/assets/app.js"));
        assertFalse(firewallRule.match("/actuator/health"));
    }
}
