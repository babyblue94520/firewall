package pers.clare.firewall.service;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FirewallServiceAddRulesTest {

    @Test
    void named_protected_paths_apply_until_they_are_removed() {
        FirewallService service = new FirewallService();
        FirewallRequest request = new FirewallRequest("GET", "/admin/users", "", null, "192.0.2.1", null);
        FirewallProperties properties = new FirewallProperties();
        properties.setProtectedPaths(new String[]{"/admin/**"});
        service.add("local", properties);
        assertEquals(FirewallReason.PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, service.parse(request).reason());
        service.remove("local");
        assertEquals(FirewallReason.PASSED, service.parse(request).reason());
    }

    @Test
    void add_replaces_the_same_name_and_keeps_every_other_rule() {
        FirewallService service = new FirewallService();
        service.add(Map.of("local", blocked("192.0.2.1"), "cloud", blocked("192.0.2.2")));

        service.add("cloud", blocked("192.0.2.5"));
        assertTrue(isBlocked(service, "192.0.2.1"));
        assertFalse(isBlocked(service, "192.0.2.2"));
        assertTrue(isBlocked(service, "192.0.2.5"));

        service.add("cloud", new FirewallProperties());
        assertFalse(isBlocked(service, "192.0.2.5"));
        assertTrue(isBlocked(service, "192.0.2.1"));
    }

    @Test
    void add_keeps_a_rule_while_another_name_still_contains_it() {
        FirewallService service = new FirewallService();
        service.add(Map.of("local", blocked("192.0.2.1"), "cloud", blocked("192.0.2.1")));
        service.add("cloud", blocked("192.0.2.2"));
        assertTrue(isBlocked(service, "192.0.2.1"));
        service.add("local", blocked("192.0.2.3"));
        assertFalse(isBlocked(service, "192.0.2.1"));
    }

    @Test
    void add_replaces_path_groups_of_the_same_name() {
        FirewallService service = new FirewallService();
        FirewallRequest request = new FirewallRequest("GET", "/reports", "", null, "192.0.2.1", null);
        service.add("cloud", group("198.51.100.0/24"));
        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(service.parse(request)));
        service.add("cloud", group("192.0.2.0/24"));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(request)));
    }

    @Test
    void add_rejects_an_invalid_batch_without_changing_any_rule() {
        FirewallService service = new FirewallService();
        service.add("local", blocked("192.0.2.1"));
        for (FirewallProperties invalid : new FirewallProperties[]{blocked("regex:.*"), null}) {
            Map<String, FirewallProperties> batch = new LinkedHashMap<>();
            batch.put("local", blocked("192.0.2.2"));
            batch.put("cloud", invalid);
            assertThrows(IllegalArgumentException.class, () -> service.add(batch));
        }
        assertThrows(IllegalArgumentException.class, () -> service.add(null, blocked("192.0.2.2")));
        assertThrows(IllegalArgumentException.class, () -> service.add("local", null));
        assertThrows(IllegalArgumentException.class, () -> service.add(" ", blocked("192.0.2.2")));
        // A failed batch must not surface in a later update either.
        service.add("other", blocked("192.0.2.3"));
        assertTrue(isBlocked(service, "192.0.2.1"));
        assertFalse(isBlocked(service, "192.0.2.2"));
    }

    @Test
    void add_keeps_its_own_copy() {
        FirewallService service = new FirewallService();
        FirewallProperties local = blocked("192.0.2.1");
        service.add("local", local);
        local.getBlockedClientIps()[0] = "192.0.2.2";
        service.add("cloud", blocked("192.0.2.3"));
        assertTrue(isBlocked(service, "192.0.2.1"));
        assertFalse(isBlocked(service, "192.0.2.2"));
    }

    @Test
    void remove_drops_only_the_named_rules() {
        FirewallService service = new FirewallService();
        FirewallProperties cloud = group("198.51.100.0/24");
        cloud.setBlockedClientIps(new String[]{"192.0.2.2", "192.0.2.3"});
        service.add(Map.of("local", blocked("192.0.2.2"), "cloud", cloud));
        FirewallRequest request = new FirewallRequest("GET", "/reports", "", null, "192.0.2.1", null);
        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(service.parse(request)));

        assertTrue(service.remove("cloud"));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(request)));
        assertFalse(isBlocked(service, "192.0.2.3"));
        assertTrue(isBlocked(service, "192.0.2.2"));

        assertFalse(service.remove("cloud"));
        assertFalse(service.remove("unknown"));
        assertFalse(service.remove(null));
        assertTrue(isBlocked(service, "192.0.2.2"));

        service.add("cloud", blocked("192.0.2.5"));
        assertTrue(isBlocked(service, "192.0.2.5"));
        assertFalse(isBlocked(service, "192.0.2.3"));
    }

    private static boolean isBlocked(FirewallService service, String ip) {
        return service.parse(new FirewallRequest("GET", "/", "", null, ip, null)).reason() == FirewallReason.CLIENT_IP_BLOCKED;
    }

    private static FirewallProperties blocked(String ip) {
        FirewallProperties properties = new FirewallProperties();
        properties.setBlockedClientIps(new String[]{ip});
        return properties;
    }

    private static FirewallProperties group(String cidr) {
        FirewallProperties properties = new FirewallProperties();
        properties.setPathGroups(new FirewallProperties.PathGroup[]{
                new FirewallProperties.PathGroup(new String[]{"/reports"}, null, new String[]{cidr}, null)});
        return properties;
    }

    @Test
    void add_loads_protected_path_remote_ips_separately() {
        FirewallProperties properties = new FirewallProperties();
        properties.setProtectedPaths(new String[]{"/admin"});
        properties.setProtectedPathClientIps(new String[]{"192.168.1.10"});
        properties.setProtectedPathRemoteIps(new String[]{"10.0.0.10"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(FirewallReason.PASSED, firewallService.parse(
                new FirewallRequest("GET", "/admin", "", null, "192.168.1.10", "10.0.0.10")).reason());
        assertEquals(FirewallReason.PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED, firewallService.parse(
                new FirewallRequest("GET", "/admin", "", null, "192.168.1.10", "192.168.1.10")).reason());
    }

    @Test
    void origin_without_scheme_is_invalid_even_if_the_host_is_listed() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"127.0.0.1"});
        properties.setAllowedOrigins(new String[]{"localhost:8080"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(FirewallReason.ORIGIN_INVALID, firewallService.parse(
                new FirewallRequest(null, "/", "http://service.local/api", "localhost:8080", "127.0.0.1", null)).reason());
        assertEquals(FirewallReason.CROSS_ORIGIN, firewallService.parse(
                new FirewallRequest(null, "/", "http://service.local/api", "http://localhost:8080", "127.0.0.1", null)).reason());
    }

    @Test
    void null_path_is_denied_with_ignored_subtree() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"127.0.0.1"});
        properties.setIgnoredPaths(new String[]{"/assets/**"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, null, "", "", "127.0.0.1", null))));
    }
}
