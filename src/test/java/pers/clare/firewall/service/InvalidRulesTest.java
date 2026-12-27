package pers.clare.firewall.service;

import org.junit.jupiter.api.Test;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallProperties.PathGroup;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;

import java.util.List;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.*;

class InvalidRulesTest {
    private final FirewallService service = new FirewallService();

    private void expectInvalid(FirewallProperties properties, String messageStart) {
        String message = assertThrows(IllegalArgumentException.class, () -> service.add("cloud", properties)).getMessage();
        assertTrue(message.startsWith("Invalid rule set cloud, " + messageStart), message);
    }

    private void expectInvalid(BiConsumer<FirewallProperties, String[]> list, String key, String... values) {
        FirewallProperties properties = new FirewallProperties();
        list.accept(properties, values);
        expectInvalid(properties, key + ": ");
    }

    @Test
    void path_rules_that_can_never_match_are_rejected() {
        for (String rule : new String[]{null, "", " ", "admin", "regex:^/admin", " /admin", "/admin ", "//admin", "/a//b",
                "/a;b", "/a\\b", "/%61dmin", "/a%20b", "/./a", "/a/..", "/a/../**", "/a\tb"}) {
            expectInvalid(FirewallProperties::setProtectedPaths, "protected-paths", "/ok", rule);
            expectInvalid(FirewallProperties::setIgnoredPaths, "ignored-paths", rule);
            FirewallProperties group = new FirewallProperties();
            group.setPathGroups(new PathGroup[]{new PathGroup(new String[]{rule}, null, new String[]{"192.0.2.1"}, null)});
            expectInvalid(group, "path-groups[0]: ");
        }
    }

    @Test
    void empty_allowlists_allow_every_address() {
        FirewallProperties valid = new FirewallProperties();
        valid.setAllowedClientIps(new String[]{"192.0.2.1"});
        service.add("cloud", valid);
        FirewallRequest other = new FirewallRequest("GET", "/admin", null, null, "192.0.2.2", null);
        assertEquals(FirewallReason.CLIENT_IP_NOT_ALLOWED, service.parse(other).reason());

        FirewallProperties empty = new FirewallProperties();
        empty.setAllowedClientIps(new String[0]);
        empty.setAllowedRemoteIps(new String[0]);
        empty.setBlockedClientIps(new String[0]);
        empty.setBlockedRemoteIps(new String[0]);
        empty.setProtectedPaths(new String[0]);
        empty.setProtectedPathClientIps(new String[0]);
        empty.setIgnoredPaths(new String[0]);
        empty.setAllowedOrigins(new String[0]);
        empty.setPathGroups(new PathGroup[0]);
        service.add("cloud", empty);
        assertEquals(FirewallReason.PASSED, service.parse(other).reason());

        // An empty list does not lift the restriction of another rule set.
        service.add("local", valid);
        assertEquals(FirewallReason.CLIENT_IP_NOT_ALLOWED, service.parse(other).reason());
        service.remove("local");

        // Protected paths still need a client list. An empty peer list only skips the peer check.
        empty.setProtectedPaths(new String[]{"/admin"});
        empty.setProtectedPathRemoteIps(new String[0]);
        service.add("cloud", empty);
        assertEquals(FirewallReason.PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, service.parse(other).reason());
        empty.setProtectedPathClientIps(new String[]{"192.0.2.2"});
        service.add("cloud", empty);
        assertEquals(FirewallReason.PASSED, service.parse(other).reason());
    }

    @Test
    void messages_locate_the_invalid_rule() {
        expectInvalid(FirewallProperties::setBlockedRemoteIps, "blocked-remote-ips", "10.0.0.0/33");
        expectInvalid(FirewallProperties::setAllowedOrigins, "allowed-origins", "bad_host");
        PathGroup valid = new PathGroup(new String[]{"/a"}, null, new String[]{"192.0.2.1"}, null);
        FirewallProperties properties = new FirewallProperties();
        for (PathGroup invalid : List.of(
                new PathGroup(new String[]{"/a"}, null, null, new String[]{"10.0.0.0/33"}),
                new PathGroup(new String[]{"/a"}, null, new String[]{"192.0.2.1"}, new String[]{"x"}))) {
            properties.setPathGroups(new PathGroup[]{valid, invalid});
            expectInvalid(properties, "path-groups[1]: allowed-remote-ips: ");
        }
    }
}
