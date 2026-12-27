package pers.clare.firewall.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallProperties.PathGroup;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static pers.clare.firewall.vo.FirewallReason.*;

class FirewallResultTest {
    private static final String URL = "https://api.example/";
    private static final String CLIENT = "192.0.2.1";
    private static final String PEER = "10.0.0.1";
    private final FirewallProperties local = new FirewallProperties();
    private final FirewallProperties cloud = new FirewallProperties();
    private FirewallService service;

    @BeforeEach
    void setUp() {
        service = new FirewallService();
    }

    private void load() {
        Map<String, FirewallProperties> ruleSets = new LinkedHashMap<>();
        ruleSets.put("local", local);
        ruleSets.put("cloud", cloud);
        service.add(ruleSets);
    }

    private void expect(FirewallReason reason, String ruleSetName, FirewallRequest request) {
        assertEquals(new FirewallResult(reason, ruleSetName), service.parse(request));
    }

    private static FirewallRequest request(String method, String path, String origin, String clientIp, String remoteIp) {
        return new FirewallRequest(method, path, URL, origin, clientIp, remoteIp);
    }

    @Test
    void ordinary_requests_have_no_deciding_rule() {
        expect(PASSED, null, request("GET", "/", null, CLIENT, PEER));
        local.setAllowedClientIps(new String[]{CLIENT});
        load();
        expect(PASSED, null, request("GET", "/", null, CLIENT, PEER));
    }

    @Test
    void origins_are_checked_only_if_allowed_origins_exist() {
        String[] origins = {"https://other.example", "null", "bad", ""};
        for (String origin : origins) expect(PASSED, null, request("GET", "/", origin, CLIENT, PEER));
        local.setAllowedOrigins(new String[0]);
        load();
        for (String origin : origins) expect(PASSED, null, request("GET", "/", origin, CLIENT, PEER));
        cloud.setBlockedClientIps(new String[]{"203.0.113.1"});
        cloud.setIgnoredPaths(new String[]{"/health"});
        load();
        for (String origin : origins) {
            expect(PASSED, null, request("GET", "/", origin, CLIENT, PEER));
            expect(IGNORED_PATH, "cloud", request("GET", "/health", origin, CLIENT, PEER));
        }
        expect(CLIENT_IP_BLOCKED, "cloud", request("GET", "/", "https://other.example", "203.0.113.1", PEER));
        cloud.setAllowedOrigins(new String[]{"app.example"});
        load();
        expect(ORIGIN_NOT_ALLOWED, null, request("GET", "/", "https://other.example", CLIENT, PEER));
        expect(ORIGIN_INVALID, null, request("GET", "/", "bad", CLIENT, PEER));
        service.remove("cloud");
        expect(PASSED, null, request("GET", "/", "https://other.example", CLIENT, PEER));
    }

    @Test
    void blocklists_name_the_matching_rule_set() {
        local.setBlockedClientIps(new String[]{"198.51.100.1"});
        cloud.setBlockedClientIps(new String[]{"203.0.113.0/24"});
        cloud.setBlockedRemoteIps(new String[]{"10.9.0.0/16"});
        load();
        expect(CLIENT_IP_BLOCKED, "local", request("GET", "/", null, "198.51.100.1", PEER));
        expect(CLIENT_IP_BLOCKED, "cloud", request("GET", "/", null, "203.0.113.7", PEER));
        expect(CLIENT_IP_BLOCKED, "cloud", request("GET", "/", null, "[::ffff:203.0.113.7]:80", PEER));
        expect(REMOTE_IP_BLOCKED, "cloud", request("GET", "/", null, CLIENT, "10.9.1.1"));
    }

    @Test
    void blocklists_deny_addresses_that_cannot_be_checked() {
        String[] unrecognized = {null, "", " ", "unknown", "198.51.100.1, 192.0.2.1", "198.051.100.1", "for=198.51.100.1",
                "[::1", "198.51.100", "1.2.3.4.5", "2001:db8::g"};
        String[] recognized = {CLIENT, " 192.0.2.1 ", "192.0.2.1:8080", "2001:db8::1", "[2001:db8::1]:443", "fe80::1%eth0", "::ffff:192.0.2.1"};
        for (String[] rule : new String[][]{{"198.51.100.1"}, {"198.51.100.0/24"}}) {
            local.setBlockedClientIps(rule);
            local.setBlockedRemoteIps(null);
            load();
            for (String ip : unrecognized) expect(CLIENT_IP_INVALID, null, request("GET", "/", null, ip, PEER));
            for (String ip : recognized) expect(PASSED, null, request("GET", "/", null, ip, null));
            local.setBlockedClientIps(null);
            local.setBlockedRemoteIps(rule);
            load();
            for (String ip : unrecognized) expect(REMOTE_IP_INVALID, null, request("GET", "/", null, CLIENT, ip));
            for (String ip : recognized) expect(PASSED, null, request("GET", "/", null, null, ip));
        }
    }

    @Test
    void allowlist_denials_name_the_rule_set_only_if_it_is_the_only_one() {
        local.setAllowedClientIps(new String[]{CLIENT});
        cloud.setAllowedRemoteIps(new String[]{PEER});
        load();
        expect(CLIENT_IP_NOT_ALLOWED, "local", request("GET", "/", null, "192.0.2.2", PEER));
        expect(REMOTE_IP_NOT_ALLOWED, "cloud", request("GET", "/", null, CLIENT, "10.0.0.2"));
        expect(CLIENT_IP_NOT_ALLOWED, "local", request("GET", "/", null, null, PEER));
        cloud.setAllowedClientIps(new String[]{"192.0.2.3"});
        load();
        expect(CLIENT_IP_NOT_ALLOWED, null, request("GET", "/", null, "192.0.2.2", PEER));
        expect(PASSED, null, request("GET", "/", null, "192.0.2.3", PEER));
    }

    @Test
    void protected_paths_name_the_failed_check_and_the_declaring_rule_set() {
        local.setProtectedPaths(new String[]{"/admin/**"});
        cloud.setProtectedPaths(new String[]{"/actuator/**"});
        cloud.setProtectedPathClientIps(new String[]{CLIENT});
        cloud.setProtectedPathRemoteIps(new String[]{PEER});
        load();
        expect(PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, "local", request("GET", "/admin/users", null, "192.0.2.2", PEER));
        expect(PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, "cloud", request("GET", "/actuator/env", null, "192.0.2.2", PEER));
        expect(PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED, "local", request("GET", "/admin/users", null, CLIENT, "10.0.0.2"));
        expect(PASSED, null, request("GET", "/admin/users", null, CLIENT, PEER));
    }

    @Test
    void path_groups_name_the_failed_check_and_the_responsible_rule_set() {
        local.setPathGroups(new PathGroup[]{
                new PathGroup(new String[]{"/reports/**"}, new String[]{"GET"}, new String[]{CLIENT}, null)});
        cloud.setPathGroups(new PathGroup[]{
                new PathGroup(new String[]{"/reports/private"}, null, null, new String[]{PEER}),
                new PathGroup(new String[]{"/reports/shared"}, new String[]{"PUT"}, new String[]{CLIENT}, null)});
        load();
        expect(PATH_GROUP_METHOD_NOT_ALLOWED, "local", request("POST", "/reports/1", null, CLIENT, PEER));
        expect(PATH_GROUP_METHOD_NOT_ALLOWED, null, request("POST", "/reports/shared", null, CLIENT, PEER));
        expect(PATH_GROUP_CLIENT_IP_NOT_ALLOWED, "local", request("GET", "/reports/1", null, "192.0.2.2", PEER));
        expect(PATH_GROUP_REMOTE_IP_NOT_ALLOWED, "cloud", request("GET", "/reports/private", null, CLIENT, "10.0.0.2"));
        expect(PASSED, null, request("GET", "/reports/private", null, CLIENT, PEER));
        expect(PASSED, null, request("PUT", "/reports/shared", null, CLIENT, PEER));
    }

    @Test
    void origins_and_ignored_paths_name_the_matching_rule_set() {
        local.setAllowedOrigins(new String[]{"app.example"});
        cloud.setAllowedOrigins(new String[]{"*.qa.example:8443"});
        cloud.setIgnoredPaths(new String[]{"/health"});
        load();
        expect(CROSS_ORIGIN, "local", request("GET", "/", "https://app.example", CLIENT, PEER));
        expect(CROSS_ORIGIN, "cloud", request("GET", "/", "https://ui.qa.example:8443", CLIENT, PEER));
        expect(ORIGIN_NOT_ALLOWED, null, request("GET", "/", "https://other.example", CLIENT, PEER));
        expect(ORIGIN_INVALID, null, request("GET", "/", "https://bad host", CLIENT, PEER));
        expect(IGNORED_PATH, "cloud", request("GET", "/health", null, CLIENT, PEER));
        expect(IGNORED_PATH_CROSS_ORIGIN, "cloud",
                request("GET", "/health", "https://app.example", CLIENT, PEER));
    }

    @Test
    void the_first_rule_set_is_named_and_updates_take_effect() {
        local.setBlockedClientIps(new String[]{CLIENT});
        cloud.setBlockedClientIps(new String[]{"192.0.2.0/24"});
        load();
        expect(CLIENT_IP_BLOCKED, "local", request("GET", "/", null, CLIENT, PEER));
        // Replacing a rule set keeps its position.
        service.add("local", local);
        expect(CLIENT_IP_BLOCKED, "local", request("GET", "/", null, CLIENT, PEER));
        service.remove("local");
        expect(CLIENT_IP_BLOCKED, "cloud", request("GET", "/", null, CLIENT, PEER));
    }

    @Test
    void decision_comes_from_a_required_reason() {
        for (FirewallReason reason : FirewallReason.values()) {
            assertEquals(reason.allowed(), new FirewallResult(reason, null).allowed());
        }
        assertThrows(NullPointerException.class, () -> new FirewallResult(null, null));
    }
}
