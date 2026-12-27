package pers.clare.firewall.service;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.TestRules;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallProperties.PathGroup;


import static org.junit.jupiter.api.Assertions.*;
import static pers.clare.firewall.TestOutcome.*;

class PathGroupTest {
    private static final String CLIENT = "192.0.2.1";
    private static final String PROXY = "10.0.0.1";
    private static final String[] PATHS = {"/admin"};
    private static final PathGroup READ = new PathGroup(PATHS, new String[]{"GET"}, new String[]{CLIENT}, null);

    private static FirewallProperties groups(PathGroup... groups) {
        FirewallProperties properties = new FirewallProperties();
        properties.setPathGroups(groups);
        return properties;
    }

    @Test
    void missing_or_unlisted_methods_are_denied_only_on_scoped_paths() {
        FirewallService service = new FirewallService();
        service.add("test", groups(READ));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", CLIENT, null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", CLIENT, PROXY))));
        for (String method : new String[]{null, "", "GET ", "get", "HEAD", "POST", "OPTIONS"}) {
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(method, "/admin", "", "", CLIENT, PROXY))));
        }
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", CLIENT, null))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", CLIENT, PROXY))));
    }

    @Test
    void overlapping_rules_require_every_applicable_address_list_in_either_order() {
        PathGroup baseline = new PathGroup(new String[]{"/admin/**"}, null, null, new String[]{PROXY});
        PathGroup admins = new PathGroup(PATHS, new String[]{"GET", "POST"}, new String[]{"192.0.2.0/24"}, null);
        for (FirewallProperties properties : new FirewallProperties[]{groups(baseline, admins, READ), groups(READ, admins, baseline)}) {
            FirewallService service = new FirewallService();
            service.add("test", properties);
            assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", CLIENT, PROXY))));
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", "192.0.2.9", PROXY))));
            assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/admin", "", "", "192.0.2.9", PROXY))));
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/admin", "", "", CLIENT, null))));
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("PUT", "/admin", "", "", CLIENT, PROXY))));
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin/logs", "", "", CLIENT, null))));
            assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin/logs", "", "", CLIENT, PROXY))));
        }
    }

    @Test
    void empty_allowlists_deny_and_ignored_paths_do_not_override_groups() {
        FirewallService service = new FirewallService();
        TestRules.add(service, FirewallProperties::setIgnoredPaths, "/admin");
        service.add("test", groups(new PathGroup(PATHS, null, null, null)));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", CLIENT, null))));
        service.add("test", groups(new PathGroup(PATHS, null, new String[]{"0.0.0.0/0"}, null)));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", " ", null))));
        assertEquals(IGNORED_PATH_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", CLIENT, null))));
    }

    @Test
    void invalid_group_rejects_the_whole_batch_for_new_and_existing_names() {
        FirewallService service = new FirewallService();
        service.add("base", groups(READ));
        for (PathGroup invalid : new PathGroup[]{null, new PathGroup(null, null, null, null),
                new PathGroup(new String[]{"/private*"}, null, null, null),
                new PathGroup(new String[]{"/admin/**/edit"}, null, null, null),
                new PathGroup(new String[]{" "}, null, null, null),
                new PathGroup(PATHS, new String[]{}, null, null),
                new PathGroup(PATHS, new String[]{"get post"}, null, null),
                new PathGroup(PATHS, new String[]{"*"}, null, null),
                new PathGroup(PATHS, null, new String[]{""}, new String[]{PROXY}),
                new PathGroup(PATHS, null, new String[]{CLIENT}, new String[0]),
                new PathGroup(PATHS, null, new String[]{"192.0.2.0/33"}, null),
                new PathGroup(PATHS, null, null, new String[]{"regex:["})}) {
            FirewallProperties batch = groups(READ, invalid);
            batch.setBlockedClientIps(new String[]{CLIENT});
            assertThrows(IllegalArgumentException.class, () -> service.add("test", batch));
            assertThrows(IllegalArgumentException.class, () -> service.add("base", batch));
            assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", "", "", CLIENT, PROXY))));
            assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/admin", "", "", CLIENT, PROXY))));
        }
    }

    @Test
    void updates_do_not_retain_input_arrays() {
        String[] paths = {"/admin"};
        FirewallProperties additions = groups(new PathGroup(paths, null, new String[]{"192.0.2.2"}, null));
        FirewallService service = new FirewallService();
        service.add("base", groups(READ));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", CLIENT, PROXY))));
        service.add("test", additions);
        paths[0] = "/other";
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", CLIENT, PROXY))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/other", "", "", CLIENT, PROXY))));
        service.remove("base");
        service.remove("test");
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", CLIENT, null))));
    }

    @Test
    void reports_only_the_first_rejection() {
        FirewallService service = new FirewallService();
        service.add("base", groups(READ));
        TestRules.add(service, FirewallProperties::setBlockedClientIps, "192.0.2.5");
        TestRules.add(service, FirewallProperties::setAllowedClientIps, "192.0.2.0/24");
        TestRules.add(service, FirewallProperties::setProtectedPaths, "/legacy");
        TestRules.add(service, FirewallProperties::setIgnoredPaths, "/ignored");
        TestRules.add(service, FirewallProperties::setAllowedOrigins, "other.example");
        String origin = "https://ui.example";
        assertEquals(DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", origin, "192.0.2.5", null))));
        assertEquals(DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", origin, PROXY, null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/legacy", "", origin, CLIENT, null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", origin, CLIENT, null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", origin, "192.0.2.2", PROXY))));
        assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", origin, CLIENT, null))));
        assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "https://ui.example/path", CLIENT, null))));
        TestRules.add(service, FirewallProperties::setAllowedOrigins, "ui.example");
        assertEquals(IGNORED_PATH_CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/ignored", "", origin, CLIENT, null))));
        assertEquals(IGNORED_PATH_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/ignored", "", "", CLIENT, null))));
        assertEquals(CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", origin, CLIENT, null))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", CLIENT, null))));
    }
}
