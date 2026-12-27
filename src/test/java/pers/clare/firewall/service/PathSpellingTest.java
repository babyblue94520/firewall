package pers.clare.firewall.service;

import org.junit.jupiter.api.Test;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallProperties.PathGroup;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pers.clare.firewall.vo.FirewallReason.*;

class PathSpellingTest {
    private static final String[] UNSAFE = {
            "/admin;x=1/users", "/account/list;.js", "/admin%3Bx/users", "/admin%2Fusers", "/admin%5cusers", "/admin\\users",
            "//admin/users", "/x/../admin/users", "/x/%2E%2e/admin/users", "/./admin", "/admin/..", "/admin/.",
            "/%2561dmin/users", "/100%", "/a%2", "/a%zz", "/a%00", "/a%0d%0a", "/a%7F", "/%C0%AFadmin", "/%E4%B8",
            null, "", " ", "*", "admin/users", " /admin", "%2Fadmin", "http://host/admin", "/admin?x=1", "/admin#x", "/?"};

    private static FirewallReason check(FirewallProperties properties, String path) {
        FirewallService service = new FirewallService();
        service.add("local", properties);
        return service.parse(new FirewallRequest("GET", path, null, null, "192.0.2.1", null)).reason();
    }

    @Test
    void escaped_spellings_match_the_same_rules_as_plain_paths() {
        FirewallProperties properties = new FirewallProperties();
        properties.setProtectedPaths(new String[]{"/admin/**", "/報表/*"});
        properties.setIgnoredPaths(new String[]{"/**/*.js"});
        properties.setPathGroups(new PathGroup[]{
                new PathGroup(new String[]{"/reports"}, new String[]{"POST"}, new String[]{"192.0.2.1"}, null)});
        for (String path : new String[]{"/admin/users", "/%61dmin/users", "/%61%64min", "/admin/a%20b.js",
                "/報表/1", "/%E5%A0%B1%E8%A1%A8/1", "/%e5%a0%b1表/1"}) {
            assertEquals(PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, check(properties, path), path);
        }
        assertEquals(PATH_GROUP_METHOD_NOT_ALLOWED, check(properties, "/r%65ports"));
        assertEquals(IGNORED_PATH, check(properties, "/app%2Ejs"));
        for (String path : new String[]{"/files/%E4%B8%AD.pdf", "/a+b", "/.well-known/x", "/a..b", "/...", "/x/", "/admin%3Fx", "/admin%23x"}) {
            assertEquals(PASSED, check(properties, path), path);
        }
    }

    @Test
    void unsafe_paths_are_denied_when_any_rule_uses_paths() {
        FirewallProperties protectedPaths = new FirewallProperties();
        protectedPaths.setProtectedPaths(new String[]{"/admin/**"});
        FirewallProperties ignoredPaths = new FirewallProperties();
        ignoredPaths.setIgnoredPaths(new String[]{"/**/*.js"});
        FirewallProperties groups = new FirewallProperties();
        groups.setPathGroups(new PathGroup[]{new PathGroup(new String[]{"/admin"}, null, new String[]{"192.0.2.1"}, null)});
        for (String path : UNSAFE) {
            assertEquals(PATH_INVALID, check(protectedPaths, path), path);
            assertEquals(PATH_INVALID, check(ignoredPaths, path), path);
            assertEquals(PATH_INVALID, check(groups, path), path);
            assertEquals(PASSED, check(new FirewallProperties(), path), path);
        }
        protectedPaths.setBlockedClientIps(new String[]{"192.0.2.1"});
        assertEquals(CLIENT_IP_BLOCKED, check(protectedPaths, "//admin"));
    }
}
