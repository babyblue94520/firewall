import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;

import java.util.Map;

import static pers.clare.firewall.vo.FirewallReason.*;

/** Run with the Firewall JAR and JDK 17 or later. No server or network required. */
public class FirewallExample {
    public static void main(String[] args) {
        var service = new FirewallService();
        var local = new FirewallProperties();
        local.setIgnoredPaths(new String[]{"/health"});
        local.setPathGroups(new FirewallProperties.PathGroup[]{
                new FirewallProperties.PathGroup(new String[]{"/reports/**"}, new String[]{"GET"},
                        new String[]{"192.0.2.0/24"}, null)
        });
        service.add(Map.of("local", local, "database", blocked("192.0.2.8")));

        expect(service, "GET", "/reports/1", "192.0.2.7", PASSED, null);
        expect(service, "POST", "/reports/1", "192.0.2.7", PATH_GROUP_METHOD_NOT_ALLOWED, "local");
        expect(service, "GET", "/reports/1", "198.51.100.1", PATH_GROUP_CLIENT_IP_NOT_ALLOWED, "local");
        expect(service, "GET", "/health", "192.0.2.8", CLIENT_IP_BLOCKED, "database");
        expect(service, "GET", "/health", "192.0.2.7", IGNORED_PATH, "local");

        service.add("database", blocked("192.0.2.7"));
        expect(service, "GET", "/health", "192.0.2.8", IGNORED_PATH, "local");
        expect(service, "GET", "/health", "192.0.2.7", CLIENT_IP_BLOCKED, "database");
        try {
            service.add("database", blocked("192.0.2.0/33"));
            throw new AssertionError("Invalid prefix accepted");
        } catch (IllegalArgumentException expected) {
            // The last valid rules must still apply.
        }
        expect(service, "GET", "/health", "192.0.2.7", CLIENT_IP_BLOCKED, "database");
        service.remove("database");
        expect(service, "GET", "/health", "192.0.2.7", IGNORED_PATH, "local");
        System.out.println("All checks passed.");
    }

    private static FirewallProperties blocked(String cidr) {
        var properties = new FirewallProperties();
        properties.setBlockedClientIps(new String[]{cidr});
        return properties;
    }

    private static void expect(FirewallService service, String method, String path, String client,
                               FirewallReason reason, String ruleSetName) {
        FirewallResult expected = new FirewallResult(reason, ruleSetName);
        FirewallResult result = service.parse(new FirewallRequest(method, path, null, null, client, "127.0.0.1"));
        if (!result.equals(expected)) {
            throw new AssertionError(method + " " + path + " expected " + expected + ", got " + result);
        }
    }
}
