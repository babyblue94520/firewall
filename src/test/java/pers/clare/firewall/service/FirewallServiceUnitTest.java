package pers.clare.firewall.service;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.TestRules;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallServiceUnitTest {

    @Test
    void request_object_checks_missing_peer_and_reads_new_rules_on_reuse() {
        FirewallService service = new FirewallService();
        var request = new FirewallRequest("GET", "/", "", "", "192.0.2.10", null);
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(request)));
        TestRules.add(service, FirewallProperties::setAllowedRemoteIps, "10.0.0.1");
        assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(request)));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", "", "", "192.0.2.10", "10.0.0.1"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", null))));
    }

    @Test
    void blank_addresses_do_not_satisfy_configured_allow_rules() {
        FirewallService service = new FirewallService();
        FirewallService protectedService = new FirewallService();
        TestRules.add(protectedService, FirewallProperties::setProtectedPaths, "/admin");
        TestRules.add(protectedService, FirewallProperties::setProtectedPathClientIps, "0.0.0.0/0", "::/0");
        TestRules.add(protectedService, FirewallProperties::setProtectedPathRemoteIps, "0.0.0.0/0", "::/0");
        String ip = "192.0.2.10";
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", null, ""))));
        TestRules.add(service, FirewallProperties::setAllowedClientIps, "0.0.0.0/0", "::/0");
        TestRules.add(service, FirewallProperties::setAllowedRemoteIps, "0.0.0.0/0", "::/0");
        for (String missing : new String[]{null, "", " \t"}) {
            assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", missing, ip))));
            assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", ip, missing))));
            assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(protectedService.parse(new FirewallRequest(null, "/admin", "", "", missing, ip))));
            assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(protectedService.parse(new FirewallRequest(null, "/admin", "", "", ip, missing))));
        }
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "", "", ip, ip))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(protectedService.parse(new FirewallRequest(null, "/admin", "", "", ip, ip))));
    }

    @Test
    void origin_without_a_target_url_requires_cross_origin_permission() {
        FirewallService service = serviceWithUnrelatedRule();
        String origin = "https://ui.example";
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", null, null, "192.0.2.10", null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", null, origin, "192.0.2.10", null))));
        TestRules.add(service, FirewallProperties::setAllowedOrigins, "ui.example");
        assertEquals(TestOutcome.CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", null, origin, "192.0.2.10", null))));
    }

    @Test
    void same_host_and_port_still_requires_the_same_scheme() {
        FirewallService service = serviceWithUnrelatedRule();
        String url = "https://ui.example:8443";
        String origin = "http://ui.example:8443";
        String ip = "192.0.2.10";
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, origin, ip, ip))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, url, ip, null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "ui.example:8443", ip, null))));
    }

    @Test
    void a_request_never_mixes_two_rule_versions() throws Exception {
        FirewallProperties first = new FirewallProperties();
        first.setAllowedClientIps(new String[]{"192.0.2.1"});
        first.setAllowedRemoteIps(new String[]{"10.0.0.2"});
        FirewallProperties second = new FirewallProperties();
        second.setAllowedClientIps(new String[]{"192.0.2.2"});
        second.setAllowedRemoteIps(new String[]{"10.0.0.1"});
        FirewallService service = new FirewallService();
        service.add("test", first);
        ExecutorService writer = Executors.newSingleThreadExecutor();
        try {
            Future<?> updates = writer.submit(() -> {
                for (int i = 0; i < 20_000; i++) service.add("test", i % 2 == 0 ? second : first);
            });
            // Each version denies this request. Only a mix of both would allow it.
            var request = new FirewallRequest("GET", "/", null, null, "192.0.2.1", "10.0.0.1");
            do {
                assertFalse(service.parse(request).allowed());
            } while (!updates.isDone());
            updates.get(10, TimeUnit.SECONDS);
        } finally {
            writer.shutdownNow();
        }
    }

    @Test
    void a_removed_name_can_be_added_again() {
        FirewallService service = new FirewallService();
        var request = new FirewallRequest("GET", "/", "", "", "192.0.2.10", null);
        FirewallProperties additional = new FirewallProperties();
        additional.setBlockedClientIps(new String[]{"192.0.2.10"});
        service.add("test", additional);
        assertFalse(service.parse(request).allowed());
        service.remove("test");
        assertTrue(service.parse(request).allowed());
        service.add("test", additional);
        assertFalse(service.parse(request).allowed());
    }

    @Test
    void block_rule_has_priority_over_allow_rule() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"127.0.0.1"});
        properties.setBlockedClientIps(new String[]{"127.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "127.0.0.1", null))));
    }

    @Test
    void allow_remote_ip_requires_both_client_and_remote_ip_to_match() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"192.168.1.10"});
        properties.setAllowedRemoteIps(new String[]{"10.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.168.1.10", "10.0.0.1"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.168.1.10", "10.0.0.2"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.168.1.11", "10.0.0.1"))));
    }

    @Test
    void remote_block_rule_applies_to_the_same_client_and_remote_ip() {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setBlockedRemoteIps, "192.0.2.10");

        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", "192.0.2.10"))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", "192.0.2.11"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", null))));
    }

    @Test
    void remote_allow_rule_applies_to_equal_or_missing_remote_ip() {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setAllowedRemoteIps, "192.0.2.10");

        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", "192.0.2.10"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.20", "192.0.2.20"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", null))));
    }

    @Test
    void remote_protected_path_rule_applies_to_the_same_client_and_remote_ip() {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setProtectedPaths, "/admin");
        TestRules.add(firewallService, FirewallProperties::setProtectedPathClientIps, "192.0.2.10", "192.0.2.20");
        TestRules.add(firewallService, FirewallProperties::setProtectedPathRemoteIps, "192.0.2.10");

        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/admin", "", "", "192.0.2.10", "192.0.2.10"))));
        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/admin", "", "", "192.0.2.20", "192.0.2.20"))));
    }

    @Test
    void protected_path_denies_untrusted_ip() {
        FirewallProperties properties = new FirewallProperties();
        properties.setProtectedPaths(new String[]{"/admin/**"});
        properties.setProtectedPathClientIps(new String[]{"127.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/admin/users", "", "", "192.168.1.10", null))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/admin/users", "", "", "127.0.0.1", null))));
    }

    @Test
    void ignored_path_preserves_cross_origin_result() {
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"127.0.0.1"});
        properties.setAllowedOrigins(new String[]{"frontend.example.com"});
        properties.setIgnoredPaths(new String[]{"/assets/**"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", properties);

        assertEquals(
                TestOutcome.IGNORED_PATH_CROSS_ORIGIN_ALLOWED,
                TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/assets/app.js", "https://api.example.com/assets/app.js", "https://frontend.example.com", "127.0.0.1", null)))
        );
    }

    @Test
    void same_origin_uses_normalized_host_and_effective_port() {
        FirewallService firewallService = serviceWithUnrelatedRule();
        String url = "https://SERVICE.EXAMPLE:443/status";
        String origin = "https://service.example";

        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(
                new FirewallRequest("GET", "/status", url, "SERVICE.EXAMPLE:443", "192.0.2.10", null))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, origin, "192.0.2.10", null))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", "http://[0:0:0:0:0:0:0:1]/status", "http://[::1]", "192.0.2.10", null))));
    }

    @Test
    void same_origin_accepts_service_names_and_ignores_the_url_path() {
        for (String origin : List.of("http://my_service:8080", "https://my_app.internal", "http://_svc", "http://192.0.2.1:80")) {
            for (String suffix : List.of("", "/", "/a|b", "/a b?x={1}", "?q", "#f")) {
                assertEquals(TestOutcome.ALLOWED, parseOrigin(origin + suffix, origin), origin + suffix);
            }
        }
        // The full comparison also ignores the path.
        assertEquals(TestOutcome.ALLOWED, parseOrigin("https://service.example:443/a|b", "https://service.example"));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, parseOrigin("https://my_service:8080/", "http://my_service:8080"));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, parseOrigin("http://my_service:8080/", "http://my_service:80"));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, parseOrigin("http://my_service.evil.test/", "http://my_service"));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, parseOrigin("http://service.example@evil.test/", "http://service.example"));
    }

    @Test
    void malformed_origins_are_rejected_even_when_the_url_repeats_them() {
        for (String origin : List.of("http://", "http://user@host", "http://host:", "http://host:65536", "http://host:123456",
                "http://host:8a", "http://a..b", "http://.a", "http://-a", "http://a-", "http://a-.b", "http://999.1.1.1",
                "http://a.1b", "http://a%2eb", "http://a b", "http://a\\b", "http://host/path", "ftp://host", "http://[::1")) {
            assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, parseOrigin(origin + "/", origin), origin);
        }
    }

    @Test
    void client_and_remote_addresses_are_checked_separately_even_when_equal() {
        String[] clients = {"192.0.2.1", "2001:db8::1", "198.51.100.1", "::ffff:192.0.2.1", null};
        FirewallService service = new FirewallService();
        TestRules.add(service, FirewallProperties::setBlockedClientIps, "203.0.113.0/24");
        TestRules.add(service, FirewallProperties::setAllowedClientIps, "192.0.2.0/24", "2001:db8::/32");
        TestRules.add(service, FirewallProperties::setAllowedRemoteIps, "10.0.0.0/8", "192.0.2.1");
        for (String client : clients) {
            boolean allowed = "192.0.2.1".equals(client) || "2001:db8::1".equals(client);
            for (String remote : new String[]{"10.0.0.1", "192.0.2.1"}) {
                assertEquals(allowed ? TestOutcome.ALLOWED : TestOutcome.DENIED,
                        TestOutcome.of(service.parse(new FirewallRequest("GET", "/", null, null, client, remote))), client);
            }
        }
        assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", null, null, "203.0.113.1", "10.0.0.1"))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", null, null, "192.0.2.1", "11.0.0.1"))));
    }

    /** Origins are checked only if allowed origins exist. */
    private static FirewallService serviceWithUnrelatedRule() {
        FirewallService service = new FirewallService();
        TestRules.add(service, FirewallProperties::setAllowedOrigins, "unrelated.example");
        return service;
    }

    private static TestOutcome parseOrigin(String url, String origin) {
        return TestOutcome.of(serviceWithUnrelatedRule().parse(new FirewallRequest(null, "/", url, origin, "192.0.2.10", null)));
    }

    @Test
    void schemes_and_non_default_ports_are_part_of_the_origin() {
        FirewallService firewallService = serviceWithUnrelatedRule();
        String url = "https://service.example:8443/status";

        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "http://service.example:8443", "192.0.2.10", null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "https://service.example", "192.0.2.10", null))));

        TestRules.add(firewallService, FirewallProperties::setAllowedOrigins, "service.example:8443");
        assertEquals(TestOutcome.CROSS_ORIGIN_ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "http://service.example:8443", "192.0.2.10", null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "service.example:8443", "192.0.2.10", null))));
    }

    @Test
    void absent_and_opaque_origins_are_classified_separately() {
        FirewallService firewallService = serviceWithUnrelatedRule();
        String url = "https://service.example/status";

        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, null, "192.0.2.10", null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "null", "192.0.2.10", null))));
        TestRules.add(firewallService, FirewallProperties::setAllowedOrigins, "null");
        assertEquals(TestOutcome.CROSS_ORIGIN_ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "null", "192.0.2.10", null))));
    }

    @Test
    void origin_header_requires_an_origin_without_a_path() {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setAllowedOrigins, "frontend.example");
        String url = "https://service.example/status";

        assertEquals(TestOutcome.CROSS_ORIGIN_ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "https://frontend.example", "192.0.2.10", null))));
        assertEquals(TestOutcome.CROSS_ORIGIN_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/status", url, "https://frontend.example/home", "192.0.2.10", null))));
    }

    @Test
    void add_replaces_existing_rules_of_the_same_name() {
        FirewallProperties initial = new FirewallProperties();
        initial.setAllowedClientIps(new String[]{"127.0.0.1"});

        FirewallProperties replacement = new FirewallProperties();
        replacement.setAllowedClientIps(new String[]{"10.0.0.1"});

        FirewallService firewallService = new FirewallService();
        firewallService.add("test", initial);

        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "127.0.0.1", null))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "10.0.0.1", null))));

        firewallService.add("test", replacement);

        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "127.0.0.1", null))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "10.0.0.1", null))));
    }

    @Test
    void invalid_properties_leave_existing_rules_in_place() {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setAllowedClientIps, "192.0.2.10");

        FirewallProperties invalid = new FirewallProperties();
        invalid.setAllowedClientIps(new String[]{"192.0.2.20"});
        invalid.setIgnoredPaths(new String[]{"/pending/**", "/legacy*"});

        assertThrows(IllegalArgumentException.class, () -> firewallService.add("test", invalid));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/pending/test", "", "", "192.0.2.10", null))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.10", null))));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", "192.0.2.20", null))));
    }

    @Test
    void requests_use_a_consistent_rule_set_during_updates() throws Exception {
        FirewallService firewallService = new FirewallService();
        FirewallProperties first = new FirewallProperties();
        first.setProtectedPaths(new String[]{"/first"});
        first.setProtectedPathClientIps(new String[]{"192.0.2.10"});
        FirewallProperties second = new FirewallProperties();
        second.setProtectedPaths(new String[]{"/second"});
        second.setProtectedPathClientIps(new String[]{"192.0.2.20"});
        firewallService.add("test", first);

        CountDownLatch start = new CountDownLatch(1);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            Future<?> updates = workers.submit(() -> {
                start.await();
                for (int i = 0; i < 500; i++) {
                    firewallService.add("test", second);
                    firewallService.add("test", first);
                }
                return null;
            });
            Future<?> requests = workers.submit(() -> {
                start.await();
                for (int i = 0; i < 1000; i++) {
                    assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/first", "", "", "192.0.2.10", null))));
                    assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/second", "", "", "192.0.2.20", null))));
                }
                return null;
            });
            start.countDown();
            updates.get(10, TimeUnit.SECONDS);
            requests.get(10, TimeUnit.SECONDS);
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void concurrent_updates_under_different_names_are_all_kept() throws Exception {
        FirewallService firewallService = new FirewallService();
        TestRules.add(firewallService, FirewallProperties::setIgnoredPaths, "/initial/**");
        FirewallProperties additional = new FirewallProperties();
        additional.setIgnoredPaths(new String[]{"/additional/**"});

        CountDownLatch start = new CountDownLatch(1);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            Future<?> firstUpdate = workers.submit(() -> {
                start.await();
                TestRules.add(firewallService, FirewallProperties::setIgnoredPaths, "/direct/**");
                return null;
            });
            Future<?> secondUpdate = workers.submit(() -> {
                start.await();
                firewallService.add("test", additional);
                return null;
            });
            start.countDown();
            firstUpdate.get(10, TimeUnit.SECONDS);
            secondUpdate.get(10, TimeUnit.SECONDS);

            for (String path : List.of("/initial", "/additional/test", "/direct/test")) {
                assertEquals(TestOutcome.IGNORED_PATH_ALLOWED, TestOutcome.of(firewallService.parse(
                        new FirewallRequest(null, path, "", "", "192.0.2.10", null))), path);
            }
        } finally {
            workers.shutdownNow();
        }
    }
}
