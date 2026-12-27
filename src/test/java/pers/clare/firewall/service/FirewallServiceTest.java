package pers.clare.firewall.service;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.util.StringUtils;
import pers.clare.FirewallApplicationTest;
import pers.clare.firewall.TestRules;
import pers.clare.firewall.input.IpFixtures;
import pers.clare.firewall.input.ValueFixtures;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("FirewallService test")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class FirewallServiceTest {

    @SpringBootTest(
            classes = FirewallApplicationTest.class
            , properties = {"spring.profiles.active=ip-allowlist"}
    )
    @Nested
    class IpAllowlist {
        @Autowired
        private FirewallService firewallService;

        @Autowired
        private IpFixtures ipFixtures;

        void assertResult(TestOutcome type, String[] clientIps) {
            for (String clientIp : clientIps)
                assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", clientIp,
                                ipFixtures.getMatching().getRemoteIps()[0])))
                        , () -> String.format("clientIp:%s", clientIp)
                );
        }

        void assertResult(TestOutcome type, String[] clientIps, String[] remoteIps) {
            for (String clientIp : clientIps)
                for (String remoteIp : remoteIps)
                    assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", clientIp, remoteIp)))
                            , () -> String.format("clientIp:%s, remoteIp:%s", clientIp, remoteIp)
                    );
        }

        @Nested
        @DisplayName("IP allowlist configuration")
        class Configuration {

            @Test
            void allowed_client_ips_are_configured() {
                assertEquals(FirewallReason.CLIENT_IP_NOT_ALLOWED, firewallService.parse(
                        new FirewallRequest(null, "/", "", "", null, ipFixtures.getMatching().getRemoteIps()[0])).reason());
            }

            @Test
            void allowed_remote_ips_are_configured() {
                assertEquals(FirewallReason.REMOTE_IP_NOT_ALLOWED, firewallService.parse(
                        new FirewallRequest(null, "/", "", "", ipFixtures.getMatching().getClientIps()[0], null)).reason());
            }

            @Test
            void matching_ip_samples_are_present() {
                assertTrue(ipFixtures.getMatching().getClientIps().length > 0);
                assertTrue(ipFixtures.getMatching().getRemoteIps().length > 0);
            }

            @Test
            void non_matching_ip_samples_are_present() {
                assertTrue(ipFixtures.getNonMatching().getClientIps().length > 0);
                assertTrue(ipFixtures.getNonMatching().getRemoteIps().length > 0);
            }
        }

        @DisplayName("Allowed IP addresses")
        @Nested
        class Allowed {

            @Test
            void client_ip_access() {
                assertResult(TestOutcome.ALLOWED, ipFixtures.getMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                assertResult(TestOutcome.ALLOWED, ipFixtures.getMatching().getClientIps(), ipFixtures.getMatching().getRemoteIps());
            }
        }

        @DisplayName("Denied IP addresses")
        @Nested
        class Denied {

            @Test
            void client_ip_access() {
                assertResult(TestOutcome.DENIED, ipFixtures.getNonMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                assertResult(TestOutcome.DENIED, ipFixtures.getNonMatching().getClientIps(), ipFixtures.getNonMatching().getRemoteIps());
            }
        }
    }

    @SpringBootTest(
            classes = FirewallApplicationTest.class
            , properties = {"spring.profiles.active=ip-blocklist"}
    )
    @Nested
    class IpBlocklist {
        @Autowired
        private FirewallService firewallService;

        @Autowired
        private IpFixtures ipFixtures;

        void assertResult(TestOutcome type, String[] clientIps) {
            for (String clientIp : clientIps)
                assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", clientIp, "10.0.0.1")))
                        , () -> String.format("clientIp:%s", clientIp)
                );
        }

        void assertResult(TestOutcome type, String[] clientIps, String[] remoteIps) {
            for (String clientIp : clientIps)
                for (String remoteIp : remoteIps)
                    assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", "", "", clientIp, remoteIp)))
                            , () -> String.format("clientIp:%s, remoteIp:%s", clientIp, remoteIp)
                    );
        }

        @Nested
        @DisplayName("IP blocklist configuration")
        class Configuration {

            @Test
            void blocked_client_ips_are_configured() {
                assertEquals(FirewallReason.CLIENT_IP_BLOCKED, firewallService.parse(
                        new FirewallRequest(null, "/", "", "", ipFixtures.getMatching().getClientIps()[0], "10.0.0.1")).reason());
            }

            @Test
            void blocked_remote_ips_are_configured() {
                assertEquals(FirewallReason.REMOTE_IP_BLOCKED, firewallService.parse(
                        new FirewallRequest(null, "/", "", "", null, ipFixtures.getMatching().getRemoteIps()[0])).reason());
            }

            @Test
            void matching_ip_samples_are_present() {
                assertTrue(ipFixtures.getMatching().getClientIps().length > 0);
                assertTrue(ipFixtures.getMatching().getRemoteIps().length > 0);
            }

            @Test
            void non_matching_ip_samples_are_present() {
                assertTrue(ipFixtures.getNonMatching().getClientIps().length > 0);
                assertTrue(ipFixtures.getNonMatching().getRemoteIps().length > 0);
            }
        }

        @DisplayName("Allowed IP addresses")
        @Nested
        class Allowed {

            @Test
            void client_ip_access() {
                assertResult(TestOutcome.ALLOWED, ipFixtures.getNonMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                assertResult(TestOutcome.ALLOWED, ipFixtures.getNonMatching().getClientIps(), ipFixtures.getNonMatching().getRemoteIps());
            }
        }

        @DisplayName("Denied IP addresses")
        @Nested
        class Denied {

            @Test
            void client_ip_access() {
                assertResult(TestOutcome.DENIED, ipFixtures.getMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                assertResult(TestOutcome.DENIED, ipFixtures.getMatching().getClientIps(), ipFixtures.getMatching().getRemoteIps());
            }
        }
    }

    @SpringBootTest(
            classes = FirewallApplicationTest.class
            , properties = {"spring.profiles.active=protected-paths"}
    )
    @Nested
    class ProtectedPaths {

        @Autowired
        private FirewallService firewallService;

        @Autowired
        private ValueFixtures valueFixtures;

        @Autowired
        private IpFixtures ipFixtures;

        @Test
        void non_matching_paths_do_not_require_allowed_ips() {
            for (String path : valueFixtures.getNonMatching()) {
                assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", "192.0.2.1", null))), path);
            }
        }

        @Nested
        @DisplayName("Allow access to protected paths")
        class Allowed {
            void assertResult(String[] paths, String[] clientIps) {
                for (String path : paths)
                    for (String clientIp : clientIps)
                        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", clientIp,
                                        ipFixtures.getMatching().getRemoteIps()[0])))
                                , () -> String.format("path:%s, clientIp:%s", path, clientIp)
                        );
            }

            void assertResult(String[] paths, String[] clientIps, String[] remoteIps) {
                for (String path : paths)
                    for (String clientIp : clientIps)
                        for (String remoteIp : remoteIps)
                            assertEquals(TestOutcome.ALLOWED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", clientIp, remoteIp)))
                                    , () -> String.format("path:%s, clientIp:%s, remoteIp:%s", path, clientIp, remoteIp)
                            );
            }

            @Test
            void client_ip_access() {
                assertResult(valueFixtures.getMatching(), ipFixtures.getMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                assertResult(valueFixtures.getMatching(), ipFixtures.getMatching().getClientIps(), ipFixtures.getMatching().getRemoteIps());
            }
        }

        @Nested
        @DisplayName("Deny access to protected paths")
        class Denied {

            void assertResult(String[] paths, String[] clientIps) {
                for (String path : paths) {
                    if (!StringUtils.hasLength(path)) continue;
                    for (String clientIp : clientIps) {
                        if (!StringUtils.hasLength(clientIp)) continue;
                        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", clientIp,
                                        ipFixtures.getMatching().getRemoteIps()[0])))
                                , () -> String.format("path:%s, clientIp:%s", path, clientIp)
                        );
                    }
                }
            }

            void assertResult(String[] paths, String[] clientIps, String[] remoteIps) {
                for (String path : paths) {
                    if (!StringUtils.hasLength(path)) continue;
                    for (String clientIp : clientIps) {
                        if (!StringUtils.hasLength(clientIp)) continue;
                        for (String remoteIp : remoteIps) {
                            if (!StringUtils.hasLength(remoteIp)) continue;
                            assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", clientIp, remoteIp)))
                                    , () -> String.format("path:%s, clientIp:%s, remoteIp:%s", path, clientIp, remoteIp)
                            );
                        }
                    }
                }
            }

            @Test
            void client_ip_access() {
                assertResult(valueFixtures.getMatching(), ipFixtures.getNonMatching().getClientIps());
            }

            @Test
            void client_and_remote_ip_access() {
                var matching = ipFixtures.getMatching();
                var nonMatching = ipFixtures.getNonMatching();
                assertResult(valueFixtures.getMatching(), nonMatching.getClientIps(), matching.getRemoteIps());
                assertResult(valueFixtures.getMatching(), matching.getClientIps(), nonMatching.getRemoteIps());
                assertResult(valueFixtures.getMatching(), nonMatching.getClientIps(), nonMatching.getRemoteIps());
            }
        }
    }

    @SpringBootTest(
            classes = FirewallApplicationTest.class
            , properties = {"spring.profiles.active=ignored-paths"}
    )
    @Nested
    class IgnoredPaths {

        @Autowired
        private FirewallService firewallService;

        @Autowired
        private ValueFixtures valueFixtures;

        void assertResult(TestOutcome type, String... paths) {
            for (String path : paths)
                assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, path, "", "", "127.0.0.1", null)))
                        , () -> String.format("path:%s", path)
                );
        }

        @Nested
        @DisplayName("Ignored paths")
        class Ignored {
            @Test
            void path_access() {
                assertResult(TestOutcome.IGNORED_PATH_ALLOWED, valueFixtures.getMatching());
            }

            @Test
            void add_ignored_path_at_runtime() {
                String path = "/" + System.currentTimeMillis();
                assertResult(TestOutcome.ALLOWED, path);
                TestRules.add(firewallService, FirewallProperties::setIgnoredPaths, path);
                assertResult(TestOutcome.IGNORED_PATH_ALLOWED, path);

                String oldPath = path;
                path += "/" + System.currentTimeMillis();
                assertResult(TestOutcome.ALLOWED, path);
                TestRules.add(firewallService, FirewallProperties::setIgnoredPaths, oldPath + "/*");
                assertResult(TestOutcome.IGNORED_PATH_ALLOWED, path);
            }
        }

        @Nested
        @DisplayName("Other paths")
        class OtherPaths {
            @Test
            void path_access() {
                assertResult(TestOutcome.ALLOWED, valueFixtures.getNonMatching());
            }
        }
    }

    @SpringBootTest(
            classes = FirewallApplicationTest.class
            , properties = {"spring.profiles.active=allowed-origins"}
    )
    @Nested
    class AllowedOrigins {

        @Autowired
        private FirewallService firewallService;

        @Autowired
        private ValueFixtures valueFixtures;

        private final String[] urls = {"http://9.9.9.9:8300/test/api", "https://9.9.9.9:8300/test/api", "http://test.domain.com/test/api", "https://test.domain.com/test/api"};

        void assertResult(TestOutcome type, String... origins) {
            for (String url : urls)
                for (String origin : origins)
                    assertEquals(type, TestOutcome.of(firewallService.parse(new FirewallRequest(null, "/", url, origin, "127.0.0.1", null)))
                            , () -> String.format("url:%s origin:%s", url, origin)
                    );
        }

        @Nested
        @DisplayName("Allow cross-origin requests")
        class Allowed {
            @Test
            void cross_origin_access() {
                assertResult(TestOutcome.CROSS_ORIGIN_ALLOWED, valueFixtures.getMatching());
            }

            @Test
            void add_allowed_origin_at_runtime() {
                String domain = "dynamic.example.test";
                String origin = "http://" + domain;
                assertResult(TestOutcome.CROSS_ORIGIN_DENIED, origin);
                TestRules.add(firewallService, FirewallProperties::setAllowedOrigins, domain);
                assertResult(TestOutcome.CROSS_ORIGIN_ALLOWED, origin);

                origin = "http://node17." + domain;
                assertResult(TestOutcome.CROSS_ORIGIN_DENIED, origin);
                TestRules.add(firewallService, FirewallProperties::setAllowedOrigins, "*." + domain);
                assertResult(TestOutcome.CROSS_ORIGIN_ALLOWED, origin);
            }
        }

        @Nested
        @DisplayName("Deny cross-origin requests")
        class Denied {
            @Test
            void cross_origin_access() {
                assertResult(TestOutcome.CROSS_ORIGIN_DENIED, valueFixtures.getNonMatching());
            }
        }
    }
}
