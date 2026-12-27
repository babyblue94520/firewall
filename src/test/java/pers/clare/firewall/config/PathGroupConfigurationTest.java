package pers.clare.firewall.config;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import pers.clare.FirewallApplicationTest;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pers.clare.firewall.TestOutcome.*;

@SpringBootTest(classes = FirewallApplicationTest.class, properties = "spring.profiles.active=path-groups")
class PathGroupConfigurationTest {
    @Autowired
    private FirewallService service;

    @Test
    void yaml_distinguishes_methods_and_combines_groups_from_all_named_rule_sets() {
        String reader = "192.168.1.15";
        String writer = "192.168.2.12";
        String proxy = "10.1.0.1";
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", "", reader, proxy))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("HEAD", "/reports/123", "", "", reader, proxy))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports/latest", "", "", writer, proxy))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports/a/b", "", "", writer, proxy))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", "", writer, proxy))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/reports", "", "", reader, proxy))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/reports", "", "", writer, proxy))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/reports", "", "", writer, "10.2.0.1"))));
        assertEquals(DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/reports", "", "", writer, "192.0.2.1"))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/admin", "", "", reader, proxy))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", "2001:db8::1", proxy))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("DELETE", "/public", "", "", reader, proxy))));
    }
}
