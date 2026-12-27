package pers.clare.firewall.rule;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.TestRules;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;

import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.*;
import static pers.clare.firewall.TestOutcome.*;

class DomainRulesTest {
    private final RuleRegistry registry = new RuleRegistry();
    // Holds the same rules as the registry.
    private final FirewallService service = new FirewallService();

    private void add(String name, FirewallProperties properties) {
        registry.add(Map.of(name, properties));
        service.add(name, properties);
    }

    private void add(BiConsumer<FirewallProperties, String[]> list, String... values) {
        TestRules.add(registry, list, values);
        TestRules.add(service, list, values);
    }

    private CompiledRules rules(RuleCategory category) {
        return registry.activeSnapshot().rulesFor(category);
    }

    @Test
    void direct_lookup_handles_bracketed_ipv6_and_validates_the_entire_port() {
        add(FirewallProperties::setAllowedOrigins, "[2001:db8::a]", "[::1]:8443", "[::ffff:192.0.2.1]:*", "localhost:*", "ui.test:0");
        for (String input : List.of("[2001:DB8::A]", "[::1]:08443", "[::ffff:192.0.2.1]",
                "[::ffff:192.0.2.1]:8080", "LOCALHOST:65535", "ui.test:0")) {
            assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match(input), input);
            assertEquals(CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", "https://api.example", "https://" + input, "192.0.2.1", null))), input);
        }
        for (String input : List.of("", ":", ":80", "[::1]", "::1:8443", "[::1]:8443:8443", "[::1]:8443/",
                "[2001:db8::a]:443", "localhost:65536", "localhost:4294967296", "localhost:８０",
                "localhost:0x50", "localhost:80 ", "localhost:+1", "localhost:-1", "localhost:1:2",
                "localhost:443?x", "localhost:80#x", "http://localhost:80", "ui.test")) {
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match(input), input);
        }
    }

    @Test
    void wildcard_prefixes_must_be_complete_ascii_dns_labels_within_length_limits() {
        add(FirewallProperties::setAllowedOrigins, "**.example.com:*", "*.test", "k.example");
        String label = "x".repeat(63);
        String maxHost = (label + ".").repeat(3) + "z".repeat(49) + ".example.com";
        assertEquals(253, maxHost.length());
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match(maxHost + ":65535"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("X-9.0.Example.COM:443"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match(label + ".test"));
        for (String prefix : List.of("", ".", "x.", ".x", "x..y", "-abc", "a-", "x.-y.z", "x.y-.z",
                "x_y", "x%2Ey", "x/y", "x?y", "x#y", "x@y", "x:y", "x y", "x\ny",
                "例子", "K", "*", "https://a", label + "1")) {
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match(prefix + ".example.com:80"), prefix);
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match(prefix + ".test"), prefix);
        }
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("x" + maxHost));
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("K.example"));
    }

    @Test
    void single_label_is_case_insensitive_and_requires_a_complete_dns_label() {
        add(FirewallProperties::setAllowedOrigins, "*.Example.com");
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("API.EXAMPLE.COM"));
        for (String value : new String[]{"example.com", "x.y.example.com", "fakeexample.com",
                "api.example.com.evil.com", "api.example.com:443", ".example.com", "a..example.com",
                "a.example.com.", "a.example.com/path", "user@a.example.com", "https://a.example.com"}) {
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match(value), value);
        }
    }

    @Test
    void multi_label_rule_excludes_the_apex_and_can_share_a_suffix_with_single_and_exact_rules() {
        add(FirewallProperties::setAllowedOrigins, "**.example.com:8443");
        add(FirewallProperties::setAllowedOrigins, "*.example.com:8080", "example.com", "admin.ops.example.com:9443");
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("EXAMPLE.COM"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("api.example.com:8080"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("api.example.com:8443"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("a.b.c.example.com:8443"));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("admin.ops.example.com:9443"));
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("example.com:8443"));
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("a.b.example.com:8080"));
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("a.b.example.com"));
        assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("a.b.fakeexample.com:8443"));
    }

    @Test
    void any_port_accepts_absent_or_explicit_ports_and_never_matches_opaque_origin() {
        add(FirewallProperties::setAllowedOrigins, "localhost:*", "*.ui.example:*", "**.apps.example:*", "[::1]:8080", "127.0.0.1:*");
        for (String value : new String[]{"localhost", "localhost:65535", "app.ui.example",
                "app.ui.example:8443", "a.b.apps.example", "a.apps.example:9443", "[::1]:8080", "127.0.0.1"}) {
            assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match(value), value);
        }
        for (String value : new String[]{null, "null", "[::1]", "localhost:", "localhost:70000",
                "localhost:*", "ui.example", "apps.example:80", "app.ui.example:abc"}) {
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match(value), value);
        }
        add(FirewallProperties::setAllowedOrigins, "null");
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("null"));
    }

    @Test
    void parses_real_origins_before_applying_wildcards() {
        add(FirewallProperties::setAllowedOrigins, "*.example.com:443", "**.internal.example:*");
        String url = "https://other.test";
        assertEquals(CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://ui.example.com:443", "192.0.2.1", null))));
        assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://ui.example.com", "192.0.2.1", null))));
        assertEquals(CROSS_ORIGIN_ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://one.two.internal.example", "192.0.2.1", null))));
        assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://ui.example.com:443/x", "192.0.2.1", null))));
        assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://ui.example.com:443@other.test", "192.0.2.1", null))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/", url, "https://OTHER.test:443", "192.0.2.1", null))));
    }

    @Test
    void rules_with_a_scheme_match_only_that_scheme_and_treat_the_default_port_as_omitted() {
        add(FirewallProperties::setAllowedOrigins, "https://ui.example", "HTTPS://*.apps.example:8443", "http://localhost:*",
                "https://named.example:443", "https://[::1]");
        add(FirewallProperties::setAllowedOrigins, "http://**.dev.example", "any.example");
        for (String origin : List.of("https://ui.example", "https://UI.example:443", "HTTPS://ui.example", "https://a.apps.example:8443",
                "http://localhost", "http://localhost:3000", "https://named.example", "https://[::1]:443", "http://a.b.dev.example:80",
                "http://any.example", "https://any.example")) {
            assertEquals(CROSS_ORIGIN_ALLOWED, TestOutcome.of(check(origin)), origin);
            assertNotNull(check(origin).ruleSetName(), origin);
        }
        for (String origin : List.of("http://ui.example", "http://ui.example:443", "https://ui.example:8443", "http://a.apps.example:8443",
                "https://a.apps.example", "https://localhost", "https://a.dev.example", "https://any.example:443")) {
            assertEquals(CROSS_ORIGIN_DENIED, TestOutcome.of(check(origin)), origin);
        }
    }

    private FirewallResult check(String origin) {
        return service.parse(new FirewallRequest(null, "/", "https://api.example", origin, "192.0.2.1", null));
    }

    @Test
    void invalid_rules_reject_the_entire_update_and_keep_existing_rules() {
        add(FirewallProperties::setAllowedOrigins, "*.old.test");
        for (String invalid : new String[]{"", " ", "*", "**", "*.**.test", "*example.com", "bad.*.test",
                "**.", "a..test", "bad_host", "*.127.0.0.1", "**.[::1]", "*.example.com/path",
                "ftp://host", "http://", "https://http://host", "https://*", "http://host/path", "user@host", "example.com:", "test:12:*", "test:65536", "test:-1",
                "regex:^.*$", "192.0.2.0/24", "abc.test?x", "abc.test#fragment"}) {
            assertThrows(IllegalArgumentException.class, () -> add(FirewallProperties::setAllowedOrigins, "other.test", invalid), invalid);
            assertFalse(rules(RuleCategory.ALLOWED_ORIGINS).match("other.test"));
        }
        FirewallProperties props = new FirewallProperties();
        props.setBlockedClientIps(new String[]{"192.0.2.0/24"});
        props.setAllowedOrigins(new String[]{"other.test", "regex:.*"});
        assertThrows(IllegalArgumentException.class, () -> add("test", props));
        assertTrue(rules(RuleCategory.ALLOWED_ORIGINS).match("foo.old.test"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.2.1"));
    }
}
