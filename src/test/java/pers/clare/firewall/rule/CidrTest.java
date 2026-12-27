package pers.clare.firewall.rule;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import pers.clare.firewall.TestRules;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.*;

class CidrTest {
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
    void every_prefix_length_checks_exactly_the_network_bits() throws Exception {
        Random random = new Random(1234);
        for (int size : new int[]{4, 16}) {
            byte[] network = new byte[size];
            random.nextBytes(network);
            String ip = InetAddress.getByAddress(network).getHostAddress();
            for (int prefix = 0; prefix <= size * 8; prefix++) {
                String rule = ip + "/" + prefix;
                FirewallProperties properties = new FirewallProperties();
                properties.setAllowedClientIps(new String[]{rule});
                add("test", properties);
                assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match(ip), rule);
                for (int bit = 0; bit < size * 8; bit++) {
                    byte[] other = network.clone();
                    other[bit / 8] ^= (byte) (128 >>> (bit % 8));
                    boolean matched = rules(RuleCategory.ALLOWED_CLIENT_IPS).match(InetAddress.getByAddress(other).getHostAddress());
                    assertEquals(bit >= prefix, matched, rule + " bit " + bit);
                }
            }
        }
    }

    @Test
    void exact_ip_and_full_length_prefixes_use_the_same_address_identity() {
        add(FirewallProperties::setAllowedClientIps, "192.0.2.1/32", "2001:db8::1", "2001:db8::2/128", "::ffff:192.0.2.3");
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("192.0.2.1"));
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("2001:0DB8:0:0:0:0:0:1"));
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("2001:DB8::2"));
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("::ffff:c000:203"));
        assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("192.0.2.3"));
        assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("20010db8000000000000000000000001"));
        assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("192.0.2.001"));
    }

    @Test
    void dynamic_prefix_merges_keep_sibling_networks_and_address_families_independent() {
        add(FirewallProperties::setBlockedClientIps, "192.0.2.0/25", "2001:db8::/65");
        add(FirewallProperties::setBlockedClientIps, "192.0.2.128/25", "2001:db8:0:0:8000::/65");
        add(FirewallProperties::setBlockedClientIps, "192.0.2.32/27", "2001:db8:0:0:8000::/80");
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.2.255"));
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.2.0"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.3.0"));
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("2001:db8::1"));
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("2001:db8::ffff:ffff:ffff:ffff"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("2001:db8:0:1::"));
        add(FirewallProperties::setBlockedClientIps, "0.0.0.0/0");
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.3.0"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("2001:db8:0:1::"));
    }

    @Test
    void every_ip_list_rejects_regex_and_non_addresses_without_partial_changes() {
        List<BiConsumer<FirewallProperties, String[]>> lists = List.of(
                FirewallProperties::setAllowedClientIps, FirewallProperties::setAllowedRemoteIps,
                FirewallProperties::setBlockedClientIps, FirewallProperties::setBlockedRemoteIps,
                FirewallProperties::setProtectedPathClientIps, FirewallProperties::setProtectedPathRemoteIps);
        for (var list : lists) {
            for (String rule : new String[]{"regex:.*", "localhost", "192.0.2.*", "192.0.2.999", "127.1",
                    "192.0.2.1:80", "::1%zone", "[::1]", " ", "cidr:192.0.2.1", "cidr:192.0.2.0/24"}) {
                assertThrows(IllegalArgumentException.class, () -> add(list, "192.0.2.1", rule), rule);
                for (RuleCategory category : RuleCategory.values()) {
                    assertTrue(rules(category).isEmpty(), category.name());
                }
            }
        }
        FirewallProperties props = new FirewallProperties();
        props.setAllowedClientIps(new String[]{"regex:.*"});
        assertThrows(IllegalArgumentException.class, () -> add("test", props));
        props.setAllowedClientIps(null);
        props.setPathGroups(new FirewallProperties.PathGroup[]{
                new FirewallProperties.PathGroup(new String[]{"/admin"}, null, new String[]{"regex:.*"}, null)});
        assertThrows(IllegalArgumentException.class, () -> add("test", props));
    }

    @Test
    void ipv4_networks_include_boundaries_and_ignore_host_bits() {
        add(FirewallProperties::setAllowedClientIps, "192.168.1.0/24", "10.0.0.75/26", "203.0.113.5/32");
        for (String ip : new String[]{"192.168.1.0", "192.168.1.255", "10.0.0.64", "10.0.0.127", "203.0.113.5"}) {
            assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match(ip), ip);
        }
        for (String ip : new String[]{"192.168.2.0", "10.0.0.63", "10.0.0.128", "203.0.113.6", "::1"}) {
            assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match(ip), ip);
        }
    }

    @Test
    void ipv6_supports_compression_and_partial_bytes() {
        add(FirewallProperties::setBlockedRemoteIps, "2001:db8:0:8000::/49", "::1/128");
        assertTrue(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("2001:DB8:0:ffff::1"));
        assertTrue(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("2001:db8:0:8000:0:0:0:0"));
        assertTrue(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("0:0:0:0:0:0:0:1"));
        assertFalse(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("2001:db8:0:7fff::1"));
        assertFalse(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("::"));
        assertFalse(rules(RuleCategory.BLOCKED_REMOTE_IPS).match("127.0.0.1"));
    }

    @Test
    void blocklists_recognize_decorated_and_mapped_addresses_but_allowlists_do_not() {
        String[] rules = {"10.0.0.0/8", "192.0.2.9", "2001:db8::/32", "fe80::1"};
        String[] listed = {"::ffff:10.1.1.1", "::FFFF:0a01:0101", "0:0:0:0:0:ffff:10.1.1.1", "10.1.1.1:5000", " 10.1.1.1", "10.1.1.1\t",
                "[::ffff:10.1.1.1]:443", "::ffff:10.1.1.1:443", "192.0.2.9:80", "::ffff:192.0.2.9", " 192.0.2.9 ",
                "[2001:db8::1]", "[2001:db8::1]:443", "fe80::1%eth0", "[fe80::1%eth0]:80"};
        String[] others = {null, "", " ", "unknown", ":", "[", "[]", "[]:80", "[10.1.1.1", "[10.1.1.1]x", "11.1.1.1:5000", "::ffff:11.1.1.1",
                "::10.1.1.1", "::fffe:10.1.1.1", "1::ffff:10.1.1.1", "192.0.2.8:80", "::ffff:11.1.1.1:443", "[2001:db9::1]:443", "fe80::2%eth0"};
        // Separate updates also cover merging.
        for (String rule : rules) {
            add(FirewallProperties::setBlockedClientIps, rule);
            add(FirewallProperties::setBlockedRemoteIps, rule);
        }
        for (RuleCategory category : new RuleCategory[]{RuleCategory.BLOCKED_CLIENT_IPS, RuleCategory.BLOCKED_REMOTE_IPS}) {
            for (String ip : rules) if (ip.indexOf('/') < 0) assertTrue(rules(category).match(ip), ip);
            for (String ip : listed) assertTrue(rules(category).match(ip), ip);
            for (String ip : others) assertFalse(rules(category).match(ip), ip);
        }
        for (String ip : listed) {
            assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", null, null, ip, "203.0.113.1"))), ip);
            assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/", null, null, "203.0.113.1", ip))), ip);
        }
        add(FirewallProperties::setAllowedClientIps, rules);
        for (String ip : listed) {
            // Brackets, ports, zones, whitespace and mapped forms never gain access.
            assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match(ip), ip);
        }
    }

    @Test
    void blocklists_with_only_exact_ipv4_rules_check_mapped_addresses() {
        add(FirewallProperties::setBlockedClientIps, "192.0.2.9");
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("::ffff:192.0.2.9"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("::ffff:192.0.2.8"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("2001:db8::9"));
    }

    @Test
    void zero_prefix_still_requires_a_literal_of_the_right_family() {
        add(FirewallProperties::setAllowedClientIps, "0.0.0.0/0");
        add(FirewallProperties::setAllowedRemoteIps, "::/0");
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("255.255.255.255"));
        assertFalse(rules(RuleCategory.ALLOWED_REMOTE_IPS).match("255.255.255.255"));
        assertTrue(rules(RuleCategory.ALLOWED_REMOTE_IPS).match("::ffff:192.0.2.1"));
        assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("::ffff:192.0.2.1"));
        for (String ip : new String[]{null, "", "localhost", "127.1", "1.2.3.256", "1.2.3.04",
                "1..2.3", "1.2.3.4.5", "1.2.3.4:80", "bad::g", "[::1]", "fe80::1%eth0"}) {
            assertFalse(rules(RuleCategory.ALLOWED_CLIENT_IPS).match(ip), ip);
            assertFalse(rules(RuleCategory.ALLOWED_REMOTE_IPS).match(ip), ip);
        }
    }

    @Test
    void invalid_networks_do_not_publish_partial_updates() {
        add(FirewallProperties::setBlockedClientIps, "192.0.2.0/24");
        for (String cidr : new String[]{"localhost/8", "1.2.3.4/", "1.2.3.4/33",
                "10.0.0.0/-1", "10.0.0.0/1/2", "::/129", "bad::g/48", "/0"}) {
            assertThrows(IllegalArgumentException.class, () -> add(FirewallProperties::setBlockedClientIps, "10.0.0.1", cidr), cidr);
        }
        assertTrue(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("192.0.2.1"));
        assertFalse(rules(RuleCategory.BLOCKED_CLIENT_IPS).match("10.0.0.1"));
    }

    @Test
    void cidr_is_scoped_to_ip_rules_and_merges_with_existing_formats() {
        add(FirewallProperties::setIgnoredPaths, "/files/24");
        assertTrue(rules(RuleCategory.IGNORED_PATHS).match("/files/24"));
        assertFalse(rules(RuleCategory.IGNORED_PATHS).match("192.0.2.5"));
        FirewallProperties properties = new FirewallProperties();
        properties.setAllowedClientIps(new String[]{"192.0.2.0/24", "10.0.0.1", "172.16.0.0/16"});
        properties.setBlockedClientIps(new String[]{"192.0.2.128/25"});
        properties.setProtectedPaths(new String[]{"/admin"});
        properties.setProtectedPathClientIps(new String[]{"192.0.2.0/26"});
        properties.setProtectedPathRemoteIps(new String[]{"2001:db8::/32"});
        add("test", properties);
        add(FirewallProperties::setAllowedClientIps, "10.1.0.0/16");
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("10.1.0.5"));
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("10.0.0.1"));
        assertTrue(rules(RuleCategory.ALLOWED_CLIENT_IPS).match("172.16.1.1"));
        assertEquals(TestOutcome.DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", "192.0.2.129", "2001:db8::1"))));
        assertEquals(TestOutcome.PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", "192.0.2.64", "2001:db8::1"))));
        assertEquals(TestOutcome.ALLOWED, TestOutcome.of(service.parse(new FirewallRequest(null, "/admin", "", "", "192.0.2.63", "2001:db8::1"))));
    }
}
