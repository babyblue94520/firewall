package pers.clare.firewall;

import pers.clare.firewall.rule.RuleRegistry;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

/** Adds one list under a new name, so repeated calls accumulate. */
public final class TestRules {
    private static final AtomicInteger NEXT = new AtomicInteger();

    private TestRules() {
    }

    public static void add(RuleRegistry registry, BiConsumer<FirewallProperties, String[]> list, String... values) {
        FirewallProperties properties = new FirewallProperties();
        list.accept(properties, values);
        registry.add(Map.of("test-rules-" + NEXT.incrementAndGet(), properties));
    }

    public static void add(FirewallService service, BiConsumer<FirewallProperties, String[]> list, String... values) {
        FirewallProperties properties = new FirewallProperties();
        list.accept(properties, values);
        service.add("test-rules-" + NEXT.incrementAndGet(), properties);
    }
}
