import io.micrometer.core.instrument.MeterRegistry;
import pers.clare.firewall.vo.FirewallResult;

import java.util.Locale;

/** Application-side example. Call record once with the result of each request. */
public final class FirewallMetrics {
    private final MeterRegistry registry;

    public FirewallMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    public void record(FirewallResult result) {
        String ruleSet = result.ruleSetName() == null ? "none" : result.ruleSetName();
        registry.counter("firewall.requests",
                "allowed", Boolean.toString(result.allowed()),
                "reason", result.reason().name().toLowerCase(Locale.ROOT),
                "rule_set", ruleSet).increment();
    }
}
