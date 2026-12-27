package pers.clare.firewall.vo;

import java.util.Objects;

/**
 * Outcome of one request check.
 *
 * @param reason      why the request was allowed or denied
 * @param ruleSetName the rule set behind the reason, such as "local" or "cloud". Null when no single set is responsible
 */
public record FirewallResult(FirewallReason reason, String ruleSetName) {
    public FirewallResult {
        Objects.requireNonNull(reason, "reason");
    }

    /** Whether the request may continue. */
    public boolean allowed() {
        return reason.allowed();
    }
}
