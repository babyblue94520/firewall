package pers.clare.firewall.rule;

import pers.clare.firewall.vo.FirewallProperties;

import java.util.LinkedHashMap;
import java.util.Map;

/** Keeps named rule sets and publishes their merged snapshot. Internal to this library. */
public final class RuleRegistry {
    // Compiled copies by name. Later changes to the caller's properties have no effect.
    private final Map<String, RuleSnapshot> snapshotsByName = new LinkedHashMap<>();
    // A published snapshot is never mutated.
    private volatile RuleSnapshot activeSnapshot = RuleSnapshot.EMPTY;

    /** Adds or replaces the given names in a single update. An invalid entry leaves all active rules unchanged. */
    public void add(Map<String, FirewallProperties> ruleSets) {
        if (ruleSets == null || ruleSets.isEmpty()) return;
        Map<String, RuleSnapshot> compiledRuleSets = new LinkedHashMap<>();
        for (Map.Entry<String, FirewallProperties> ruleSet : ruleSets.entrySet()) {
            String ruleSetName = ruleSet.getKey();
            FirewallProperties properties = ruleSet.getValue();
            if (ruleSetName == null || ruleSetName.isBlank()) {
                throw new IllegalArgumentException("A rule set requires a name");
            }
            if (properties == null) throw new IllegalArgumentException("Missing rules for: " + ruleSetName);
            try {
                compiledRuleSets.put(ruleSetName, RuleSnapshot.compile(ruleSetName, properties));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid rule set " + ruleSetName + ", " + e.getMessage(), e);
            }
        }
        synchronized (this) {
            snapshotsByName.putAll(compiledRuleSets);
            publishMergedSnapshot();
        }
    }

    public synchronized boolean remove(String ruleSetName) {
        if (snapshotsByName.remove(ruleSetName) == null) return false;
        publishMergedSnapshot();
        return true;
    }

    /** The rules for a new check. Reading takes no lock. */
    public RuleSnapshot activeSnapshot() {
        return activeSnapshot;
    }

    private void publishMergedSnapshot() {
        activeSnapshot = RuleSnapshot.merge(snapshotsByName.values());
    }
}
