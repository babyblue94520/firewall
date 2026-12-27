package pers.clare.firewall.service;

import pers.clare.firewall.rule.RuleRegistry;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;

import java.util.Collections;
import java.util.Map;

/** Holds named rule sets and checks requests against all of them. */
public class FirewallService {
    private final RuleRegistry ruleRegistry = new RuleRegistry();
    private volatile CheckList checkList = new CheckList(ruleRegistry.activeSnapshot());

    /**
     * Adds or replaces one named rule set, then merges all sets again. Other names stay active.
     * WARNING: an empty global allowlist allows every address unless another set has entries in the same list.
     */
    public void add(String ruleSetName, FirewallProperties properties) {
        add(Collections.singletonMap(ruleSetName, properties));
    }

    /** Adds or replaces the given names in a single update. An invalid entry leaves all active rules unchanged. */
    public void add(Map<String, FirewallProperties> ruleSets) {
        ruleRegistry.add(ruleSets);
        rebuildCheckList();
    }

    /** Removes one named rule set and merges the rest again. Returns false if the name does not exist. */
    public boolean remove(String ruleSetName) {
        if (!ruleRegistry.remove(ruleSetName)) return false;
        rebuildCheckList();
        return true;
    }

    // Reads the snapshot inside the lock, so a slower update never restores older rules.
    private synchronized void rebuildCheckList() {
        checkList = new CheckList(ruleRegistry.activeSnapshot());
    }

    /** Checks a request against the rules that are active when the call starts. */
    public FirewallResult parse(FirewallRequest request) {
        return checkList.run(request);
    }
}
