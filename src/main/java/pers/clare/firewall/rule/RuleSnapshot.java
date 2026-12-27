package pers.clare.firewall.rule;

import pers.clare.firewall.vo.FirewallProperties;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Compiled rules for one named rule set, or for all of them merged. Never mutated after creation. Internal to this library. */
public final class RuleSnapshot {
    static final RuleSnapshot EMPTY = compile(null, new FirewallProperties());
    // Null for the merged snapshot.
    private final String name;
    private final Map<RuleCategory, CompiledRules> rulesByCategory;
    private final List<CompiledPathGroup> pathGroups;
    // The named sets behind a merged snapshot. Only used to name the set that contains a matching rule.
    private final List<RuleSnapshot> ruleSets;
    private final boolean hasPathRules;

    private RuleSnapshot(String name, Map<RuleCategory, CompiledRules> rulesByCategory,
                         List<CompiledPathGroup> pathGroups, List<RuleSnapshot> ruleSets) {
        this.name = name;
        this.rulesByCategory = rulesByCategory;
        this.pathGroups = pathGroups;
        this.ruleSets = ruleSets;
        hasPathRules = !pathGroups.isEmpty() || !rulesFor(RuleCategory.PROTECTED_PATHS).isEmpty()
                || !rulesFor(RuleCategory.IGNORED_PATHS).isEmpty();
    }

    static RuleSnapshot compile(String name, FirewallProperties properties) {
        EnumMap<RuleCategory, CompiledRules> rulesByCategory = new EnumMap<>(RuleCategory.class);
        for (RuleCategory category : RuleCategory.values()) {
            rulesByCategory.put(category, RuleCompiler.compile(category, properties));
        }
        return new RuleSnapshot(name, rulesByCategory,
                CompiledPathGroup.compile(name, properties.getPathGroups()), List.of());
    }

    static RuleSnapshot merge(Collection<RuleSnapshot> ruleSets) {
        EnumMap<RuleCategory, CompiledRules> mergedRules = new EnumMap<>(EMPTY.rulesByCategory);
        List<CompiledPathGroup> mergedPathGroups = new ArrayList<>();
        for (RuleSnapshot ruleSet : ruleSets) {
            for (RuleCategory category : RuleCategory.values()) {
                mergedRules.put(category, mergedRules.get(category).merge(ruleSet.rulesFor(category)));
            }
            mergedPathGroups.addAll(ruleSet.pathGroups);
        }
        return new RuleSnapshot(null, mergedRules, List.copyOf(mergedPathGroups), List.copyOf(ruleSets));
    }

    public CompiledRules rulesFor(RuleCategory category) {
        return rulesByCategory.get(category);
    }

    public List<CompiledPathGroup> pathGroups() {
        return pathGroups;
    }

    /** Whether any result can depend on the request path. */
    public boolean hasPathRules() {
        return hasPathRules;
    }

    /** Names the first rule set that allows an origin already allowed by this merged snapshot. */
    public String ruleSetNameFor(HttpOrigin origin) {
        if (ruleSets.size() == 1) return ruleSets.get(0).name;
        for (RuleSnapshot ruleSet : ruleSets) {
            if (((DomainRules) ruleSet.rulesFor(RuleCategory.ALLOWED_ORIGINS)).match(origin)) return ruleSet.name;
        }
        return null;
    }

    /** Names the first rule set that matches a value already matched by this merged snapshot. */
    public String ruleSetNameFor(RuleCategory category, String value) {
        if (ruleSets.size() == 1) return ruleSets.get(0).name;
        for (RuleSnapshot ruleSet : ruleSets) {
            if (ruleSet.rulesFor(category).match(value)) return ruleSet.name;
        }
        return null;
    }

    /** Names the only rule set that has this list, or returns null if several sets contribute to it. */
    public String onlyRuleSetWith(RuleCategory category) {
        String only = null;
        for (RuleSnapshot ruleSet : ruleSets) {
            if (ruleSet.rulesFor(category).isEmpty()) continue;
            if (only != null) return null;
            only = ruleSet.name;
        }
        return only;
    }
}
