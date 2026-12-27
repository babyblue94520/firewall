package pers.clare.firewall.rule;

import pers.clare.firewall.vo.FirewallProperties;

import java.util.Arrays;
import java.util.List;

/** Compiles each rule list with the syntax of its category. */
final class RuleCompiler {
    private RuleCompiler() {
    }

    /** Adds the YAML key to the message of an invalid rule. */
    static CompiledRules compile(RuleCategory category, FirewallProperties properties) {
        try {
            return compileList(category, properties);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(category.propertyName() + ": " + e.getMessage(), e);
        }
    }

    private static CompiledRules compileList(RuleCategory category, FirewallProperties properties) {
        return switch (category) {
            case PROTECTED_PATHS -> PathRules.compile(asList(properties.getProtectedPaths()));
            case PROTECTED_PATH_CLIENT_IPS -> IpRules.compile(asList(properties.getProtectedPathClientIps()));
            case PROTECTED_PATH_REMOTE_IPS -> IpRules.compile(asList(properties.getProtectedPathRemoteIps()));
            case ALLOWED_CLIENT_IPS -> IpRules.compile(asList(properties.getAllowedClientIps()));
            case ALLOWED_REMOTE_IPS -> IpRules.compile(asList(properties.getAllowedRemoteIps()));
            case BLOCKED_CLIENT_IPS -> IpRules.compileBlocklist(asList(properties.getBlockedClientIps()));
            case BLOCKED_REMOTE_IPS -> IpRules.compileBlocklist(asList(properties.getBlockedRemoteIps()));
            case IGNORED_PATHS -> PathRules.compile(asList(properties.getIgnoredPaths()));
            case ALLOWED_ORIGINS -> DomainRules.compile(asList(properties.getAllowedOrigins()));
        };
    }

    /** A missing list and an empty list are the same. For the global allowlists, both allow every address. */
    static List<String> asList(String[] values) {
        return values == null ? List.of() : Arrays.asList(values);
    }
}
