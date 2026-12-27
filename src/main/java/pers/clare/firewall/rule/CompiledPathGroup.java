package pers.clare.firewall.rule;

import pers.clare.firewall.vo.FirewallProperties;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** One compiled path group and the name of its rule set. Request methods use exact HTTP token matching. */
public record CompiledPathGroup(String ruleSetName, CompiledRules paths, Set<String> methods,
                                IpRules allowedClientIps, IpRules allowedRemoteIps) {
    static List<CompiledPathGroup> compile(String ruleSetName, FirewallProperties.PathGroup[] groups) {
        if (groups == null) return List.of();
        List<CompiledPathGroup> compiled = new ArrayList<>(groups.length);
        for (int i = 0; i < groups.length; i++) {
            try {
                compiled.add(compile(ruleSetName, groups[i]));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("path-groups[" + i + "]: " + e.getMessage(), e);
            }
        }
        return List.copyOf(compiled);
    }

    private static CompiledPathGroup compile(String ruleSetName, FirewallProperties.PathGroup group) {
        if (group == null || group.paths() == null || group.paths().length == 0) {
            throw new IllegalArgumentException("A path group requires paths");
        }
        validateList("paths", group.paths());
        validateList("allowed-client-ips", group.allowedClientIps());
        validateList("allowed-remote-ips", group.allowedRemoteIps());
        Set<String> methods = new HashSet<>();
        if (group.methods() != null) {
            if (group.methods().length == 0) throw new IllegalArgumentException("Empty methods in path group");
            for (String method : group.methods()) {
                if (!isHttpMethod(method)) {
                    throw new IllegalArgumentException("Invalid HTTP method: " + method);
                }
                methods.add(method);
            }
        }
        return new CompiledPathGroup(ruleSetName, PathRules.compile(RuleCompiler.asList(group.paths())), Set.copyOf(methods),
                compileIps("allowed-client-ips", group.allowedClientIps()),
                compileIps("allowed-remote-ips", group.allowedRemoteIps()));
    }

    private static IpRules compileIps(String name, String[] values) {
        try {
            return IpRules.compile(RuleCompiler.asList(values));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(name + ": " + e.getMessage(), e);
        }
    }

    private static boolean isHttpMethod(String method) {
        if (method == null || method.isEmpty() || "*".equals(method)) return false;
        for (int i = 0; i < method.length(); i++) {
            char c = method.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
                    || "!#$%&'*+-.^_`|~".indexOf(c) >= 0)) return false;
        }
        return true;
    }

    private static void validateList(String name, String[] values) {
        if (values == null) return;
        boolean invalid = values.length == 0;
        for (String value : values) invalid |= value == null || value.isBlank();
        if (invalid) throw new IllegalArgumentException("Empty list or blank entry in path group " + name);
    }
}
