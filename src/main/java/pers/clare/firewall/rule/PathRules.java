package pers.clare.firewall.rule;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Immutable exact paths and compressed radix indexes for path and extension rules. */
final class PathRules implements CompiledRules {
    static final PathRules EMPTY = new PathRules(Set.of(), Set.of());
    private static final String EXTENSION_PREFIX = "/**/*.";

    private final Set<String> exactPaths;
    private final Set<String> wildcards;
    private final PathNode paths;
    private final PathNode extensions;

    static PathRules compile(Collection<String> rules) {
        if (rules == null || rules.isEmpty()) return EMPTY;
        Set<String> exactPaths = new HashSet<>();
        Set<String> wildcards = new HashSet<>();
        for (String rule : rules) {
            if (rule == null || !rule.startsWith("/") || !rule.equals(rule.strip())) {
                throw new IllegalArgumentException("Path rules must start with / and have no surrounding whitespace: " + rule);
            }
            if (rule.indexOf('?') >= 0 || rule.indexOf('#') >= 0) {
                throw new IllegalArgumentException("Path rules cannot contain a query or fragment: " + rule);
            }
            // Requests are decoded before matching, so an escaped or ambiguous rule could never match.
            if (!rule.equals(PathText.decode(rule))) {
                throw new IllegalArgumentException("Path rules cannot contain %, ;, \\, //, control characters or dot segments: " + rule);
            }
            if (rule.indexOf('*') < 0) exactPaths.add(rule);
            else wildcards.add(rule);
        }
        return new PathRules(Set.copyOf(exactPaths), Set.copyOf(wildcards));
    }

    private PathRules(Set<String> exactPaths, Set<String> wildcards) {
        this.exactPaths = exactPaths;
        this.wildcards = wildcards;
        List<PathKey> prefixes = new ArrayList<>();
        List<PathKey> suffixes = new ArrayList<>();
        for (String rule : wildcards) {
            if (rule.startsWith(EXTENSION_PREFIX)) {
                String extension = rule.substring(EXTENSION_PREFIX.length());
                if (extension.isEmpty() || extension.indexOf('/') >= 0 || extension.indexOf('.') >= 0
                        || extension.indexOf('*') >= 0) throw invalidWildcard(rule);
                suffixes.add(new PathKey("." + extension, false));
                continue;
            }
            boolean subtree = rule.endsWith("/**");
            String path = subtree ? rule.substring(0, rule.length() - 3) : rule;
            for (int i = path.indexOf('*'); i >= 0; i = path.indexOf('*', i + 1)) {
                if (path.charAt(i - 1) != '/' || (i + 1 < path.length() && path.charAt(i + 1) != '/')) {
                    throw invalidWildcard(rule);
                }
            }
            prefixes.add(new PathKey(path, subtree));
        }
        paths = prefixes.isEmpty() ? null : new PathNode(prefixes, 0);
        extensions = suffixes.isEmpty() ? null : new PathNode(suffixes, 0);
    }

    private static IllegalArgumentException invalidWildcard(String rule) {
        return new IllegalArgumentException("Expected a whole * segment, trailing /** or /**/*.ext: " + rule);
    }

    private PathRules(Set<String> exactPaths, PathRules indexed) {
        this.exactPaths = exactPaths;
        wildcards = indexed.wildcards;
        paths = indexed.paths;
        extensions = indexed.extensions;
    }

    @Override
    public PathRules merge(CompiledRules other) {
        PathRules additions = (PathRules) other;
        if (additions.isEmpty()) return this;
        if (isEmpty()) return additions;
        Set<String> exact = union(exactPaths, additions.exactPaths);
        Set<String> patterns = union(wildcards, additions.wildcards);
        if (patterns == wildcards) return exact == exactPaths ? this : new PathRules(exact, this);
        if (patterns == additions.wildcards) return new PathRules(exact, additions);
        return new PathRules(exact, patterns);
    }

    private static Set<String> union(Set<String> current, Set<String> additions) {
        if (current.containsAll(additions)) return current;
        if (current.isEmpty()) return additions;
        Set<String> merged = new HashSet<>(current);
        merged.addAll(additions);
        return Set.copyOf(merged);
    }

    @Override
    public boolean isEmpty() {
        return exactPaths.isEmpty() && wildcards.isEmpty();
    }

    @Override
    public boolean match(String path) {
        if (path == null) return false;
        if (!exactPaths.isEmpty() && exactPaths.contains(path)) return true;
        if (!path.startsWith("/")) return false;
        if (paths != null && paths.matches(path, 0)) return true;
        if (extensions == null) return false;
        int dot = path.lastIndexOf('.');
        return dot > 0 && extensions.matches(path, dot);
    }
}
