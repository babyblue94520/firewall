package pers.clare.firewall.rule;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

/** One edge of a compressed radix tree. */
final class PathNode {
    private static final PathNode[] EMPTY_CHILDREN = new PathNode[0];
    private final String edge;
    private final boolean terminal;
    private final boolean subtree;
    private final PathNode segment;
    private final int base;
    private final PathNode[] children;

    PathNode(List<PathKey> keys, int offset) {
        // Compress the common literal prefix, stopping before a wildcard transition.
        String first = keys.get(0).text();
        int star = first.indexOf('*', offset);
        int end = star < 0 ? first.length() : star;
        for (PathKey key : keys) {
            end = Math.min(end, key.text().length());
            int i = offset;
            while (i < end && first.charAt(i) == key.text().charAt(i)) i++;
            end = i;
        }
        edge = first.substring(offset, end);
        boolean exact = false;
        boolean descendants = false;
        TreeMap<Character, List<PathKey>> branches = new TreeMap<>();
        for (PathKey key : keys) {
            if (key.text().length() == end) {
                exact = true;
                descendants |= key.subtree();
            } else {
                branches.computeIfAbsent(key.text().charAt(end), c -> new ArrayList<>()).add(key);
            }
        }
        terminal = exact;
        subtree = descendants;
        List<PathKey> wildcard = branches.remove('*');
        segment = wildcard == null ? null : new PathNode(wildcard, end + 1);
        if (branches.isEmpty()) {
            base = 0;
            children = EMPTY_CHILDREN;
            return;
        }
        // Direct indexing for dense ranges. Sparse Unicode branches use sorted edges.
        int span = branches.lastKey() - branches.firstKey() + 1;
        base = span <= 2 * branches.size() ? branches.firstKey() : -1;
        children = new PathNode[base < 0 ? branches.size() : span];
        int i = 0;
        for (var branch : branches.entrySet()) {
            children[base < 0 ? i++ : branch.getKey() - base] = new PathNode(branch.getValue(), end);
        }
    }

    private PathNode child(char c) {
        if (base >= 0) {
            int i = c - base;
            return i >= 0 && i < children.length ? children[i] : null;
        }
        int lo = 0, hi = children.length - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = c - children[mid].edge.charAt(0);
            if (cmp == 0) return children[mid];
            if (cmp < 0) hi = mid - 1;
            else lo = mid + 1;
        }
        return null;
    }

    boolean matches(String path, int offset) {
        PathNode node = this;
        while (node != null && path.startsWith(node.edge, offset)) {
            offset += node.edge.length();
            if (offset == path.length()) return node.terminal;
            char next = path.charAt(offset);
            if (node.subtree && next == '/') return true;
            if (node.segment != null && next != '/') {
                int slash = path.indexOf('/', offset);
                if (node.segment.matches(path, slash < 0 ? path.length() : slash)) return true;
            }
            node = node.child(next);
        }
        return false;
    }
}
