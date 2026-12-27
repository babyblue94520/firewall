package pers.clare.firewall.rule;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** One reversed DNS label with the ports accepted by each wildcard. */
final class DomainNode {
    final Map<HostPart, DomainNode> children = new HashMap<>();
    final Set<Integer> single = new HashSet<>();
    final Set<Integer> multiple = new HashSet<>();
}
