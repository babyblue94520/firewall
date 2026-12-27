package pers.clare.firewall.rule;

/** Wildcard text and whether it also covers every descendant. */
record PathKey(String text, boolean subtree) {}
