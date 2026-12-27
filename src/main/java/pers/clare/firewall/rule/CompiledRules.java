package pers.clare.firewall.rule;

/** Immutable rules ready for matching. */
public interface CompiledRules {
    boolean isEmpty();
    boolean match(String value);
    CompiledRules merge(CompiledRules additions);
}
