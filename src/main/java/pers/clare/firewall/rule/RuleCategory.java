package pers.clare.firewall.rule;

import java.util.Locale;

/** Kinds of rule lists in a rule set. */
public enum RuleCategory {
    PROTECTED_PATHS,
    PROTECTED_PATH_CLIENT_IPS,
    PROTECTED_PATH_REMOTE_IPS,
    ALLOWED_CLIENT_IPS,
    ALLOWED_REMOTE_IPS,
    BLOCKED_CLIENT_IPS,
    BLOCKED_REMOTE_IPS,
    IGNORED_PATHS,
    ALLOWED_ORIGINS;

    /** The key in application.yml. */
    String propertyName() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }
}
