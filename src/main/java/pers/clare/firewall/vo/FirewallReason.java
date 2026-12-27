package pers.clare.firewall.vo;

/** Why a request was allowed or denied. */
public enum FirewallReason {
    /** Every check passed. */
    PASSED(true),
    CROSS_ORIGIN(true),
    IGNORED_PATH(true),
    IGNORED_PATH_CROSS_ORIGIN(true),

    /** A blocklist is configured, but the address is missing or not an IP address. */
    CLIENT_IP_INVALID(false),
    REMOTE_IP_INVALID(false),
    CLIENT_IP_BLOCKED(false),
    REMOTE_IP_BLOCKED(false),
    CLIENT_IP_NOT_ALLOWED(false),
    REMOTE_IP_NOT_ALLOWED(false),
    /** The path is missing, malformed or has more than one possible meaning, so path rules cannot be applied safely. */
    PATH_INVALID(false),
    PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED(false),
    PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED(false),
    PATH_GROUP_METHOD_NOT_ALLOWED(false),
    PATH_GROUP_CLIENT_IP_NOT_ALLOWED(false),
    PATH_GROUP_REMOTE_IP_NOT_ALLOWED(false),
    ORIGIN_NOT_ALLOWED(false),
    ORIGIN_INVALID(false);

    private final boolean allowed;

    FirewallReason(boolean allowed) {
        this.allowed = allowed;
    }

    public boolean allowed() {
        return allowed;
    }
}
