package pers.clare.firewall;

import pers.clare.firewall.vo.FirewallResult;

/** Coarse outcomes for tests where the exact reason does not matter. */
public enum TestOutcome {
    PATH_DENIED, CROSS_ORIGIN_DENIED, DENIED, ALLOWED,
    CROSS_ORIGIN_ALLOWED, IGNORED_PATH_ALLOWED, IGNORED_PATH_CROSS_ORIGIN_ALLOWED;

    public static TestOutcome of(FirewallResult result) {
        return switch (result.reason()) {
            case PASSED -> ALLOWED;
            case CROSS_ORIGIN -> CROSS_ORIGIN_ALLOWED;
            case IGNORED_PATH -> IGNORED_PATH_ALLOWED;
            case IGNORED_PATH_CROSS_ORIGIN -> IGNORED_PATH_CROSS_ORIGIN_ALLOWED;
            case CLIENT_IP_INVALID, REMOTE_IP_INVALID, CLIENT_IP_BLOCKED, REMOTE_IP_BLOCKED, CLIENT_IP_NOT_ALLOWED, REMOTE_IP_NOT_ALLOWED -> DENIED;
            case PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED, PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED,
                    PATH_GROUP_METHOD_NOT_ALLOWED, PATH_GROUP_CLIENT_IP_NOT_ALLOWED,
                    PATH_GROUP_REMOTE_IP_NOT_ALLOWED, PATH_INVALID -> PATH_DENIED;
            case ORIGIN_NOT_ALLOWED, ORIGIN_INVALID -> CROSS_ORIGIN_DENIED;
        };
    }
}
