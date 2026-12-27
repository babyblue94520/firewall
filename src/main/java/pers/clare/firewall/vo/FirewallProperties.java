package pers.clare.firewall.vo;

public class FirewallProperties {
    /** Omit methods for all methods. Omitting both address lists denies the group. */
    public record PathGroup(String[] paths, String[] methods, String[] allowedClientIps, String[] allowedRemoteIps) {}

    /** Client addresses or CIDR ranges allowed globally. WARNING: a null or empty list allows every client. */
    private String[] allowedClientIps;
    /** Direct peer addresses or CIDR ranges allowed globally. WARNING: a null or empty list allows every peer. */
    private String[] allowedRemoteIps;
    /** Client addresses or CIDR ranges blocked before allowlist checks. */
    private String[] blockedClientIps;
    /** Direct peer addresses or CIDR ranges blocked before allowlist checks. */
    private String[] blockedRemoteIps;
    /** Paths sharing one client allowlist. Supports exact paths and radix-tree wildcards. */
    private String[] protectedPaths;
    /** Clients allowed on protected paths. Omitting this list denies every protected path. */
    private String[] protectedPathClientIps;
    /** Optional direct peer allowlist for protected paths. WARNING: a null or empty list skips the peer check. */
    private String[] protectedPathRemoteIps;
    /** Independent path groups with optional HTTP methods and separate IP allowlists. */
    private PathGroup[] pathGroups;
    /** Paths marked as ignored only after all checks pass. */
    private String[] ignoredPaths;
    /** Cross-origin hosts with an optional http:// or https:// scheme and port, without a path. WARNING: a null or empty list skips the origin check. */
    private String[] allowedOrigins;

    public String[] getAllowedClientIps() {
        return allowedClientIps;
    }

    public void setAllowedClientIps(String[] allowedClientIps) {
        this.allowedClientIps = allowedClientIps;
    }

    public String[] getAllowedRemoteIps() {
        return allowedRemoteIps;
    }

    public void setAllowedRemoteIps(String[] allowedRemoteIps) {
        this.allowedRemoteIps = allowedRemoteIps;
    }

    public String[] getBlockedClientIps() {
        return blockedClientIps;
    }

    public void setBlockedClientIps(String[] blockedClientIps) {
        this.blockedClientIps = blockedClientIps;
    }

    public String[] getBlockedRemoteIps() {
        return blockedRemoteIps;
    }

    public void setBlockedRemoteIps(String[] blockedRemoteIps) {
        this.blockedRemoteIps = blockedRemoteIps;
    }

    public String[] getProtectedPaths() {
        return protectedPaths;
    }

    public void setProtectedPaths(String[] protectedPaths) {
        this.protectedPaths = protectedPaths;
    }

    public String[] getProtectedPathClientIps() {
        return protectedPathClientIps;
    }

    public void setProtectedPathClientIps(String[] protectedPathClientIps) {
        this.protectedPathClientIps = protectedPathClientIps;
    }

    public String[] getProtectedPathRemoteIps() {
        return protectedPathRemoteIps;
    }

    public void setProtectedPathRemoteIps(String[] protectedPathRemoteIps) {
        this.protectedPathRemoteIps = protectedPathRemoteIps;
    }

    public PathGroup[] getPathGroups() {
        return pathGroups;
    }

    public void setPathGroups(PathGroup[] pathGroups) {
        this.pathGroups = pathGroups;
    }

    public String[] getIgnoredPaths() {
        return ignoredPaths;
    }

    public void setIgnoredPaths(String[] ignoredPaths) {
        this.ignoredPaths = ignoredPaths;
    }

    public String[] getAllowedOrigins() {
        return allowedOrigins;
    }

    public void setAllowedOrigins(String[] allowedOrigins) {
        this.allowedOrigins = allowedOrigins;
    }
}
