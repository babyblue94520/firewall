package pers.clare.firewall;

import java.util.Objects;

public class FirewallService {
    private FirewallRule defendPath = new FirewallRule();
    private FirewallRule defendAllowIp = new FirewallRule();
    private FirewallRule defendAllowRemoteIp = new FirewallRule();

    private FirewallRule allowIp = new FirewallRule();
    private FirewallRule allowRemoteIp = new FirewallRule();

    private FirewallRule blockIp = new FirewallRule();
    private FirewallRule blockRemoteIp = new FirewallRule();

    private FirewallRule ignorePath = new FirewallRule();

    private FirewallRule allowCrossDomain = new FirewallRule();

    public void addRules(FirewallProperties properties) {
        if (properties == null) return;
        defendPath.add(properties.getDefendPath());
        defendAllowIp.add(properties.getDefendAllowIp());
        defendAllowRemoteIp.add(properties.getDefendAllowRemoteIp());

        allowIp.add(properties.getAllowIp());
        allowRemoteIp.add(properties.getAllowRemoteIp());

        blockIp.add(properties.getBlockIp());
        blockRemoteIp.add(properties.getBlockRemoteIp());

        ignorePath.add(properties.getIgnorePath());

        allowCrossDomain.add(properties.getAllowCrossDomain());
    }

    public void reset(FirewallProperties properties) {
        if (properties == null) {
            reset();
        } else {
            defendPath = new FirewallRule(properties.getDefendPath());
            defendAllowIp = new FirewallRule(properties.getDefendAllowIp());
            defendAllowRemoteIp = new FirewallRule(properties.getDefendAllowRemoteIp());

            allowIp = new FirewallRule(properties.getAllowIp());
            allowRemoteIp = new FirewallRule(properties.getAllowRemoteIp());

            blockIp = new FirewallRule(properties.getBlockIp());
            blockRemoteIp = new FirewallRule(properties.getBlockRemoteIp());

            ignorePath = new FirewallRule(properties.getIgnorePath());

            allowCrossDomain = new FirewallRule(properties.getAllowCrossDomain());
        }
    }

    public void reset() {
        defendPath = new FirewallRule();
        defendAllowIp = new FirewallRule();
        defendAllowRemoteIp = new FirewallRule();

        allowIp = new FirewallRule();
        allowRemoteIp = new FirewallRule();

        blockIp = new FirewallRule();
        blockRemoteIp = new FirewallRule();

        ignorePath = new FirewallRule();

        allowCrossDomain = new FirewallRule();
    }

    /**
     * Resolve request type.
     *
     * @param path     path
     * @param url      url
     * @param origin   Origin request header
     * @param clientIp RemoteAddr or forward ip request header
     * @param remoteIp RemoteAddr
     * @return type {@link FirewallType}
     */
    public int parse(
            String path
            , String url
            , String origin
            , String clientIp
            , String remoteIp
    ) {
        // Whether the remote IP is the same as the client IP
        if (Objects.equals(clientIp, remoteIp)) {
            return parse(path, url, origin, clientIp);
        } else {
            return parseDifferent(path, url, origin, clientIp, remoteIp);
        }
    }

    /**
     * Resolve request type.
     *
     * @param path   path
     * @param url    url
     * @param origin Origin request header
     * @param ip     RemoteAddr or forward ip request header
     * @return type {@link FirewallType}
     */
    public int parse(
            String path
            , String url
            , String origin
            , String ip
    ) {
        // Check whether the IP is blocked
        if (isBlockIp(ip)) {
            return FirewallType.DENIED;
        }
        // Check whether the IP is allowed
        if (!isAllowIp(ip)) {
            return FirewallType.DENIED;
        }

        if (isDefendPath(path) && !isDefendAllowIp(ip)) {
            return FirewallType.DEFEND_PATH_DENIED;
        }

        return parsePathAndCross(url, origin, path);
    }


    /**
     * The remote IP is different from the client IP
     */
    private int parseDifferent(
            String path
            , String url
            , String origin
            , String clientIp
            , String remoteIp
    ) {
        // Check whether the IP is blocked
        if (isBlockIp(clientIp, remoteIp)) {
            return FirewallType.DENIED;
        }
        // Check whether the IP is allowed
        if (!isAllowIp(clientIp, remoteIp)) {
            return FirewallType.DENIED;
        }
        // Check whether the protected path can be accessed
        if (isDefendPath(path) && !isDefendAllowIp(clientIp, remoteIp)) {
            return FirewallType.DEFEND_PATH_DENIED;
        }
        return parsePathAndCross(url, origin, path);
    }

    private int parsePathAndCross(String url, String origin, String path) {
        // Cross-origin request
        String domain = toDomain(origin);
        if (isCross(domain, url)) {
            if (!isAllowCrossDomain(domain)) {
                return FirewallType.CROSS_ORIGIN_DENIED;
            }
            if (isIgnorePath(path)) {
                return FirewallType.IGNORED_PATH_CROSS_ORIGIN_ALLOWED;
            }
            return FirewallType.CROSS_ORIGIN_ALLOWED;
            // Same-origin request
        } else {
            // Whether the path should be ignored
            if (isIgnorePath(path)) {
                return FirewallType.IGNORED_PATH_ALLOWED;
            }
            return FirewallType.ALLOWED;
        }
    }

    public boolean isDefendPath(String path) {
        if (defendPath.isEmpty()) return false;
        return defendPath.match(path);
    }

    public boolean isDefendAllowIp(String ip) {
        if (defendAllowIp.isEmpty()) return false;
        return defendAllowIp.match(ip);
    }

    /**
     * Whether the IP can access the protected path.
     */
    public boolean isDefendAllowIp(String clientIp, String remoteIp) {
        if (defendAllowRemoteIp.isEmpty()) return isDefendAllowIp(clientIp);
        return defendAllowRemoteIp.match(remoteIp) && isDefendAllowIp(clientIp);
    }

    /**
     * Check whether the request is cross-origin.
     */
    public boolean isCross(String domain, String url) {
        if (domain == null || url == null) return false;
        return !Objects.equals(toDomain(url), domain);
    }

    public boolean isAllowIp(String ip) {
        // If not configured, allow all
        if (allowIp.isEmpty()) return true;
        return allowIp.match(ip);
    }

    public boolean isAllowIp(String clientIp, String remoteIp) {
        // If not configured, allow all
        if (allowRemoteIp.isEmpty()) return isAllowIp(clientIp);
        return allowRemoteIp.match(remoteIp) && isAllowIp(clientIp);
    }

    public boolean isBlockIp(String ip) {
        if (blockIp.isEmpty()) return false;
        return blockIp.match(ip);
    }

    public boolean isBlockIp(String clientIp, String remoteIp) {
        if (blockRemoteIp.isEmpty()) return isBlockIp(clientIp);
        return blockRemoteIp.match(remoteIp) || isBlockIp(clientIp);
    }

    public boolean isIgnorePath(String path) {
        if (ignorePath.isEmpty()) return false;
        return ignorePath.match(path);
    }

    public boolean isAllowCrossDomain(String domain) {
        if (allowCrossDomain.isEmpty()) return false;
        return allowCrossDomain.match(domain);
    }

    private String toDomain(String origin) {
        if (origin == null || origin.isEmpty()) return origin;
        int length = origin.length();
        int start = 0;
        for (int i = 0; i < length - 2; i++) {
            if (origin.charAt(i) == ':' && origin.charAt(i + 1) == '/' && origin.charAt(i + 2) == '/') {
                start = i + 3;
                break;
            }
        }
        if (start >= length) return "";

        int end = start;
        for (; end < length; end++) {
            char c = origin.charAt(end);
            if (c == '/' || c == '?' || c == '#') break;
        }
        return origin.substring(start, end);
    }

    public FirewallRule getDefendPath() {
        return defendPath;
    }

    public FirewallRule getDefendAllowIp() {
        return defendAllowIp;
    }

    public FirewallRule getDefendAllowRemoteIp() {
        return defendAllowRemoteIp;
    }

    public FirewallRule getAllowIp() {
        return allowIp;
    }

    public FirewallRule getAllowRemoteIp() {
        return allowRemoteIp;
    }

    public FirewallRule getBlockIp() {
        return blockIp;
    }

    public FirewallRule getBlockRemoteIp() {
        return blockRemoteIp;
    }

    public FirewallRule getIgnorePath() {
        return ignorePath;
    }

    public FirewallRule getAllowCrossDomain() {
        return allowCrossDomain;
    }
}
