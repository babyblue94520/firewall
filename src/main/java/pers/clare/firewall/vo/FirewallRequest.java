package pers.clare.firewall.vo;

/**
 * A single HTTP request for {@code FirewallService.parse(FirewallRequest)}.
 * Pass the encoded request path without the context path, the complete Origin header and the direct peer address.
 * Percent escapes in the path are decoded once. Pass a single client address resolved through trusted proxies,
 * not the raw X-Forwarded-For header.
 * Missing method or peer information cannot satisfy rules requiring it.
 */
public record FirewallRequest(String method, String path, String requestUrl, String origin,
                              String clientIp, String remoteIp) {}
