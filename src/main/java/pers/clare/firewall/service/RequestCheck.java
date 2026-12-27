package pers.clare.firewall.service;

import pers.clare.firewall.rule.CompiledPathGroup;
import pers.clare.firewall.rule.DomainRules;
import pers.clare.firewall.rule.HttpOrigin;
import pers.clare.firewall.rule.IpAddress;
import pers.clare.firewall.rule.IpRules;
import pers.clare.firewall.rule.PathText;
import pers.clare.firewall.rule.RuleSnapshot;
import pers.clare.firewall.vo.FirewallReason;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;
import pers.clare.firewall.rule.RuleCategory;

/** State and checks of one request. CheckList selects the checks and their order. */
final class RequestCheck {
    private static final FirewallResult PASSED = new FirewallResult(FirewallReason.PASSED, null);
    private final RuleSnapshot rules;
    private final FirewallRequest request;
    // Decoded before the first path rule is checked.
    private String path;
    // Parsed on first use and shared by every IP list.
    private IpAddress clientIp;
    private IpAddress remoteIp;
    // Set only for an allowed cross-origin request.
    private HttpOrigin crossOrigin;

    RequestCheck(RuleSnapshot rules, FirewallRequest request) {
        this.rules = rules;
        this.request = request;
    }

    FirewallResult checkBlockedRemoteIp() {
        // An unrecognized address could be a blocked one, so it must not pass.
        if (request.remoteIp() == null || !parsedRemoteIp().isRecognized()) {
            return new FirewallResult(FirewallReason.REMOTE_IP_INVALID, null);
        }
        if (!matchesRemoteIp(ipRules(RuleCategory.BLOCKED_REMOTE_IPS))) return null;
        return new FirewallResult(FirewallReason.REMOTE_IP_BLOCKED,
                rules.ruleSetNameFor(RuleCategory.BLOCKED_REMOTE_IPS, request.remoteIp()));
    }

    FirewallResult checkBlockedClientIp() {
        // An unrecognized address could be a blocked one, so it must not pass.
        if (request.clientIp() == null || !parsedClientIp().isRecognized()) {
            return new FirewallResult(FirewallReason.CLIENT_IP_INVALID, null);
        }
        if (!matchesClientIp(ipRules(RuleCategory.BLOCKED_CLIENT_IPS))) return null;
        return new FirewallResult(FirewallReason.CLIENT_IP_BLOCKED,
                rules.ruleSetNameFor(RuleCategory.BLOCKED_CLIENT_IPS, request.clientIp()));
    }

    /** Runs only if the list has entries. A denial names the rule set only if no other set has this list. */
    FirewallResult checkAllowedRemoteIp() {
        if (matchesRemoteIp(ipRules(RuleCategory.ALLOWED_REMOTE_IPS))) return null;
        return new FirewallResult(FirewallReason.REMOTE_IP_NOT_ALLOWED,
                rules.onlyRuleSetWith(RuleCategory.ALLOWED_REMOTE_IPS));
    }

    /** Runs only if the list has entries. A denial names the rule set only if no other set has this list. */
    FirewallResult checkAllowedClientIp() {
        if (matchesClientIp(ipRules(RuleCategory.ALLOWED_CLIENT_IPS))) return null;
        return new FirewallResult(FirewallReason.CLIENT_IP_NOT_ALLOWED,
                rules.onlyRuleSetWith(RuleCategory.ALLOWED_CLIENT_IPS));
    }

    /** Decodes the path for the later checks. Runs only if a rule uses paths. */
    FirewallResult checkPathText() {
        path = PathText.decode(request.path());
        return path == null ? new FirewallResult(FirewallReason.PATH_INVALID, null) : null;
    }

    /** Without a client allowlist, protected paths deny every client. A denial names the set that declares the path. */
    FirewallResult checkProtectedPath() {
        if (!rules.rulesFor(RuleCategory.PROTECTED_PATHS).match(path)) return null;
        IpRules remoteRules = ipRules(RuleCategory.PROTECTED_PATH_REMOTE_IPS);
        FirewallReason reason;
        if (!remoteRules.isEmpty() && !matchesRemoteIp(remoteRules)) {
            reason = FirewallReason.PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED;
        } else if (!matchesClientIp(ipRules(RuleCategory.PROTECTED_PATH_CLIENT_IPS))) {
            reason = FirewallReason.PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED;
        } else {
            return null;
        }
        return new FirewallResult(reason, rules.ruleSetNameFor(RuleCategory.PROTECTED_PATHS, path));
    }

    /** All applicable groups must pass, independent of declaration order. */
    FirewallResult checkPathGroups() {
        boolean hasMethodRestriction = false;
        boolean methodAllowed = false;
        String methodRuleSet = null;
        FirewallResult ipDenial = null;
        for (CompiledPathGroup group : rules.pathGroups()) {
            if (!group.paths().match(path)) continue;
            if (!group.methods().isEmpty()) {
                // No single set is responsible when groups from several sets all omit the method.
                if (!hasMethodRestriction) methodRuleSet = group.ruleSetName();
                else if (!group.ruleSetName().equals(methodRuleSet)) methodRuleSet = null;
                hasMethodRestriction = true;
                if (request.method() == null || !group.methods().contains(request.method())) continue;
                methodAllowed = true;
            }
            if (ipDenial == null) ipDenial = checkGroupIps(group);
        }
        if (hasMethodRestriction && !methodAllowed) {
            return new FirewallResult(FirewallReason.PATH_GROUP_METHOD_NOT_ALLOWED, methodRuleSet);
        }
        return ipDenial;
    }

    /** A group without any address list denies every client. */
    private FirewallResult checkGroupIps(CompiledPathGroup group) {
        IpRules clientRules = group.allowedClientIps();
        IpRules remoteRules = group.allowedRemoteIps();
        boolean clientAllowed = clientRules.isEmpty() ? !remoteRules.isEmpty() : matchesClientIp(clientRules);
        if (!clientAllowed) {
            return new FirewallResult(FirewallReason.PATH_GROUP_CLIENT_IP_NOT_ALLOWED, group.ruleSetName());
        }
        if (!remoteRules.isEmpty() && !matchesRemoteIp(remoteRules)) {
            return new FirewallResult(FirewallReason.PATH_GROUP_REMOTE_IP_NOT_ALLOWED, group.ruleSetName());
        }
        return null;
    }

    /** Runs only if the allowlist has entries. */
    FirewallResult checkOrigin() {
        if (!hasOriginToCheck() || HttpOrigin.isExactMatch(request.origin(), request.requestUrl())) return null;
        HttpOrigin origin = HttpOrigin.parse(request.origin());
        if (origin == null) return new FirewallResult(FirewallReason.ORIGIN_INVALID, null);
        if (origin.isSameOrigin(HttpOrigin.parseTarget(request.requestUrl()))) return null;
        DomainRules allowedOrigins = (DomainRules) rules.rulesFor(RuleCategory.ALLOWED_ORIGINS);
        if (!allowedOrigins.match(origin)) return new FirewallResult(FirewallReason.ORIGIN_NOT_ALLOWED, null);
        crossOrigin = origin;
        return null;
    }

    /** The result after every check passed. An unchecked origin is not reported, so callers add no CORS headers for it. */
    FirewallResult passed() {
        if (rules.rulesFor(RuleCategory.IGNORED_PATHS).match(path)) {
            return new FirewallResult(crossOrigin != null ? FirewallReason.IGNORED_PATH_CROSS_ORIGIN
                    : FirewallReason.IGNORED_PATH, rules.ruleSetNameFor(RuleCategory.IGNORED_PATHS, path));
        }
        if (crossOrigin == null) return PASSED;
        return new FirewallResult(FirewallReason.CROSS_ORIGIN, rules.ruleSetNameFor(crossOrigin));
    }

    private boolean hasOriginToCheck() {
        String origin = request.origin();
        String requestUrl = request.requestUrl();
        return origin != null && (!origin.isEmpty() || (requestUrl != null && !requestUrl.isEmpty()));
    }

    private IpRules ipRules(RuleCategory category) {
        return (IpRules) rules.rulesFor(category);
    }

    /** An empty list or a missing address matches nothing. */
    private boolean matchesRemoteIp(IpRules ipRules) {
        if (ipRules.isEmpty() || request.remoteIp() == null) return false;
        return ipRules.match(parsedRemoteIp());
    }

    private boolean matchesClientIp(IpRules ipRules) {
        if (ipRules.isEmpty() || request.clientIp() == null) return false;
        return ipRules.match(parsedClientIp());
    }

    private IpAddress parsedClientIp() {
        if (clientIp == null) {
            clientIp = request.clientIp().equals(request.remoteIp()) ? parsedRemoteIp() : new IpAddress(request.clientIp());
        }
        return clientIp;
    }

    private IpAddress parsedRemoteIp() {
        if (remoteIp == null) remoteIp = new IpAddress(request.remoteIp());
        return remoteIp;
    }
}
