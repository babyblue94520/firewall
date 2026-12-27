package pers.clare.firewall.service;

import pers.clare.firewall.rule.RuleCategory;
import pers.clare.firewall.rule.RuleSnapshot;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.vo.FirewallResult;

import java.util.ArrayList;
import java.util.List;

/** The checks that one rule snapshot needs, in priority order. Built when the rules change and shared by all requests. */
final class CheckList {
    /** Returns the denial, or null to continue with the next check. */
    interface Check {
        FirewallResult run(RequestCheck request);
    }

    private final RuleSnapshot rules;
    private final Check[] checks;

    CheckList(RuleSnapshot rules) {
        this.rules = rules;
        List<Check> list = new ArrayList<>();
        if (has(RuleCategory.BLOCKED_REMOTE_IPS)) list.add(RequestCheck::checkBlockedRemoteIp);
        if (has(RuleCategory.BLOCKED_CLIENT_IPS)) list.add(RequestCheck::checkBlockedClientIp);
        // WARNING: an empty allowlist adds no check and allows every address, the same as no allowlist.
        if (has(RuleCategory.ALLOWED_REMOTE_IPS)) list.add(RequestCheck::checkAllowedRemoteIp);
        if (has(RuleCategory.ALLOWED_CLIENT_IPS)) list.add(RequestCheck::checkAllowedClientIp);
        // Every later path check uses the path decoded here.
        if (rules.hasPathRules()) list.add(RequestCheck::checkPathText);
        if (has(RuleCategory.PROTECTED_PATHS)) list.add(RequestCheck::checkProtectedPath);
        if (!rules.pathGroups().isEmpty()) list.add(RequestCheck::checkPathGroups);
        // WARNING: without allowed origins, cross-origin requests are not checked.
        if (has(RuleCategory.ALLOWED_ORIGINS)) list.add(RequestCheck::checkOrigin);
        checks = list.toArray(new Check[0]);
    }

    private boolean has(RuleCategory category) {
        return !rules.rulesFor(category).isEmpty();
    }

    FirewallResult run(FirewallRequest request) {
        RequestCheck requestCheck = new RequestCheck(rules, request);
        for (Check check : checks) {
            FirewallResult denial = check.run(requestCheck);
            if (denial != null) return denial;
        }
        return requestCheck.passed();
    }
}
