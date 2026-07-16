package pers.clare.firewall;


import java.util.Collection;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

public class FirewallRule {
    private static final String REGEX_PREFIX = "regex:";

    private final Set<String> fixedRules = ConcurrentHashMap.newKeySet();

    private final Set<String> regexRules = ConcurrentHashMap.newKeySet();

    private Pattern regexRule = null;

    public FirewallRule() {
    }

    public FirewallRule(String... array) {
        add(array);
    }

    public FirewallRule(Collection<String> collection) {
        add(collection);
    }

    public void add(Collection<String> collection) {
        if (collection == null || collection.isEmpty()) return;
        for (String data : collection) {
            add(data);
        }
    }

    public void add(String... array) {
        if (array == null) return;
        for (String data : array) {
            add(data);
        }
    }

    public void add(String data) {
        if (data == null || data.isEmpty()) return;
        if (data.startsWith(REGEX_PREFIX)) {
            String rule = data.substring(REGEX_PREFIX.length());
            regexRules.add(rule);
            regexRule = null;
        } else {
            fixedRules.add(data);
        }
    }

    public boolean isEmpty() {
        return fixedRules.isEmpty() && regexRules.isEmpty();
    }

    public boolean match(String data) {
        if (data == null) return false;
        if (isEmpty()) return false;
        if (fixedRules.contains(data)) return true;
        if (regexRules.isEmpty()) return false;
        if (regexRule == null && (regexRule = toPattern(regexRules)) == null) return false;
        return regexRule.matcher(data).find();
    }

    private Pattern toPattern(Set<String> regexRules) {
        if (regexRules == null || regexRules.isEmpty()) return null;
        StringBuilder sb = new StringBuilder();
        for (String value : regexRules) {
            sb.append('(').append(value).append(')').append('|');
        }
        sb.delete(sb.length() - 1, sb.length());
        return Pattern.compile(sb.toString());
    }
}
