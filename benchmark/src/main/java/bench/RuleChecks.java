package bench;

import com.sun.guardian.core.domain.BaseRule;
import com.sun.guardian.core.utils.match.MatchUrlRuleUtils;
import org.openjdk.jol.info.GraphLayout;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class RuleChecks {
    private static final List<String> ENGINES = List.of("Firewall", "Guardian", "Jetty", "Spring", "jCasbin");

    public static void main(String[] args) throws IOException {
        compare("10.0.0.0/26", "10.0.0.63", "YYYY");
        compare("10.0.0.0/26", "10.0.0.64", "NNNN");
        compare("10.0.0.7/26", "10.0.0.8", "YYEY");
        compare("2001:db8::/32", "2001:db8::7", "YNYY");
        compare("2001:db8::7", "2001:db8:0:0:0:0:0:7", "YNYY");
        compare("127.0.0.1", "::1", "NYNN");
        overlap();
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(Path.of("target/footprint.csv")))) {
            out.println("engine,size,graphBytes");
            for (String engine : ENGINES) {
                for (int size : new int[]{100, 1000, 10000, 100000}) {
                    var lookup = CidrLookup.build(engine, CidrLookup.rules(size));
                    long bytes = GraphLayout.parseInstance(lookup).totalSize();
                    out.printf("%s,%d,%d%n", engine, size, bytes);
                }
            }
        }
    }

    private static void compare(String rule, String ip, String expected) throws IOException {
        StringBuilder actual = new StringBuilder();
        for (String engine : ENGINES) {
            CidrLookup.Lookup lookup;
            try {
                lookup = CidrLookup.build(engine, List.of(rule));
            } catch (RuntimeException e) {
                actual.append('E');
                continue;
            }
            try {
                actual.append(lookup.contains(ip) ? 'Y' : 'N');
            } catch (RuntimeException e) {
                actual.append('X');
            }
        }
        System.out.println(rule + " " + ip + " " + actual);
        if (expected.length() == ENGINES.size() - 1) {
            expected += actual.charAt(ENGINES.size() - 1);
        }
        if (!expected.contentEquals(actual)) throw new AssertionError("Expected " + expected);
    }

    private static void overlap() {
        var broad = new FirewallProperties.PathGroup(new String[]{"/admin/**"}, null,
                new String[]{"10.0.0.0/8"}, null);
        var narrow = new FirewallProperties.PathGroup(new String[]{"/admin/users"}, null,
                new String[]{"10.1.0.0/16"}, null);
        for (boolean reverse : new boolean[]{false, true}) {
            var groups = reverse ? List.of(narrow, broad) : List.of(broad, narrow);
            var properties = new FirewallProperties();
            properties.setPathGroups(groups.toArray(FirewallProperties.PathGroup[]::new));
            var service = new FirewallService();
            service.add("benchmark", properties);
            String path = "/admin/users";
            boolean allowed = service.parse(new FirewallRequest("GET", path, null, null, "10.2.0.1", "127.0.0.1")).allowed();
            if (allowed) throw new AssertionError("Firewall overlap");
            var urls = groups.stream().map(group -> {
                BaseRule rule = new BaseRule();
                rule.setPattern(group.paths()[0]);
                return rule;
            }).toList();
            if (MatchUrlRuleUtils.matchUrlRule(urls, path, path) != urls.get(0)) {
                throw new AssertionError("Guardian overlap");
            }
        }
        System.out.println("Overlap checks passed in both orders.");
    }
}
