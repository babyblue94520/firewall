package bench;

import com.sun.guardian.core.utils.match.IpMatcher;
import org.casbin.jcasbin.main.SyncedEnforcer;
import org.casbin.jcasbin.model.Model;
import org.eclipse.jetty.util.InetAddressSet;
import org.openjdk.jmh.annotations.*;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import pers.clare.firewall.rule.RuleCategory;
import pers.clare.firewall.rule.RuleRegistry;
import pers.clare.firewall.vo.FirewallProperties;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;

@State(Scope.Thread)
@Fork(value = 1, jvmArgsAppend = {"-Xms512m", "-Xmx512m", "-XX:+UseG1GC"})
@Warmup(iterations = 3, time = 500, timeUnit = TimeUnit.MILLISECONDS)
@Measurement(iterations = 4, time = 750, timeUnit = TimeUnit.MILLISECONDS)
@BenchmarkMode({Mode.Throughput, Mode.SampleTime})
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class CidrLookup {
    @Param({"Firewall", "Guardian", "Jetty", "Spring", "jCasbin"})
    public String engine;

    @Param({"100", "1000", "10000", "100000"})
    public int size;

    interface Lookup {
        boolean contains(String ip) throws UnknownHostException;
    }

    static Lookup build(String engine, List<String> rules) {
        return switch (engine) {
            case "Firewall" -> {
                var properties = new FirewallProperties();
                properties.setAllowedClientIps(rules.toArray(String[]::new));
                var registry = new RuleRegistry();
                registry.add(Map.of("benchmark", properties));
                yield registry.activeSnapshot().rulesFor(RuleCategory.ALLOWED_CLIENT_IPS)::match;
            }
            case "Guardian" -> ip -> rules.stream().anyMatch(rule -> IpMatcher.matches(ip, rule));
            case "Jetty" -> {
                InetAddressSet set = new InetAddressSet();
                set.addAll(rules);
                yield ip -> set.test(InetAddress.getByName(ip));
            }
            case "Spring" -> {
                IpAddressMatcher[] list = rules.stream().map(IpAddressMatcher::new).toArray(IpAddressMatcher[]::new);
                yield ip -> {
                    for (IpAddressMatcher matcher : list) {
                        if (matcher.matches(ip)) return true;
                    }
                    return false;
                };
            }
            case "jCasbin" -> {
                SyncedEnforcer enforcer = casbin();
                List<List<String>> policies = new ArrayList<>(rules.size());
                for (String rule : rules) policies.add(List.of(rule));
                if (!enforcer.addPolicies(policies)) throw new IllegalArgumentException("jCasbin policies");
                yield ip -> enforcer.enforce(ip);
            }
            default -> throw new IllegalArgumentException(engine);
        };
    }

    // One policy per CIDR, evaluated by the enforcer's matcher expression.
    static final String CASBIN_MODEL = """
            [request_definition]
            r = ip
            [policy_definition]
            p = cidr
            [policy_effect]
            e = some(where (p.eft == allow))
            [matchers]
            m = ipMatch(r.ip, p.cidr)
            """;

    static SyncedEnforcer casbin() {
        SyncedEnforcer enforcer = new SyncedEnforcer(Model.newModelFromString(CASBIN_MODEL));
        enforcer.enableLog(false);
        return enforcer;
    }

    // Permute 2^17 /25 blocks in 10/8. Only the lower /26 of each block is listed.
    public static String address(int index, int offset) {
        int bits = ((index * 65521 + 12345) & 0x1ffff) * 128 + offset;
        return "10." + (bits >>> 16) + "." + ((bits >>> 8) & 255) + "." + (bits & 255);
    }

    public static List<String> rules(int size) {
        if (size < 1 || size > 131072) throw new IllegalArgumentException("size");
        List<String> result = new ArrayList<>(size);
        for (int i = 0; i < size; i++) result.add(address(i, 0) + "/26");
        return result;
    }

    private final String[] probes = new String[4096];
    private int cursor;
    private Lookup lookup;

    @Setup
    public void setup() throws UnknownHostException {
        lookup = build(engine, rules(size));
        Random rng = new Random(20261225);
        for (int i = 0; i < probes.length; i += 2) {
            int index = rng.nextInt(size);
            probes[i] = address(index, rng.nextInt(64));
            probes[i + 1] = address(index, 64 + rng.nextInt(64));
        }
        for (int index : new int[]{0, size / 2, size - 1}) {
            for (int offset : new int[]{0, 63, 64, 127}) {
                if (lookup.contains(address(index, offset)) != (offset < 64)) {
                    throw new AssertionError(engine + " " + index + " " + offset);
                }
            }
        }
    }

    @Benchmark
    public boolean lookup() throws UnknownHostException {
        return lookup.contains(probes[cursor++ & (probes.length - 1)]);
    }
}
