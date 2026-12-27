package pers.clare.firewall.rule;

import bench.CidrLookup;
import inet.ipaddr.IPAddressString;
import inet.ipaddr.ipv4.IPv4Address;
import inet.ipaddr.ipv4.IPv4AddressTrie;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jol.info.GraphLayout;

import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/** Benchmark-only package access lets us reuse Firewall's already parsed IPs. */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 4, time = 500, timeUnit = TimeUnit.MILLISECONDS)
@Measurement(iterations = 5, time = 700, timeUnit = TimeUnit.MILLISECONDS)
@Fork(value = 2, jvmArgsAppend = {"-Xms512m", "-Xmx512m", "-XX:+UseG1GC"})
public class TrieComparison {
    private static final int SIZE = 100_000;
    private static final int PROBES = 4096;

    private static IPv4Address parse(String text) {
        return new IPAddressString(text).getAddress().toIPv4();
    }

    private static IPv4AddressTrie buildTrie(List<String> rules) {
        var trie = new IPv4AddressTrie();
        for (String cidr : rules) trie.add(parse(cidr).toPrefixBlock());
        return trie;
    }

    @State(Scope.Thread)
    public static class Inputs {
        final List<String> rules = CidrLookup.rules(SIZE);
    }

    @State(Scope.Thread)
    public static class Lookup {
        IpRules firewall;
        IPv4AddressTrie addressTrie;
        final String[] text = new String[PROBES];
        final IpAddress[] firewallIps = new IpAddress[PROBES];
        final IPv4Address[] trieIps = new IPv4Address[PROBES];
        int cursor;

        @Setup
        public void setup(Inputs inputs) {
            firewall = IpRules.compile(inputs.rules);
            addressTrie = buildTrie(inputs.rules);
            if (addressTrie.size() != SIZE) throw new AssertionError("Missing prefixes");
            var random = new Random(20261225);
            for (int i = 0; i < PROBES; i += 2) {
                int index = random.nextInt(SIZE);
                text[i] = CidrLookup.address(index, random.nextInt(64));
                text[i + 1] = CidrLookup.address(index, 64 + random.nextInt(64));
            }
            for (int i = 0; i < PROBES; i++) {
                firewallIps[i] = new IpAddress(text[i]);
                firewallIps[i].bytes();
                trieIps[i] = parse(text[i]);
                boolean expected = (i & 1) == 0;
                if (firewall.match(firewallIps[i]) != expected || addressTrie.elementContains(trieIps[i]) != expected) {
                    throw new AssertionError("Parsed probe " + i);
                }
                checkText(text[i], expected);
            }
            for (int index : new int[]{0, SIZE / 2, SIZE - 1}) {
                for (int offset : new int[]{0, 63, 64, 127}) {
                    checkText(CidrLookup.address(index, offset), offset < 64);
                }
            }
        }

        private void checkText(String ip, boolean expected) {
            if (firewall.match(ip) != expected || addressTrie.elementContains(parse(ip)) != expected) {
                throw new AssertionError(ip);
            }
        }

        int next() {
            return cursor++ & (PROBES - 1);
        }
    }

    @Benchmark public boolean firewallText(Lookup s) {
        return s.firewall.match(s.text[s.next()]);
    }

    @Benchmark public boolean trieText(Lookup s) {
        return s.addressTrie.elementContains(parse(s.text[s.next()]));
    }

    @Benchmark public boolean firewallParsed(Lookup s) {
        return s.firewall.match(s.firewallIps[s.next()]);
    }

    @Benchmark public boolean trieParsed(Lookup s) {
        return s.addressTrie.elementContains(s.trieIps[s.next()]);
    }

    @Benchmark
    @BenchmarkMode(Mode.AverageTime)
    @OutputTimeUnit(TimeUnit.MILLISECONDS)
    public Object firewallBuild(Inputs s) {
        return IpRules.compile(s.rules);
    }

    @Benchmark
    @BenchmarkMode(Mode.AverageTime)
    @OutputTimeUnit(TimeUnit.MILLISECONDS)
    public Object trieBuild(Inputs s) {
        return buildTrie(s.rules);
    }

    // Keep the reachable-object graph walk out of the timed JMH processes.
    public static void main(String[] args) {
        var inputs = new Inputs();
        var state = new Lookup();
        state.setup(inputs);
        System.out.println("Verified " + PROBES + " probes and 12 boundary cases");
        footprint("Firewall", state.firewall);
        footprint("AddressTrie", state.addressTrie);

        // Memory control only: detach stored keys from IPAddressString's parse metadata.
        var numeric = new IPv4AddressTrie();
        for (String cidr : inputs.rules) {
            IPv4Address address = parse(cidr);
            numeric.add(new IPv4Address(address.intValue()).toPrefixBlock(address.getNetworkPrefixLength()));
        }
        if (!state.addressTrie.equals(numeric)) throw new AssertionError("Numeric prefix set differs");
        for (IPv4Address ip : state.trieIps) {
            if (numeric.elementContains(ip) != state.addressTrie.elementContains(ip)) throw new AssertionError(ip);
        }
        footprint("AddressTrieNumeric", numeric);
    }

    private static void footprint(String name, Object index) {
        var graph = GraphLayout.parseInstance(index);
        System.out.println(name + " bytes=" + graph.totalSize());
        System.out.println(graph.toFootprint());
    }
}
