package pers.clare.firewall.rule;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** A numeric address and the number of significant network bits. */
record Cidr(byte[] network, int prefix) {

    static Cidr compile(String rule) {
        int slash = rule.indexOf('/');
        byte[] network = address(slash < 0 ? rule : rule.substring(0, slash));
        if (network != null) {
            if (slash < 0) return new Cidr(network, network.length * 8);
            int prefix = decimal(rule, slash + 1, rule.length());
            if (prefix >= 0 && prefix <= network.length * 8) return new Cidr(network, prefix);
        }
        throw new IllegalArgumentException("Expected an IP literal or CIDR: " + rule);
    }

    static byte[] address(String value) {
        if (value == null || value.length() > 45) return null;
        if (value.indexOf(':') < 0) {
            byte[] ip = new byte[4];
            int start = 0;
            for (int i = 0; i < ip.length; i++) {
                int end = i == 3 ? value.length() : value.indexOf('.', start);
                int part = decimal(value, start, end);
                if (part < 0 || part > 255) return null;
                ip[i] = (byte) part;
                start = end + 1;
            }
            return ip;
        }
        // Brackets force the JDK's IPv6 literal parser. Reject scopes and embedded brackets.
        if (value.indexOf('%') >= 0 || value.indexOf('[') >= 0 || value.indexOf(']') >= 0) return null;
        try {
            byte[] ip = InetAddress.getByName("[" + value + "]").getAddress();
            if (ip.length == 16) return ip;
            // The JDK converts IPv4-mapped IPv6 literals to IPv4. Preserve the input family.
            byte[] mapped = new byte[16];
            mapped[10] = mapped[11] = (byte) 0xff;
            System.arraycopy(ip, 0, mapped, 12, 4);
            return mapped;
        } catch (UnknownHostException ignored) {
            return null;
        }
    }

    /** Removes surrounding whitespace, a port, IPv6 brackets and an IPv6 zone. Returns the same instance if plain. */
    static String undecorate(String value) {
        String ip = value.strip();
        if (ip.startsWith("[")) {
            int close = ip.indexOf(']');
            if (close < 0 || (close + 1 < ip.length() && ip.charAt(close + 1) != ':')) return ip;
            ip = ip.substring(1, close);
        } else {
            // A colon after dotted decimal can only start a port. This includes IPv4-mapped IPv6.
            int dot = ip.lastIndexOf('.');
            int colon = dot < 0 ? -1 : ip.indexOf(':', dot);
            if (colon >= 0) ip = ip.substring(0, colon);
        }
        int zone = ip.indexOf('%');
        return zone < 0 ? ip : ip.substring(0, zone);
    }

    static boolean isMapped(byte[] address) {
        if (address.length != 16 || address[10] != (byte) 0xff || address[11] != (byte) 0xff) return false;
        for (int i = 0; i < 10; i++) {
            if (address[i] != 0) return false;
        }
        return true;
    }

    static String dotted(byte[] ipv4) {
        return (ipv4[0] & 255) + "." + (ipv4[1] & 255) + "." + (ipv4[2] & 255) + "." + (ipv4[3] & 255);
    }

    private static int decimal(String value, int start, int end) {
        if (end <= start || end - start > 3 || (end - start > 1 && value.charAt(start) == '0')) return -1;
        int result = 0;
        for (int i = start; i < end; i++) {
            int digit = value.charAt(i) - '0';
            if (digit < 0 || digit > 9) return -1;
            result = result * 10 + digit;
        }
        return result;
    }
}
