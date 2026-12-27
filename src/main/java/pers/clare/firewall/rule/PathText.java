package pers.clare.firewall.rule;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;

/** Gives each path one spelling, so rules and routers agree on it. Internal to this library. */
public final class PathText {
    private PathText() {
    }

    /**
     * Decodes percent escapes once. Returns null for a missing or relative path, a path with a query or fragment,
     * and a path that servers can interpret in different ways.
     */
    public static String decode(String path) {
        if (path == null || !path.startsWith("/")) return null;
        // Checked before decoding, because %3F and %23 are ordinary characters of a path.
        if (path.indexOf('?') >= 0 || path.indexOf('#') >= 0) return null;
        String decoded = path.indexOf('%') < 0 ? path : decodeEscapes(path);
        return decoded == null || isAmbiguous(decoded) ? null : decoded;
    }

    private static String decodeEscapes(String path) {
        byte[] source = path.getBytes(StandardCharsets.UTF_8);
        byte[] target = new byte[source.length];
        int length = 0;
        for (int i = 0; i < source.length; i++) {
            byte b = source[i];
            if (b == '%') {
                if (i + 2 >= source.length) return null;
                int high = hex(source[i + 1]);
                int low = hex(source[i + 2]);
                if (high < 0 || low < 0) return null;
                b = (byte) (high << 4 | low);
                // An encoded slash hides a segment boundary. An encoded percent sign allows double encoding.
                if (b == '/' || b == '%') return null;
                i += 2;
            }
            target[length++] = b;
        }
        try {
            // Unlike the String constructor, a new decoder rejects malformed UTF-8.
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(target, 0, length)).toString();
        } catch (CharacterCodingException ignored) {
            return null;
        }
    }

    private static int hex(byte b) {
        if (b >= '0' && b <= '9') return b - '0';
        if (b >= 'a' && b <= 'f') return b - 'a' + 10;
        if (b >= 'A' && b <= 'F') return b - 'A' + 10;
        return -1;
    }

    /** Finds path parameters, backslashes, control characters, repeated slashes and dot segments. */
    private static boolean isAmbiguous(String path) {
        int segment = 0;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == ';' || c == '\\' || c < ' ' || c == 127) return true;
            if (c != '/') continue;
            if (i > 0 && path.charAt(i - 1) == '/') return true;
            if (isDotSegment(path, segment, i)) return true;
            segment = i + 1;
        }
        return isDotSegment(path, segment, path.length());
    }

    private static boolean isDotSegment(String path, int start, int end) {
        int length = end - start;
        return (length == 1 || length == 2) && path.charAt(start) == '.' && path.charAt(end - 1) == '.';
    }
}
