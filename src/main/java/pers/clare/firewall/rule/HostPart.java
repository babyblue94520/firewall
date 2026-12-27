package pers.clare.firewall.rule;

/** Case-insensitive ASCII keys over the original text avoid substring and lowercase copies. */
record HostPart(String text, int start, int end) {
    private static char fold(char c) {
        return c >= 'A' && c <= 'Z' ? (char) (c + ('a' - 'A')) : c;
    }

    @Override
    public int hashCode() {
        int hash = 0;
        for (int i = start; i < end; i++) hash = 31 * hash + fold(text.charAt(i));
        return hash;
    }

    @Override
    public boolean equals(Object obj) {
        if (!(obj instanceof HostPart other) || end - start != other.end - other.start) return false;
        for (int i = start, j = other.start; i < end; i++, j++) {
            if (fold(text.charAt(i)) != fold(other.text.charAt(j))) return false;
        }
        return true;
    }
}
