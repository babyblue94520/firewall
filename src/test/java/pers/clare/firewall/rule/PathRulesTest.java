package pers.clare.firewall.rule;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

class PathRulesTest {

    @Test
    void merging_keeps_old_snapshots_and_ignores_duplicates() {
        PathRules original = PathRules.compile(List.of("/health", "/assets/**"));
        assertSame(original, original.merge(PathRules.compile(List.of("/health", "/assets/**"))));
        PathRules more = original.merge(PathRules.compile(List.of("/ready")))
                .merge(PathRules.compile(List.of("/docs/**", "/**/*.css")));
        assertTrue(more.match("/health"));
        assertTrue(more.match("/ready"));
        assertTrue(more.match("/assets/logo.png"));
        assertTrue(more.match("/docs/index.html"));
        assertTrue(more.match("/app.css"));
        assertFalse(original.match("/ready"));
        assertFalse(original.match("/docs/index.html"));
        assertFalse(original.match("/app.css"));
    }

    @Test
    void missing_path_matches_nothing() {
        assertFalse(PathRules.compile(List.of("/admin/**")).match(null));
    }

    @Test
    void exact_paths_are_literal_and_case_sensitive() {
        PathRules rule = PathRules.compile(List.of("/admin", "/v1.0", "/x/"));
        assertTrue(rule.match("/admin"));
        assertTrue(rule.match("/v1.0"));
        assertTrue(rule.match("/x/"));
        for (String path : List.of("/Admin", "/admin/", "/admin/users", "/v1a0", "/x")) {
            assertFalse(rule.match(path), path);
        }
    }

    @Test
    void subtree_includes_the_base_and_requires_a_segment_boundary() {
        PathRules rule = PathRules.compile(List.of("/admin/**"));
        for (String path : List.of("/admin", "/admin/", "/admin/users", "/admin/users/list")) {
            assertTrue(rule.match(path), path);
        }
        for (String path : List.of("/administrator", "/admin2", "/admin.css", "/user/admin", "/Admin", "/admin%2Fusers")) {
            assertFalse(rule.match(path), path);
        }
    }

    @Test
    void root_subtree_covers_only_absolute_paths() {
        PathRules rule = PathRules.compile(List.of("/**", "/other/**"));
        assertTrue(rule.match("/"));
        assertTrue(rule.match("/x/y"));
        assertFalse(rule.match(null));
        assertFalse(rule.match(""));
        assertFalse(rule.match("relative"));
    }

    @Test
    void stars_consume_one_nonempty_segment_and_can_precede_a_subtree() {
        PathRules rule = PathRules.compile(List.of("/api/*/order/*", "/files/*/**"));
        assertTrue(rule.match("/api/v1/order/123"));
        assertTrue(rule.match("/api/中文/order/abc"));
        assertTrue(rule.match("/files/a"));
        assertTrue(rule.match("/files/a/b/c"));
        for (String path : List.of("/api//order/1", "/api/v1/order/", "/api/v1/order/1/", "/api/v1/order/1/a",
                "/api/order/1", "/files", "/files/", "/files//a")) {
            assertFalse(rule.match(path), path);
        }
    }

    @Test
    void literal_and_wildcard_branches_can_both_match_a_segment() {
        PathRules rule = PathRules.compile(List.of("/a/*/x", "/a/b/*", "/a/b/c/**", "/a/*/x/y", "/a/bb/**"));
        assertTrue(rule.match("/a/b/z"));
        assertTrue(rule.match("/a/b/c/d"));
        assertTrue(rule.match("/a/b/x/y"));
        assertTrue(rule.match("/a/bb"));
        assertTrue(rule.match("/a/bb/x"));
        assertFalse(rule.match("/a/b/cd/z"));
        assertFalse(rule.match("/a/b"));
    }

    @Test
    void extensions_match_the_last_suffix_at_any_depth() {
        PathRules rule = PathRules.compile(List.of("/**/*.js", "/**/*.json", "/**/*.css"));
        for (String path : List.of("/index.js", "/a/main.min.js", "/b/c/page.css", "/a.json", "/.js")) {
            assertTrue(rule.match(path), path);
        }
        for (String path : List.of("/app.js.map", "/a.jsx", "/a.js/b", "/a.js/", "/a.JS", "a.js", "/css")) {
            assertFalse(rule.match(path), path);
        }
    }

    @Test
    void rejects_invalid_wildcards_queries_and_fragments() {
        for (String invalid : List.of("/a/**/b", "/a/***", "/prefix*", "/*.css",
                "/**/*.", "/**/*.tar.gz", "/**/*.js/x", "/**/*.*", "/x//**", "relative/*", "/a?", "/a#x")) {
            assertThrows(IllegalArgumentException.class, () -> PathRules.compile(List.of("/ready", "/v1/**", invalid)), invalid);
        }
    }

    @Test
    void overlapping_stars_and_literal_branches_match_the_union_of_individual_rules() {
        List<String> patterns = List.of("/a/*/x", "/a/b/*/end", "/a/*/c/**", "/a/bc/**", "/*/b/c",
                "/a/*/c", "/*/*/d/*", "/a/b/d", "/a/b/d/*/more", "/**/*.js", "/a/圖/*", "/a/z/**");
        var individual = patterns.stream().map(pattern -> PathRules.compile(List.of(pattern))).toList();
        var combined = PathRules.compile(patterns);
        var merged = PathRules.EMPTY;
        for (String pattern : patterns) merged = merged.merge(PathRules.compile(List.of(pattern)));
        for (String first : List.of("", "a", "aa", "b", "圖")) {
            for (String second : List.of("", "a", "b", "bc", "z", "圖")) {
                for (String third : List.of("", "x", "d", "c", "cd", "app.js")) {
                    for (String tail : List.of("", "/", "/end", "/item", "/end/more", "/item.js")) {
                        String path = "/" + first + "/" + second + "/" + third + tail;
                        boolean expected = individual.stream().anyMatch(rule -> rule.match(path));
                        assertEquals(expected, combined.match(path), path);
                        assertEquals(expected, merged.match(path), path);
                    }
                }
            }
        }
    }

    @Test
    void shared_prefixes_and_sparse_unicode_branches_match_a_linear_reference() {
        var bases = new ArrayList<>(List.of("/api", "/api2", "/a", "/z", "/圖", "/😀", "/😀新"));
        for (int i = 0; i < 256; i++) bases.add("/teams/team" + i);
        Collections.shuffle(bases, new Random(47));
        var rules = bases.stream().map(base -> base + "/**").toList();
        var indexed = PathRules.compile(rules.subList(0, 100))
                .merge(PathRules.compile(rules.subList(100, rules.size())));
        for (String base : bases) {
            for (String tail : List.of("", "/", "/item/123", "Extra", "0", ".css")) {
                String path = base + tail;
                boolean expected = bases.stream().anyMatch(p -> path.equals(p) || path.startsWith(p + "/"));
                assertEquals(expected, indexed.match(path), path);
            }
        }
    }
}
