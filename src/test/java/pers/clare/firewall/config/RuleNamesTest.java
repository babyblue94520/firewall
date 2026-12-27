package pers.clare.firewall.config;

import pers.clare.firewall.TestOutcome;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.boot.context.properties.ConfigurationPropertiesBindingPostProcessor;
import org.springframework.boot.context.properties.bind.BindHandler;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.UnboundConfigurationPropertiesException;
import org.springframework.boot.context.properties.bind.handler.NoUnboundElementsBindHandler;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.ByteArrayResource;
import pers.clare.firewall.service.FirewallService;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.vo.FirewallRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;
import static pers.clare.firewall.TestOutcome.*;

class RuleNamesTest {
    @Test
    void documented_yaml_examples_bind_without_unused_keys() throws IOException {
        Pattern yaml = Pattern.compile("(?ms)^```yaml\\R(firewall:.*?)^```");
        for (String file : new String[]{"README.md", "examples/rules.zh-TW.md"}) {
            var examples = yaml.matcher(Files.readString(Path.of(file)));
            assertTrue(examples.find(), file);
            do {
                var resource = new ByteArrayResource(examples.group(1).getBytes(StandardCharsets.UTF_8));
                var sources = new YamlPropertySourceLoader().load(file, resource);
                var binder = new Binder(ConfigurationPropertySources.from(sources));
                var configuration = binder.bind("firewall", Bindable.of(FirewallConfiguration.class),
                        new NoUnboundElementsBindHandler(BindHandler.DEFAULT)).get();
                new FirewallAutoConfiguration().firewallService(configuration);
            } while (examples.find());
        }
    }

    @Test
    void spring_rejects_removed_keys_including_partially_migrated_groups() {
        try (var context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("rules", Map.of(
                    "firewall.rules.local.allow-ip", "192.168.0.1",
                    "firewall.rules.cloud.path-groups[0].paths", "/internal",
                    "firewall.rules.cloud.path-groups[0].allowed-client-ips", "192.168.0.1",
                    "firewall.rules.cloud.path-groups[0].allow-remote-ip", "10.0.0.1")));
            ConfigurationPropertiesBindingPostProcessor.register(context);
            context.register(FirewallConfiguration.class);
            var failure = assertThrows(BeanCreationException.class, context::refresh);
            var cause = assertInstanceOf(UnboundConfigurationPropertiesException.class,
                    NestedExceptionUtils.getMostSpecificCause(failure));
            assertTrue(cause.getMessage().contains("firewall.rules.local.allow-ip"));
            assertTrue(cause.getMessage().contains("firewall.rules.cloud.path-groups[0].allow-remote-ip"));
        }
    }

    @Test
    void spring_rejects_removed_blocks_and_rules_without_a_name() {
        for (String key : new String[]{
                "firewall.rule.allowed-client-ips[0]",
                "firewall.additional-rule.allowed-client-ips[0]",
                "firewall.rules.allowed-client-ips[0]",
                "firewall.rules.allowed-client-ips"
        }) {
            assertThrows(BeanCreationException.class, () -> bind(Map.of(key, "192.168.0.1")), key);
        }
    }

    @Test
    void named_rule_sets_from_different_sources_are_all_active() {
        var configuration = bind(
                Map.of("firewall.rules.cloud.allowed-client-ips[0]", "192.0.2.2",
                        "firewall.rules.shared.allowed-client-ips[0]", "192.0.2.3"),
                Map.of("firewall.rules.local.allowed-client-ips[0]", "192.0.2.1",
                        "firewall.rules.shared.allowed-client-ips[0]", "192.0.2.4"));
        assertEquals(Set.of("local", "cloud", "shared"), configuration.getRules().keySet());
        FirewallService service = new FirewallAutoConfiguration().firewallService(configuration);
        assertTrue(service.parse(new FirewallRequest("GET", "/", "", null, "192.0.2.1", null)).allowed());
        assertTrue(service.parse(new FirewallRequest("GET", "/", "", null, "192.0.2.2", null)).allowed());
        assertTrue(service.parse(new FirewallRequest("GET", "/", "", null, "192.0.2.3", null)).allowed());
        // The same name still follows Spring's list override.
        assertFalse(service.parse(new FirewallRequest("GET", "/", "", null, "192.0.2.4", null)).allowed());
    }

    @Test
    void missing_rules_and_blank_sets_allow_requests() {
        var request = new FirewallRequest("GET", "/", "", null, "192.0.2.1", null);
        var service = new FirewallAutoConfiguration().firewallService(bind(Map.of()));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(request)));
        // Spring Boot before 4.2 fails to bind these blank values at startup.
        for (String key : new String[]{"firewall.rules", "firewall.rules.local"}) {
            service = new FirewallAutoConfiguration().firewallService(bind(Map.of(key, "")));
            assertEquals(ALLOWED, TestOutcome.of(service.parse(request)), key);
        }
    }

    // Earlier sources have higher precedence.
    @SafeVarargs
    private static FirewallConfiguration bind(Map<String, Object>... sources) {
        try (var context = new AnnotationConfigApplicationContext()) {
            for (int i = 0; i < sources.length; i++) {
                context.getEnvironment().getPropertySources().addLast(new MapPropertySource("rules" + i, sources[i]));
            }
            ConfigurationPropertiesBindingPostProcessor.register(context);
            context.register(FirewallConfiguration.class);
            context.refresh();
            return context.getBean(FirewallConfiguration.class);
        }
    }

    @Test
    void global_ip_denials_take_precedence_and_groups_can_restrict_further() {
        FirewallProperties rules = new FirewallProperties();
        rules.setBlockedClientIps(new String[]{"192.168.1.9"});
        rules.setAllowedClientIps(new String[]{"192.168.0.0/16"});
        rules.setPathGroups(new FirewallProperties.PathGroup[]{
                new FirewallProperties.PathGroup(new String[]{"/reports"}, new String[]{"GET"},
                        new String[]{"192.168.1.0/24", "203.0.113.7"}, null)
        });
        FirewallService service = new FirewallService();
        service.add("test", rules);
        assertEquals(DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", null, "192.168.1.9", null))));
        assertEquals(DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", null, "203.0.113.7", null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", null, "192.168.2.8", null))));
        assertEquals(ALLOWED, TestOutcome.of(service.parse(new FirewallRequest("GET", "/reports", "", null, "192.168.1.8", null))));
        assertEquals(PATH_DENIED, TestOutcome.of(service.parse(new FirewallRequest("POST", "/reports", "", null, "192.168.1.8", null))));
    }
}
