package pers.clare.firewall.config;

import pers.clare.firewall.vo.FirewallProperties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import java.util.LinkedHashMap;
import java.util.Map;

@Configuration
@ConfigurationProperties(prefix = "firewall", ignoreUnknownFields = false)
public class FirewallConfiguration {

    /** Named rule sets. All of them are active together. The name only identifies the set. */
    private Map<String, FirewallProperties> rules = new LinkedHashMap<>();

    public Map<String, FirewallProperties> getRules() {
        return rules;
    }

    public void setRules(Map<String, FirewallProperties> rules) {
        this.rules = rules;
    }

}
