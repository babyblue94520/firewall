package pers.clare.firewall.config;

import pers.clare.firewall.service.FirewallService;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

@AutoConfiguration
@ConditionalOnBean(FirewallConfiguration.class)
public class FirewallAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(FirewallService.class)
    public FirewallService firewallService(FirewallConfiguration configuration) {
        FirewallService firewallService = new FirewallService();
        firewallService.add(configuration.getRules());
        return firewallService;
    }
}
