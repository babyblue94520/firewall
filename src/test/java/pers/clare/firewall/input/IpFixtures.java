package pers.clare.firewall.input;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "fixtures.ip-samples")
public class IpFixtures {
    @NestedConfigurationProperty
    private IpSamples matching = new IpSamples();

    @NestedConfigurationProperty
    private IpSamples nonMatching = new IpSamples();

    public IpSamples getMatching() {
        return matching;
    }

    public void setMatching(IpSamples matching) {
        this.matching = matching;
    }

    public IpSamples getNonMatching() {
        return nonMatching;
    }

    public void setNonMatching(IpSamples nonMatching) {
        this.nonMatching = nonMatching;
    }
}
