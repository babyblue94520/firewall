package pers.clare.firewall.input;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "fixtures.values")
public class ValueFixtures {
    private String[] matching = {};

    private String[] nonMatching = {};

    public String[] getMatching() {
        return matching;
    }

    public void setMatching(String[] matching) {
        this.matching = matching;
    }

    public String[] getNonMatching() {
        return nonMatching;
    }

    public void setNonMatching(String[] nonMatching) {
        this.nonMatching = nonMatching;
    }
}
