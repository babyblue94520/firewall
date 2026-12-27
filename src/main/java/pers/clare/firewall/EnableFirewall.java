package pers.clare.firewall;

import pers.clare.firewall.config.FirewallConfiguration;

import org.springframework.context.annotation.Import;

import java.lang.annotation.*;

@Target({ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@Import({FirewallConfiguration.class})
public @interface EnableFirewall {
}
