package com.bugvault.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.util.HashMap;
import java.util.Map;

/**
 * V7 — Security Misconfiguration (CWE-200), actuator half.
 *
 * The exposed-actuator part of V7 is driven by static properties that Spring binds at
 * startup (management.endpoints.web.exposure.include=*, env.show-values=always), so a
 * runtime boolean check in a @Bean can't undo it. This runs early enough to rewrite
 * those properties: when the app is hardened (mode=secure OR misconfig=false) it clamps
 * actuator exposure down to health/info and hides values. Otherwise it leaves the
 * deliberately wide-open configuration untouched.
 *
 * Registered via META-INF/spring.factories.
 */
public class VulnEnvironmentPostProcessor implements EnvironmentPostProcessor {

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        boolean secureMode = "secure".equalsIgnoreCase(environment.getProperty("vuln.mode", "vulnerable"));
        boolean misconfigOff = "false".equalsIgnoreCase(environment.getProperty("vuln.misconfig", "true"));

        if (!(secureMode || misconfigOff)) {
            return; // stay vulnerable — leave the wide-open actuator config in place
        }

        Map<String, Object> hardened = new HashMap<>();
        hardened.put("management.endpoints.web.exposure.include", "health,info");
        hardened.put("management.endpoint.env.show-values", "never");
        hardened.put("management.endpoint.health.show-details", "never");
        environment.getPropertySources().addFirst(
                new MapPropertySource("vulnHardenedActuator", hardened));
    }
}
