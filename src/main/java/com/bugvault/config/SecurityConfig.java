package com.bugvault.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final VulnFlags vulnFlags;

    /**
     * V7 — Security Misconfiguration (CWE-200 / A05:2021)
     *
     * VULNERABLE (misconfig=true):
     *   Security headers disabled — no X-Frame-Options, no X-Content-Type-Options,
     *   no Referrer-Policy. Combined with all-actuator exposure in application.yml.
     *
     * SECURE (misconfig=false):
     *   Spring Security default headers applied:
     *   X-Frame-Options: DENY, X-Content-Type-Options: nosniff,
     *   Cache-Control: no-cache, no-store, must-revalidate, etc.
     *
     * V4 — httpBasic auth is required only for /notes/{id} (single-note view), so the
     * app knows "who is asking" for the IDOR check in NoteController. Everything else
     * (list, search, files, export, actuator) stays open to match the existing surface.
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, "/notes", "/notes/search").permitAll()
                        .requestMatchers("/notes", "/notes/**").authenticated()
                        .anyRequest().permitAll())
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(Customizer.withDefaults());

        if (vulnFlags.isMisconfig()) {
            // VULNERABLE: strip all default security headers
            http.headers(AbstractHttpConfigurer::disable);
        }
        // else: Spring Security's default headers apply automatically

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
