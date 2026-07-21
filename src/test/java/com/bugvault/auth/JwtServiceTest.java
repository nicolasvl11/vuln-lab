package com.bugvault.auth;

import com.bugvault.config.VulnFlags;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * V8 — Broken JWT Authentication / alg:none bypass (CWE-287, CWE-347)
 *
 * Unit tests for JwtService. Forges an unsigned (alg:none) token by hand — exactly
 * what an attacker does with any JWT-editing tool — and checks whether the verifier
 * accepts the forged ADMIN identity.
 */
class JwtServiceTest {

    static final String SECRET = "test-secret-key-min-32-chars-xxxxxxxxxxx";

    /** Hand-crafts a valid alg:none JWT: base64url(header).base64url(payload). (empty sig) */
    static String forgeNoneToken(String subject, String role) {
        String header = base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = base64Url("{\"sub\":\"" + subject + "\",\"role\":\"" + role + "\"}");
        return header + "." + payload + ".";
    }

    private static String base64Url(String s) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    VulnFlags vulnFlags;
    JwtService jwtService;

    @BeforeEach
    void setup() {
        vulnFlags = new VulnFlags();
        jwtService = new JwtService(vulnFlags, SECRET, 86_400_000L);
    }

    @Nested
    class Vulnerable {

        @BeforeEach
        void enable() {
            vulnFlags.setJwtNone(true);
        }

        @Test
        void exploit_succeeds_forgedAdminTokenAccepted() {
            String forged = forgeNoneToken("attacker", "ADMIN");

            Claims claims = jwtService.validate(forged);

            assertThat(claims.getSubject()).isEqualTo("attacker");
            assertThat(claims.get("role")).isEqualTo("ADMIN");
        }

        @Test
        void legitSignedToken_stillValidates() {
            String signed = jwtService.issue("alice", "USER");

            Claims claims = jwtService.validate(signed);

            assertThat(claims.getSubject()).isEqualTo("alice");
            assertThat(claims.get("role")).isEqualTo("USER");
        }
    }

    @Nested
    class Secure {

        @BeforeEach
        void disable() {
            vulnFlags.setJwtNone(false);
        }

        @Test
        void exploit_blocked_forgedAdminTokenRejected() {
            String forged = forgeNoneToken("attacker", "ADMIN");

            assertThatThrownBy(() -> jwtService.validate(forged))
                    .isInstanceOf(JwtException.class);
        }

        @Test
        void legitSignedToken_stillValidates() {
            String signed = jwtService.issue("alice", "USER");

            Claims claims = jwtService.validate(signed);

            assertThat(claims.getSubject()).isEqualTo("alice");
        }

        @Test
        void tamperedSignature_rejected() {
            String signed = jwtService.issue("alice", "USER");
            String tampered = signed.substring(0, signed.length() - 3) + "aaa";

            assertThatThrownBy(() -> jwtService.validate(tampered))
                    .isInstanceOf(JwtException.class);
        }
    }
}
