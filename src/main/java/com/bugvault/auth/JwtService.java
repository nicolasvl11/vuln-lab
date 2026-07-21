package com.bugvault.auth;

import com.bugvault.config.VulnFlags;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Date;

@Service
@Slf4j
public class JwtService {

    private final VulnFlags vulnFlags;
    private final SecretKey key;
    private final long expirationMs;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public JwtService(VulnFlags vulnFlags,
                      @Value("${app.jwt.secret}") String secret,
                      @Value("${app.jwt.expiration-ms}") long expirationMs) {
        this.vulnFlags = vulnFlags;
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
    }

    /** Issues a correctly HS256-signed token. Issuing is never the vulnerable part. */
    public String issue(String username, String role) {
        Date now = new Date();
        return Jwts.builder()
                .subject(username)
                .claim("role", role)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + expirationMs))
                .signWith(key)
                .compact();
    }

    /**
     * V8 — Broken JWT Authentication (CWE-287 / CWE-347, A07)
     *
     * VULNERABLE: the verifier trusts the "alg" value from the attacker-controlled
     *   header. If a request presents alg=none, the token is parsed as unsecured —
     *   no signature required. An attacker forges {"sub":"x","role":"ADMIN"} and is
     *   accepted as admin. This is the classic "alg:none" bypass.
     *
     * SECURE: the algorithm is pinned server-side. Only an HS256 signature made with
     *   our secret is accepted; alg=none (and any other alg) is rejected.
     */
    public Claims validate(String token) {
        if (vulnFlags.isJwtNone() && "none".equalsIgnoreCase(headerAlg(token))) {
            log.warn("Accepting unsigned (alg:none) token — VULNERABLE mode");
            Jwt<?, Claims> jwt = Jwts.parser().unsecured().build().parseUnsecuredClaims(token);
            return jwt.getPayload();
        }
        Jws<Claims> jws = Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
        return jws.getPayload();
    }

    private String headerAlg(String token) {
        try {
            String headerJson = new String(
                    Base64.getUrlDecoder().decode(token.split("\\.")[0]), StandardCharsets.UTF_8);
            JsonNode node = objectMapper.readTree(headerJson);
            return node.path("alg").asText(null);
        } catch (Exception e) {
            return null;
        }
    }
}
