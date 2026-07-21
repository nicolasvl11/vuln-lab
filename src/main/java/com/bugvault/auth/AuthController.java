package com.bugvault.auth;

import com.bugvault.audit.AuditPublisher;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Slf4j
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditPublisher auditPublisher;

    public record LoginRequest(String username, String password) {}
    public record TokenResponse(String token) {}
    public record IdentityResponse(String username, String role) {}

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        User user = userRepository.findByUsername(request.username()).orElse(null);
        if (user == null || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            auditPublisher.publish(request.username(), "LOGIN_FAILED", "auth");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid credentials");
        }
        String token = jwtService.issue(user.getUsername(), user.getRole());
        auditPublisher.publish(user.getUsername(), "LOGIN_SUCCESS", "auth");
        return ResponseEntity.ok(new TokenResponse(token));
    }

    /**
     * V8 — Broken JWT Authentication (CWE-287)
     *
     * Returns the identity carried by the presented Bearer token. In vulnerable mode
     * a forged alg:none token claiming role=ADMIN is accepted here.
     */
    @GetMapping("/me")
    public ResponseEntity<?> me(@RequestHeader("Authorization") String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Missing bearer token");
        }
        String token = authorization.substring("Bearer ".length());
        try {
            Claims claims = jwtService.validate(token);
            String username = claims.getSubject();
            String role = String.valueOf(claims.get("role"));
            auditPublisher.publish(username, "TOKEN_VALIDATED", role);
            return ResponseEntity.ok(new IdentityResponse(username, role));
        } catch (JwtException e) {
            auditPublisher.publish("unknown", "TOKEN_REJECTED", e.getClass().getSimpleName());
            log.warn("JWT rejected: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid token");
        }
    }
}
