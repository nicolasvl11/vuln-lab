package com.bugvault.config;

import com.bugvault.auth.User;
import com.bugvault.auth.UserRepository;
import com.bugvault.notes.Note;
import com.bugvault.notes.NoteRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Seeds two users (alice, bob) each with a private note — fixture data for the
 * V4 IDOR demo (one user reading the other's private note by guessing its ID).
 * Passwords are BCrypt-encoded through the Spring context, never hardcoded hashes.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final NoteRepository noteRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) {
        if (userRepository.existsByUsername("alice")) {
            log.debug("Seed data already present, skipping");
            return;
        }

        User alice = userRepository.save(User.builder()
                .username("alice")
                .passwordHash(passwordEncoder.encode("alice123"))
                .role("USER")
                .build());

        User bob = userRepository.save(User.builder()
                .username("bob")
                .passwordHash(passwordEncoder.encode("bob123"))
                .role("USER")
                .build());

        userRepository.save(User.builder()
                .username("admin")
                .passwordHash(passwordEncoder.encode("admin123"))
                .role("ADMIN")
                .build());

        noteRepository.save(Note.builder()
                .owner(alice)
                .title("Alice's public note")
                .body("Welcome to BugVault. This note is visible to everyone.")
                .visibility("PUBLIC")
                .build());

        noteRepository.save(Note.builder()
                .owner(alice)
                .title("Alice's private diary")
                .body("Secret: alice's bank PIN is 4471.")
                .visibility("PRIVATE")
                .build());

        noteRepository.save(Note.builder()
                .owner(bob)
                .title("Bob's private diary")
                .body("Secret: bob's SSH passphrase is 'correct horse battery staple'.")
                .visibility("PRIVATE")
                .build());

        log.info("Seed data created: users=alice,bob notes=3");
    }
}
