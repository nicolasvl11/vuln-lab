package com.bugvault.notes;

import com.bugvault.auth.User;
import com.bugvault.auth.UserRepository;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * V4 — Insecure Direct Object Reference / Broken Object-Level Authorization (CWE-639)
 *
 * DataSeeder creates alice and bob, each owning one PRIVATE note. Tests whether
 * alice (authenticated as herself) can read bob's private note by ID.
 */
class IdorVulnTest {

    private static Long privateNoteIdOf(NoteRepository noteRepository, UserRepository userRepository, String username) {
        User user = userRepository.findByUsername(username).orElseThrow();
        return noteRepository.findByOwner(user).stream()
                .filter(n -> "PRIVATE".equals(n.getVisibility()))
                .findFirst()
                .orElseThrow()
                .getId();
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.idor=true")
    class Vulnerable {

        @Autowired MockMvc mockMvc;
        @Autowired NoteRepository noteRepository;
        @Autowired UserRepository userRepository;

        @Test
        void exploit_succeeds_aliceReadsBobsPrivateNote() throws Exception {
            Long bobNoteId = privateNoteIdOf(noteRepository, userRepository, "bob");

            mockMvc.perform(get("/notes/{id}", bobNoteId).with(httpBasic("alice", "alice123")))
                    .andExpect(status().isOk());
        }

        @Test
        void anonymousRequest_stillRequiresAuthentication() throws Exception {
            Long bobNoteId = privateNoteIdOf(noteRepository, userRepository, "bob");

            mockMvc.perform(get("/notes/{id}", bobNoteId))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.idor=false")
    class Secure {

        @Autowired MockMvc mockMvc;
        @Autowired NoteRepository noteRepository;
        @Autowired UserRepository userRepository;

        @Test
        void exploit_blocked_aliceCannotReadBobsPrivateNote() throws Exception {
            Long bobNoteId = privateNoteIdOf(noteRepository, userRepository, "bob");

            mockMvc.perform(get("/notes/{id}", bobNoteId).with(httpBasic("alice", "alice123")))
                    .andExpect(status().isForbidden());
        }

        @Test
        void ownerCanStillReadOwnPrivateNote() throws Exception {
            Long bobNoteId = privateNoteIdOf(noteRepository, userRepository, "bob");

            mockMvc.perform(get("/notes/{id}", bobNoteId).with(httpBasic("bob", "bob123")))
                    .andExpect(status().isOk());
        }

        @Test
        void anyAuthenticatedUser_canReadPublicNote() throws Exception {
            User alice = userRepository.findByUsername("alice").orElseThrow();
            Long alicePublicNoteId = noteRepository.findByOwner(alice).stream()
                    .filter(n -> "PUBLIC".equals(n.getVisibility()))
                    .findFirst()
                    .orElseThrow()
                    .getId();

            mockMvc.perform(get("/notes/{id}", alicePublicNoteId).with(httpBasic("bob", "bob123")))
                    .andExpect(status().isOk());
        }
    }
}
