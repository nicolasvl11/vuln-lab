package com.bugvault.export;

import com.bugvault.notes.NoteRepository;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * V2 — OS Command Injection (CWE-78)
 *
 * Controller-level check that the vulnerable mode never rejects a malicious
 * filename (it reaches the shell unchecked) and the secure mode does.
 */
class ExportControllerTest {

    private static Long anyPublicNoteId(NoteRepository noteRepository) {
        return noteRepository.findByVisibility("PUBLIC").get(0).getId();
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.command-injection=true")
    class Vulnerable {

        @Autowired MockMvc mockMvc;
        @Autowired NoteRepository noteRepository;

        @Test
        void exploit_succeeds_maliciousFilenameNotRejected() throws Exception {
            Long noteId = anyPublicNoteId(noteRepository);

            mockMvc.perform(get("/api/notes/{id}/export", noteId)
                            .param("filename", "pwned; true"))
                    .andExpect(status().isOk());
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.command-injection=false")
    class Secure {

        @Autowired MockMvc mockMvc;
        @Autowired NoteRepository noteRepository;

        @Test
        void exploit_blocked_maliciousFilenameRejected() throws Exception {
            Long noteId = anyPublicNoteId(noteRepository);

            mockMvc.perform(get("/api/notes/{id}/export", noteId)
                            .param("filename", "pwned; true"))
                    .andExpect(status().isForbidden());
        }

        @Test
        void safeFilename_exportsSuccessfully() throws Exception {
            Long noteId = anyPublicNoteId(noteRepository);

            mockMvc.perform(get("/api/notes/{id}/export", noteId)
                            .param("filename", "safe-export-1"))
                    .andExpect(status().isOk());
        }
    }
}
