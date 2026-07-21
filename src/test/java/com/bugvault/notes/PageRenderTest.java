package com.bugvault.notes;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Smoke-renders the templates not exercised by the vuln tests (list, new), so a
 * broken Thymeleaf expression or missing variable fails the build rather than the
 * browser. Also confirms seeded public notes appear on the index.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PageRenderTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void notesIndex_rendersWithSeededPublicNote() throws Exception {
        mockMvc.perform(get("/notes"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("BugVault")))
                .andExpect(content().string(containsString("Alice&#39;s public note")));
    }

    @Test
    void newNoteForm_rendersForAuthenticatedUser() throws Exception {
        mockMvc.perform(get("/notes/new").with(httpBasic("alice", "alice123")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("New Note")))
                .andExpect(content().string(containsString("name=\"title\"")));
    }

    @Test
    void newNoteForm_requiresAuth() throws Exception {
        mockMvc.perform(get("/notes/new"))
                .andExpect(status().isUnauthorized());
    }
}
