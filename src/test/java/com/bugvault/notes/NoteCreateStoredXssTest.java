package com.bugvault.notes;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * B8 + V5 — end-to-end Stored XSS (CWE-79)
 *
 * Exercises POST /notes → GET /notes/{id}: a script payload persisted through the
 * real creation path is rendered unescaped (vulnerable) or escaped (secure).
 */
class NoteCreateStoredXssTest {

    static final String XSS_PAYLOAD = "<script>alert('stored')</script>";
    static final String XSS_ESCAPED = "&lt;script&gt;";

    private static String createPublicNoteAndGetPath(MockMvc mockMvc) throws Exception {
        return mockMvc.perform(post("/notes")
                        .with(httpBasic("alice", "alice123"))
                        .param("title", XSS_PAYLOAD)
                        .param("body", "harmless body")
                        .param("visibility", "PUBLIC"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = {"vuln.xss=true", "vuln.idor=true"})
    class Vulnerable {

        @Autowired MockMvc mockMvc;

        @Test
        void exploit_succeeds_storedScriptRenderedUnescaped() throws Exception {
            String path = createPublicNoteAndGetPath(mockMvc);

            mockMvc.perform(get(path).with(httpBasic("alice", "alice123")))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString(XSS_PAYLOAD)));
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = {"vuln.xss=false", "vuln.idor=true"})
    class Secure {

        @Autowired MockMvc mockMvc;

        @Test
        void exploit_blocked_storedScriptEscapedOnRender() throws Exception {
            String path = createPublicNoteAndGetPath(mockMvc);

            mockMvc.perform(get(path).with(httpBasic("alice", "alice123")))
                    .andExpect(status().isOk())
                    .andExpect(content().string(not(containsString(XSS_PAYLOAD))))
                    .andExpect(content().string(containsString(XSS_ESCAPED)));
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    class Auth {

        @Autowired MockMvc mockMvc;

        @Test
        void anonymousCannotCreateNote() throws Exception {
            mockMvc.perform(post("/notes").param("title", "x"))
                    .andExpect(status().isUnauthorized());
        }
    }
}
