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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * V1 — SQL Injection (CWE-89)
 *
 * DataSeeder creates alice's PRIVATE note ("Alice's private diary"), which never
 * matches the literal search term used below. A classic "OR '1'='1' --" payload
 * should still surface it when the query is built by string concatenation.
 */
class SqliVulnTest {

    static final String BYPASS_PAYLOAD = "nonexistentterm' OR '1'='1' -- ";

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.sqli=true")
    class Vulnerable {

        @Autowired
        MockMvc mockMvc;

        @Test
        void exploit_succeeds_booleanBypassReturnsAllNotes() throws Exception {
            // Payload matches nothing literally, but the "OR '1'='1'" clause is
            // always true once injected — every note comes back, private included.
            mockMvc.perform(get("/notes/search").param("q", BYPASS_PAYLOAD))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString("Alice&#39;s private diary")));
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.sqli=false")
    class Secure {

        @Autowired
        MockMvc mockMvc;

        @Test
        void exploit_blocked_payloadTreatedAsLiteralSearchTerm() throws Exception {
            // Parameter binding treats the whole payload as a literal string —
            // no note title/body contains it, so no results (including no leak).
            mockMvc.perform(get("/notes/search").param("q", BYPASS_PAYLOAD))
                    .andExpect(status().isOk())
                    .andExpect(content().string(not(containsString("Alice&#39;s private diary"))));
        }
    }
}
