package com.bugvault.auth;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static com.bugvault.auth.JwtServiceTest.forgeNoneToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * V8 — Broken JWT Authentication (CWE-287)
 *
 * End-to-end: login issues a signed token; /me reflects the identity. A forged
 * alg:none ADMIN token is accepted in vulnerable mode and rejected in secure mode.
 */
class AuthControllerTest {

    static final String LOGIN_ALICE = "{\"username\":\"alice\",\"password\":\"alice123\"}";

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.jwt-none=true")
    class Vulnerable {

        @Autowired MockMvc mockMvc;

        @Test
        void login_issuesToken() throws Exception {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON).content(LOGIN_ALICE))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.token").isNotEmpty());
        }

        @Test
        void exploit_succeeds_forgedAdminTokenAcceptedByMe() throws Exception {
            String forged = forgeNoneToken("attacker", "ADMIN");

            mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + forged))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("attacker"))
                    .andExpect(jsonPath("$.role").value("ADMIN"));
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.jwt-none=false")
    class Secure {

        @Autowired MockMvc mockMvc;

        @Test
        void exploit_blocked_forgedAdminTokenRejected() throws Exception {
            String forged = forgeNoneToken("attacker", "ADMIN");

            mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + forged))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void legitLoginToken_acceptedByMe() throws Exception {
            String response = mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON).content(LOGIN_ALICE))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            String token = response.replaceAll(".*\"token\"\\s*:\\s*\"([^\"]+)\".*", "$1");

            mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + token))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username").value("alice"))
                    .andExpect(jsonPath("$.role").value("USER"));
        }
    }
}
