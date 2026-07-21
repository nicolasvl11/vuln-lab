package com.bugvault.config;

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
 * B12 / V7 — actuator exposure must follow the mode, not just static config.
 *
 * Both nested contexts REQUEST wide-open actuator exposure (include=*). Only the
 * secure one should end up clamped — proving VulnEnvironmentPostProcessor overrode
 * the static misconfig rather than the test merely restricting exposure itself.
 */
class ActuatorHardeningTest {

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = {
            "vuln.mode=vulnerable",
            "management.endpoints.web.exposure.include=*"
    })
    class Vulnerable {

        @Autowired MockMvc mockMvc;

        @Test
        void actuatorEnv_exposed() throws Exception {
            mockMvc.perform(get("/actuator/env")).andExpect(status().isOk());
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = {
            "vuln.mode=secure",
            "management.endpoints.web.exposure.include=*"
    })
    class Secure {

        @Autowired MockMvc mockMvc;

        @Test
        void actuatorEnv_clampedDespiteWildcardRequest() throws Exception {
            mockMvc.perform(get("/actuator/env")).andExpect(status().isNotFound());
        }

        @Test
        void actuatorHealth_stillAccessible() throws Exception {
            mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
        }
    }
}
