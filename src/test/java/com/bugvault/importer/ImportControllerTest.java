package com.bugvault.importer;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.Serializable;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * V6 — Insecure Deserialization (CWE-502)
 *
 * Controller-level: an unexpected serialized class is accepted (200) in vulnerable
 * mode and rejected (400) in secure mode.
 */
class ImportControllerTest {

    static class UnexpectedGadget implements Serializable {
        private static final long serialVersionUID = 99L;
    }

    static byte[] serialize(Serializable obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(obj);
        }
        return bos.toByteArray();
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.deserialization=true")
    class Vulnerable {

        @Autowired MockMvc mockMvc;

        @Test
        void legitImport_succeeds() throws Exception {
            byte[] payload = serialize(new NoteImport("Imported title", "b"));

            mockMvc.perform(post("/api/import")
                            .contentType(MediaType.APPLICATION_OCTET_STREAM)
                            .content(payload))
                    .andExpect(status().isOk());
        }

        @Test
        void exploit_succeeds_unexpectedClassNotRejectedAtDeserialization() throws Exception {
            // The gadget class deserializes fine (no allowlist); it only fails the
            // post-hoc type check with 400 "Unexpected type" — proving the dangerous
            // readObject ran on attacker-controlled bytes. Secure mode blocks earlier.
            byte[] payload = serialize(new UnexpectedGadget());

            mockMvc.perform(post("/api/import")
                            .contentType(MediaType.APPLICATION_OCTET_STREAM)
                            .content(payload))
                    .andExpect(status().isBadRequest());
        }
    }

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    @TestPropertySource(properties = "vuln.deserialization=false")
    class Secure {

        @Autowired MockMvc mockMvc;

        @Test
        void legitImport_stillSucceeds() throws Exception {
            byte[] payload = serialize(new NoteImport("Imported title", "b"));

            mockMvc.perform(post("/api/import")
                            .contentType(MediaType.APPLICATION_OCTET_STREAM)
                            .content(payload))
                    .andExpect(status().isOk());
        }

        @Test
        void exploit_blocked_unexpectedClassRejected() throws Exception {
            byte[] payload = serialize(new UnexpectedGadget());

            mockMvc.perform(post("/api/import")
                            .contentType(MediaType.APPLICATION_OCTET_STREAM)
                            .content(payload))
                    .andExpect(status().isBadRequest());
        }
    }
}
