package com.bugvault.importer;

import com.bugvault.config.VulnFlags;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.io.Serializable;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * V6 — Insecure Deserialization (CWE-502)
 *
 * Unit tests for ImportService, mirroring the no-Spring-context style of the other
 * vuln unit tests. UnexpectedGadget stands in for an attacker-controlled class the
 * endpoint was never meant to accept.
 */
class ImportServiceTest {

    /** A serializable class the import endpoint does NOT expect — proxy for a gadget. */
    static class UnexpectedGadget implements Serializable {
        private static final long serialVersionUID = 99L;
        boolean constructed = true;
    }

    static byte[] serialize(Serializable obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(obj);
        }
        return bos.toByteArray();
    }

    VulnFlags vulnFlags;
    ImportService service;

    @BeforeEach
    void setup() {
        vulnFlags = new VulnFlags();
        service = new ImportService(vulnFlags);
    }

    @Nested
    class Vulnerable {

        @BeforeEach
        void enable() {
            vulnFlags.setDeserialization(true);
        }

        @Test
        void exploit_succeeds_unexpectedClassDeserialized() throws Exception {
            byte[] payload = serialize(new UnexpectedGadget());

            // Plain ObjectInputStream instantiates the unexpected class — no allowlist.
            Object result = service.deserialize(payload);

            assertThat(result).isInstanceOf(UnexpectedGadget.class);
            assertThat(((UnexpectedGadget) result).constructed).isTrue();
        }

        @Test
        void legitNoteImport_stillWorks() throws Exception {
            byte[] payload = serialize(new NoteImport("Title", "Body"));

            NoteImport note = service.importNote(payload);

            assertThat(note.getTitle()).isEqualTo("Title");
        }
    }

    @Nested
    class Secure {

        @BeforeEach
        void disable() {
            vulnFlags.setDeserialization(false);
        }

        @Test
        void exploit_blocked_unexpectedClassRejected() throws Exception {
            byte[] payload = serialize(new UnexpectedGadget());

            assertThatThrownBy(() -> service.deserialize(payload))
                    .isInstanceOf(InvalidClassException.class)
                    .hasMessageContaining("Unauthorized deserialization");
        }

        @Test
        void allowlistedNoteImport_stillDeserializes() throws Exception {
            byte[] payload = serialize(new NoteImport("Title", "Body"));

            NoteImport note = service.importNote(payload);

            assertThat(note.getTitle()).isEqualTo("Title");
            assertThat(note.getBody()).isEqualTo("Body");
        }
    }
}
