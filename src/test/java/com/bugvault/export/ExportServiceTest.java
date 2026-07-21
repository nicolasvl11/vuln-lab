package com.bugvault.export;

import com.bugvault.config.VulnFlags;
import com.bugvault.notes.Note;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * V2 — OS Command Injection (CWE-78)
 *
 * Unit tests for ExportService. No Spring context — tests the injection logic
 * directly, mirroring PathTraversalVulnTest's style so the suite doesn't depend
 * on a shell being present on the CI/dev machine.
 */
class ExportServiceTest {

    @TempDir
    Path tempDir;

    VulnFlags vulnFlags;
    ExportService service;

    @BeforeEach
    void setup() {
        vulnFlags = new VulnFlags();
        service = new ExportService(vulnFlags, tempDir.toString());
    }

    private Note sampleNote() {
        return Note.builder().title("My Note").body("body").visibility("PUBLIC").build();
    }

    @Nested
    class Vulnerable {

        @BeforeEach
        void enableCommandInjection() {
            vulnFlags.setCommandInjection(true);
        }

        @Test
        void exploit_succeeds_shellMetacharactersPreservedUnescaped() {
            String maliciousPath = "pwned; rm -rf /tmp/x";
            String command = service.buildEchoCommand("My Note", maliciousPath);

            // No escaping/quoting applied to the path segment — the ";" reaches the shell.
            assertThat(command).contains("; rm -rf /tmp/x");
        }
    }

    @Nested
    class Secure {

        @BeforeEach
        void disableCommandInjection() {
            vulnFlags.setCommandInjection(false);
        }

        @Test
        void exploit_blocked_shellMetacharactersRejected() {
            assertThatThrownBy(() -> service.exportNote(sampleNote(), "pwned; rm -rf /"))
                    .isInstanceOf(SecurityException.class)
                    .hasMessageContaining("Invalid filename");
        }

        @Test
        void safeFilename_writesFileDirectly_noShellInvolved() throws Exception {
            String outputPath = service.exportNote(sampleNote(), "safe-export");

            assertThat(Files.readString(Path.of(outputPath))).isEqualTo("My Note");
        }
    }
}
