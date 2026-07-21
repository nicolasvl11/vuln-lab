package com.bugvault.importer;

import com.bugvault.audit.AuditPublisher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.io.InvalidClassException;

@RestController
@RequestMapping("/api/import")
@RequiredArgsConstructor
@Slf4j
public class ImportController {

    private final ImportService importService;
    private final AuditPublisher auditPublisher;

    /**
     * V6 — Insecure Deserialization (CWE-502)
     *
     * Accepts a raw Java-serialized NoteImport in the request body.
     *
     * Vulnerable: any serialized class is deserialized (gadget-chain entry point).
     * Secure: only NoteImport is allowed; anything else → 400.
     */
    @PostMapping(consumes = "application/octet-stream")
    public ResponseEntity<String> importNote(@RequestBody byte[] body) {
        try {
            NoteImport note = importService.importNote(body);
            auditPublisher.publish("anonymous", "NOTE_IMPORT", String.valueOf(note.getTitle()));
            return ResponseEntity.ok("Imported: " + note.getTitle());

        } catch (InvalidClassException e) {
            auditPublisher.publish("anonymous", "DESERIALIZATION_BLOCKED", e.getMessage());
            log.warn("Insecure deserialization blocked: {}", e.getMessage());
            return ResponseEntity.badRequest().body("Rejected: disallowed class");

        } catch (IOException | ClassNotFoundException e) {
            log.error("Import failed", e);
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Invalid payload");
        }
    }
}
