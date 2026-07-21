package com.bugvault.export;

import com.bugvault.audit.AuditPublisher;
import com.bugvault.notes.Note;
import com.bugvault.notes.NoteService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;

@RestController
@RequestMapping("/api/notes")
@RequiredArgsConstructor
@Slf4j
public class ExportController {

    private final NoteService noteService;
    private final ExportService exportService;
    private final AuditPublisher auditPublisher;

    /**
     * V2 — OS Command Injection (CWE-78)
     *
     * Vulnerable: GET /api/notes/{id}/export?filename=note;sleep 5
     *   → shell executes the injected command after the export.
     *
     * Secure: filename rejected with 403 unless it matches [a-zA-Z0-9_-]+.
     */
    @GetMapping("/{id}/export")
    public ResponseEntity<String> export(@PathVariable Long id,
                                          @RequestParam(defaultValue = "export") String filename) {
        Note note = noteService.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        try {
            String outputPath = exportService.exportNote(note, filename);
            auditPublisher.publish("anonymous", "NOTE_EXPORT", filename);
            return ResponseEntity.ok(outputPath);

        } catch (SecurityException e) {
            auditPublisher.publish("anonymous", "COMMAND_INJECTION_BLOCKED", filename);
            log.warn("Command injection attempt blocked: {}", filename);
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Invalid filename");

        } catch (IOException | InterruptedException e) {
            log.error("Export failed for note {}", id, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Export failed");
        }
    }
}
