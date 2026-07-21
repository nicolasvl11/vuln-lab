package com.bugvault.notes;

import com.bugvault.audit.AuditPublisher;
import com.bugvault.auth.User;
import com.bugvault.auth.UserRepository;
import com.bugvault.config.VulnFlags;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@RequiredArgsConstructor
public class NoteController {

    private final NoteService noteService;
    private final UserRepository userRepository;
    private final VulnFlags vulnFlags;
    private final AuditPublisher auditPublisher;

    /**
     * V5 — Reflected XSS (CWE-79)
     *
     * Vulnerable: search query echoed with th:utext (unescaped HTML).
     *   GET /notes/search?q=<script>alert(1)</script>
     *   → script tag rendered in browser
     *
     * Secure: th:text (HTML-escaped output).
     *   → &lt;script&gt; appears as literal text
     */
    @GetMapping("/notes/search")
    public String search(@RequestParam(defaultValue = "") String q, Model model) {
        model.addAttribute("searchQuery", q);
        model.addAttribute("vulnXss", vulnFlags.isXss());
        model.addAttribute("notes", noteService.search(q));
        auditPublisher.publish("anonymous", "NOTE_SEARCH", q);
        return "notes/search";
    }

    /**
     * V5 — Stored XSS (CWE-79)
     *
     * Vulnerable: note title/body rendered with th:utext.
     *   If a note was saved with XSS payload in title, it executes on view.
     *
     * Secure: th:text — payload stored but never executed on render.
     *
     * V4 — IDOR / Broken Object-Level Authorization (CWE-639)
     *
     * Vulnerable: any authenticated user can view any note by ID — ownership and
     *   visibility are never checked. alice can read bob's PRIVATE note just by
     *   guessing/incrementing the ID in the URL.
     *
     * Secure: the note is only returned if the caller owns it or it is PUBLIC —
     *   otherwise 403, regardless of whether the ID exists.
     */
    @GetMapping("/notes/{id}")
    public String view(@PathVariable Long id, Model model, Authentication authentication) {
        Note note = noteService.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        String currentUsername = authentication.getName();

        if (!vulnFlags.isIdor()) {
            boolean isOwner = note.getOwner().getUsername().equals(currentUsername);
            boolean isPublic = "PUBLIC".equals(note.getVisibility());
            if (!isOwner && !isPublic) {
                auditPublisher.publish(currentUsername, "IDOR_BLOCKED", String.valueOf(id));
                throw new ResponseStatusException(HttpStatus.FORBIDDEN);
            }
        }

        model.addAttribute("note", note);
        model.addAttribute("vulnXss", vulnFlags.isXss());
        auditPublisher.publish(currentUsername, "NOTE_VIEW", String.valueOf(id));
        return "notes/view";
    }

    @GetMapping("/notes")
    public String list(Model model) {
        model.addAttribute("notes", noteService.findPublic());
        return "notes/list";
    }

    @GetMapping("/notes/new")
    public String newForm() {
        return "notes/new";
    }

    /**
     * Creates a note owned by the authenticated user. Enables the end-to-end Stored
     * XSS (V5) demo: submit a title/body containing a script payload, then open the
     * note — in vulnerable mode th:utext executes it on render.
     */
    @PostMapping("/notes")
    public String create(@RequestParam String title,
                         @RequestParam(defaultValue = "") String body,
                         @RequestParam(defaultValue = "PRIVATE") String visibility,
                         Authentication authentication) {
        User owner = userRepository.findByUsername(authentication.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
        Note note = noteService.create(owner, title, body, visibility);
        auditPublisher.publish(owner.getUsername(), "NOTE_CREATE", String.valueOf(note.getId()));
        return "redirect:/notes/" + note.getId();
    }
}
