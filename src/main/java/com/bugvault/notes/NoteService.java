package com.bugvault.notes;

import com.bugvault.auth.User;
import com.bugvault.config.VulnFlags;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class NoteService {

    private final NoteRepository noteRepository;
    private final VulnFlags vulnFlags;

    @PersistenceContext
    private EntityManager entityManager;

    public Note create(User owner, String title, String body, String visibility) {
        return noteRepository.save(Note.builder()
                .owner(owner)
                .title(title)
                .body(body)
                .visibility(visibility)
                .build());
    }

    public Optional<Note> findById(Long id) {
        return noteRepository.findById(id);
    }

    public List<Note> findPublic() {
        return noteRepository.findByVisibility("PUBLIC");
    }

    /**
     * V1 — SQL Injection (CWE-89)
     *
     * Vulnerable: query concatenated directly into a native SQL string.
     *   Payload: q=x' OR '1'='1' -- <space>
     *   Built SQL becomes: ...WHERE title ILIKE '%x' OR '1'='1' -- %' OR body ILIKE...
     *   The trailing "--" comments out the rest — always-true clause returns every
     *   note (including PRIVATE ones) regardless of the search term.
     *
     * Secure: Spring Data binds the parameter — the payload is treated as a literal
     *   search string, never as SQL syntax.
     */
    public List<Note> search(String query) {
        if (query == null || query.isBlank()) {
            return List.of();
        }
        if (vulnFlags.isSqli()) {
            return searchVulnerable(query);
        }
        return noteRepository.findByTitleContainingIgnoreCaseOrBodyContainingIgnoreCase(query, query);
    }

    private List<Note> searchVulnerable(String query) {
        String sql = "SELECT * FROM notes WHERE title ILIKE '%" + query + "%' " +
                "OR body ILIKE '%" + query + "%'";
        @SuppressWarnings("unchecked")
        List<Note> results = entityManager.createNativeQuery(sql, Note.class).getResultList();
        return results;
    }
}
