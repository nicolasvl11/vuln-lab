package com.bugvault.notes;

import com.bugvault.auth.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface NoteRepository extends JpaRepository<Note, Long> {

    List<Note> findByOwner(User owner);

    // open-in-view is disabled — owner is rendered in Thymeleaf templates and read
    // in the IDOR check, both outside the transaction, so it must come pre-fetched.
    @EntityGraph(attributePaths = "owner")
    @Override
    Optional<Note> findById(Long id);

    @EntityGraph(attributePaths = "owner")
    List<Note> findByVisibility(String visibility);

    List<Note> findByTitleContainingIgnoreCaseOrBodyContainingIgnoreCase(String title, String body);
}
