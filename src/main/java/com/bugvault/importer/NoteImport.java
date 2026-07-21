package com.bugvault.importer;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

/**
 * The one and only class the import endpoint is meant to accept. In secure mode
 * the deserializer allowlists exactly this type; anything else is rejected.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class NoteImport implements Serializable {

    private static final long serialVersionUID = 1L;

    private String title;
    private String body;
}
