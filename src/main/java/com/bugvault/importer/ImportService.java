package com.bugvault.importer;

import com.bugvault.config.VulnFlags;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;

@Service
@RequiredArgsConstructor
@Slf4j
public class ImportService {

    private final VulnFlags vulnFlags;

    /**
     * V6 — Insecure Deserialization (CWE-502)
     *
     * VULNERABLE: a plain ObjectInputStream deserializes ANY class present in the
     *   byte stream. An attacker who controls the bytes controls which classes get
     *   instantiated — the entry point for Java gadget-chain attacks. (This lab never
     *   ships gadget libraries, so no RCE is possible; detection is by error signature.)
     *
     * SECURE: a look-ahead stream that overrides resolveClass and rejects every class
     *   except the expected NoteImport (plus its field types). Unknown classes throw
     *   InvalidClassException before any object is constructed.
     */
    public Object deserialize(byte[] data) throws IOException, ClassNotFoundException {
        InputStream in = new ByteArrayInputStream(data);
        ObjectInputStream ois = vulnFlags.isDeserialization()
                ? new ObjectInputStream(in)
                : new AllowlistObjectInputStream(in);
        try (ois) {
            return ois.readObject();
        }
    }

    public NoteImport importNote(byte[] data) throws IOException, ClassNotFoundException {
        Object obj = deserialize(data);
        if (!(obj instanceof NoteImport note)) {
            throw new InvalidClassException("Unexpected type: " + obj.getClass().getName());
        }
        return note;
    }

    /**
     * Look-ahead deserialization filter — the canonical CWE-502 remediation without
     * changing serialization format. Only the allowlisted classes may be resolved.
     */
    static final class AllowlistObjectInputStream extends ObjectInputStream {

        private static final java.util.Set<String> ALLOWED = java.util.Set.of(
                NoteImport.class.getName(),
                String.class.getName());

        AllowlistObjectInputStream(InputStream in) throws IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
            if (!ALLOWED.contains(desc.getName())) {
                log.warn("Blocked deserialization of disallowed class: {}", desc.getName());
                throw new InvalidClassException("Unauthorized deserialization: " + desc.getName());
            }
            return super.resolveClass(desc);
        }
    }
}
