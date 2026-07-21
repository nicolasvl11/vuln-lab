package com.bugvault.export;

import com.bugvault.config.VulnFlags;
import com.bugvault.notes.Note;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

@Service
@Slf4j
public class ExportService {

    private final VulnFlags vulnFlags;
    private final String exportDir;
    private final String shell;

    public ExportService(VulnFlags vulnFlags, @Value("${app.export-dir}") String exportDir) {
        this.vulnFlags = vulnFlags;
        this.exportDir = exportDir;
        this.shell = resolveShell();
    }

    @PostConstruct
    void init() {
        File dir = new File(exportDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
    }

    /**
     * V2 — OS Command Injection (CWE-78)
     *
     * VULNERABLE: filename flows unsanitized into a shell command string, executed
     *   via `sh -c`. Shell metacharacters (;, &&, |, $(), backticks) are interpreted.
     *   Payload: filename=note; sleep 5   → server blocks ~5s (time-based blind).
     *
     * SECURE: filename is validated against a strict whitelist before use, and the
     *   export never touches a shell at all — the file is written directly by the
     *   JVM, so there is no injection surface to defend.
     */
    public String exportNote(Note note, String filename) throws IOException, InterruptedException {
        if (vulnFlags.isCommandInjection()) {
            String outputPath = (exportDir + File.separator + filename + ".txt").replace('\\', '/');
            String command = buildEchoCommand(note.getTitle(), outputPath);
            Process process = new ProcessBuilder(shell, "-c", command).start();
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
            return outputPath;
        }

        if (!filename.matches("[a-zA-Z0-9_-]+")) {
            throw new SecurityException("Invalid filename: " + filename);
        }
        String outputPath = exportDir + File.separator + filename + ".txt";
        Files.writeString(Path.of(outputPath), note.getTitle());
        return outputPath;
    }

    /**
     * Pure command-string builder — kept separate from process execution so the
     * vulnerability (unescaped concatenation) is unit-testable without spawning a shell.
     */
    String buildEchoCommand(String title, String outputPath) {
        return "echo '" + title.replace("'", "'\\''") + "' > " + outputPath;
    }

    private static String resolveShell() {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (!os.contains("win")) {
            return "sh";
        }
        // Git for Windows ships a real POSIX sh but keeps it off PATH by default —
        // fall back to its well-known install path so local dev/test behaves like
        // the Linux/Docker deployment target instead of failing to find "sh".
        for (String candidate : new String[]{
                "C:\\Program Files\\Git\\bin\\sh.exe",
                "C:\\Program Files\\Git\\usr\\bin\\sh.exe"}) {
            if (new File(candidate).exists()) {
                return candidate;
            }
        }
        return "sh";
    }
}
