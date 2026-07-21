package com.bugvault.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Two levels of control:
 *   - {@code mode}: master switch. "secure" forces every vulnerability off,
 *     regardless of the individual flags (this is what {@code VULN_MODE=secure} does).
 *   - individual flags (sqli, idor, ...): fine-grained toggles, effective only while
 *     mode is "vulnerable".
 *
 * The {@code isXxx()} accessors return the EFFECTIVE state (flag AND vulnerable mode),
 * so callers never have to combine the two themselves. {@code getXxxFlag()} exposes the
 * raw configured value if ever needed.
 */
@Component
@ConfigurationProperties(prefix = "vuln")
@Setter
public class VulnFlags {

    @Getter
    private String mode = "vulnerable";

    private boolean sqli = true;
    private boolean commandInjection = true;
    private boolean pathTraversal = true;
    private boolean idor = true;
    private boolean xss = true;
    private boolean deserialization = true;
    private boolean misconfig = true;
    private boolean jwtNone = true;

    public boolean isVulnerableMode() {
        return "vulnerable".equalsIgnoreCase(mode);
    }

    public boolean isSecureMode() {
        return "secure".equalsIgnoreCase(mode);
    }

    public boolean isSqli() { return sqli && isVulnerableMode(); }
    public boolean isCommandInjection() { return commandInjection && isVulnerableMode(); }
    public boolean isPathTraversal() { return pathTraversal && isVulnerableMode(); }
    public boolean isIdor() { return idor && isVulnerableMode(); }
    public boolean isXss() { return xss && isVulnerableMode(); }
    public boolean isDeserialization() { return deserialization && isVulnerableMode(); }
    public boolean isMisconfig() { return misconfig && isVulnerableMode(); }
    public boolean isJwtNone() { return jwtNone && isVulnerableMode(); }

    // Raw configured values (ignore mode) — useful for diagnostics/reporting.
    public boolean getSqliFlag() { return sqli; }
    public boolean getCommandInjectionFlag() { return commandInjection; }
    public boolean getPathTraversalFlag() { return pathTraversal; }
    public boolean getIdorFlag() { return idor; }
    public boolean getXssFlag() { return xss; }
    public boolean getDeserializationFlag() { return deserialization; }
    public boolean getMisconfigFlag() { return misconfig; }
    public boolean getJwtNoneFlag() { return jwtNone; }
}
