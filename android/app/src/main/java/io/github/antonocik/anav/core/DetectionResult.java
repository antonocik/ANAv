package io.github.antonocik.anav.core;

import java.io.File;

public final class DetectionResult {

    public static final String MALICIOUS = "MALICIOUS";
    public static final String SUSPICIOUS = "SUSPICIOUS";
    public static final String RISK = "RISK";
    public static final String TEST = "TEST";

    public final String displayName;
    public final String path;
    public final String hash;
    public final String threatName;
    public final String severity;
    public final String reason;
    public final String packageName;
    public final boolean installedApp;
    public final File file;

    public DetectionResult(String displayName, String path, String hash, String threatName,
                           String severity, String reason, String packageName,
                           boolean installedApp, File file) {
        this.displayName = displayName == null ? "Unknown" : displayName;
        this.path = path == null ? "" : path;
        this.hash = hash == null ? "" : hash;
        this.threatName = threatName == null ? "Suspicious object" : threatName;
        this.severity = severity == null ? RISK : severity;
        this.reason = reason == null ? "" : reason;
        this.packageName = packageName == null ? "" : packageName;
        this.installedApp = installedApp;
        this.file = file;
    }

    public boolean isMalicious() {
        return MALICIOUS.equals(severity) || TEST.equals(severity);
    }

    public boolean isQuarantinable() {
        return file != null && file.isFile() && !installedApp;
    }
}
