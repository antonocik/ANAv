package io.github.antonocik.anav.core;

public final class QuarantineEntry {

    public final String id;
    public final String originalPath;
    public final String displayName;
    public final String threatName;
    public final String severity;
    public final long size;
    public final long created;
    public final String fileName;

    public QuarantineEntry(String id, String originalPath, String displayName, String threatName,
                           String severity, long size, long created, String fileName) {
        this.id = id;
        this.originalPath = originalPath == null ? "" : originalPath;
        this.displayName = displayName == null ? "Unknown" : displayName;
        this.threatName = threatName == null ? "Unknown threat" : threatName;
        this.severity = severity == null ? DetectionResult.SUSPICIOUS : severity;
        this.size = size;
        this.created = created;
        this.fileName = fileName == null ? "" : fileName;
    }
}
