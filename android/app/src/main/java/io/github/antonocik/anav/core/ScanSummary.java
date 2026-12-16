package io.github.antonocik.anav.core;

public final class ScanSummary {

    public final ScanType type;
    public final int files;
    public final int apps;
    public final int threats;
    public final int quarantined;
    public final boolean cancelled;
    public final long elapsedMs;

    public ScanSummary(ScanType type, int files, int apps, int threats,
                       int quarantined, boolean cancelled, long elapsedMs) {
        this.type = type;
        this.files = files;
        this.apps = apps;
        this.threats = threats;
        this.quarantined = quarantined;
        this.cancelled = cancelled;
        this.elapsedMs = elapsedMs;
    }

    public int scannedObjects() {
        return files + apps;
    }
}
