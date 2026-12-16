package io.github.antonocik.anav.core;

public interface ScanListener {

    void onDiscovering(String message);

    void onScanStarted(int totalObjects);

    void onProgress(int processed, int total, String currentPath);

    void onThreat(DetectionResult result, String action);

    void onFinished(ScanSummary summary);

    void onError(String message);
}
