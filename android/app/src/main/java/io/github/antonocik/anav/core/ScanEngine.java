package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import androidx.documentfile.provider.DocumentFile;

import java.io.File;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public final class ScanEngine {

    private static final int MAX_FILES = 100_000;
    private static final int THREADS = 4;

    private final Context context;
    private final AppDatabase database;
    private final DetectionEngine detector;
    private final QuarantineManager quarantine;
    private final Handler main = new Handler(Looper.getMainLooper());

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean paused = new AtomicBoolean(false);
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final AtomicBoolean finished = new AtomicBoolean(false);
    private final AtomicInteger processed = new AtomicInteger(0);
    private final AtomicInteger threats = new AtomicInteger(0);
    private final AtomicInteger quarantined = new AtomicInteger(0);
    private final AtomicInteger fileCount = new AtomicInteger(0);
    private final AtomicInteger appCount = new AtomicInteger(0);
    private final AtomicLong lastProgress = new AtomicLong(0);

    private volatile ExecutorService discovery;
    private volatile ExecutorService workers;
    private volatile ScanListener listener;
    private volatile int total;

    public ScanEngine(Context context, AppDatabase database) {
        this.context = context.getApplicationContext();
        this.database = database;
        this.detector = new DetectionEngine(context, database);
        this.quarantine = new QuarantineManager(context, database);
    }

    public boolean isRunning() {
        return running.get();
    }

    public void start(ScanType type, File customRoot, Uri treeUri, ScanListener scanListener) {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        listener = scanListener;
        cancelled.set(false);
        paused.set(false);
        finished.set(false);
        processed.set(0);
        threats.set(0);
        quarantined.set(0);
        fileCount.set(0);
        appCount.set(0);
        total = 0;
        final long started = System.currentTimeMillis();
        workers = Executors.newFixedThreadPool(THREADS);
        discovery = Executors.newSingleThreadExecutor();

        discovery.execute(() -> {
            try {
                notifyDiscovering(type == ScanType.APPS ? "Reading installed applications" : "Discovering files");
                List<File> files = new ArrayList<>();
                List<PackageInfo> packages = new ArrayList<>();
                List<DocumentFile> documents = new ArrayList<>();

                if (type == ScanType.APPS) {
                    packages.addAll(installedPackages());
                } else if (type == ScanType.CUSTOM && treeUri != null) {
                    DocumentFile tree = DocumentFile.fromTreeUri(context, treeUri);
                    if (tree != null) {
                        collectDocuments(tree, documents, 0);
                    }
                } else {
                    List<File> roots;
                    if (type == ScanType.CUSTOM && customRoot != null) {
                        roots = Collections.singletonList(customRoot);
                    } else if (type == ScanType.FULL) {
                        roots = StorageUtils.fullRoots(context);
                    } else {
                        roots = StorageUtils.quickRoots(context);
                    }
                    for (File root : roots) {
                        collectFiles(root, files, type == ScanType.FULL);
                    }
                    if (type != ScanType.CUSTOM) {
                        packages.addAll(installedPackages());
                    }
                }

                if (cancelled.get()) {
                    finish(type, started);
                    return;
                }

                int objects = files.size() + packages.size() + documents.size();
                total = objects;
                fileCount.set(files.size() + documents.size());
                appCount.set(packages.size());
                main.post(() -> {
                    ScanListener current = listener;
                    if (current != null) {
                        current.onScanStarted(objects);
                    }
                });

                for (File file : files) {
                    workers.execute(() -> scanFile(file));
                }
                for (DocumentFile document : documents) {
                    workers.execute(() -> scanDocument(document));
                }
                for (PackageInfo info : packages) {
                    workers.execute(() -> scanPackage(info));
                }

                workers.shutdown();
                //noinspection ResultOfMethodCallIgnored
                workers.awaitTermination(2, TimeUnit.DAYS);
                finish(type, started);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                finish(type, started);
            } catch (Exception exception) {
                main.post(() -> {
                    ScanListener current = listener;
                    if (current != null) {
                        current.onError("Scan failed: " + exception.getClass().getSimpleName());
                    }
                });
                finish(type, started);
            }
        });
    }

    public void pause() {
        paused.set(true);
    }

    public void resume() {
        paused.set(false);
    }

    public void stop() {
        cancelled.set(true);
        paused.set(false);
        ExecutorService activeWorkers = workers;
        if (activeWorkers != null) {
            activeWorkers.shutdownNow();
        }
        ExecutorService activeDiscovery = discovery;
        if (activeDiscovery != null) {
            activeDiscovery.shutdownNow();
        }
    }

    private void scanFile(File file) {
        awaitResume();
        if (cancelled.get()) {
            return;
        }
        DetectionResult result = detector.inspectFile(file, true, true);
        handleResult(result);
        tick(file.getAbsolutePath());
    }

    private void scanDocument(DocumentFile document) {
        awaitResume();
        if (cancelled.get()) {
            return;
        }
        DetectionResult result = detector.inspectDocument(document, true);
        handleResult(result);
        tick(document.getName() == null ? document.getUri().toString() : document.getName());
    }

    private void scanPackage(PackageInfo info) {
        awaitResume();
        if (cancelled.get()) {
            return;
        }
        DetectionResult result = detector.inspectPackage(info, true);
        handleResult(result);
        tick(info.packageName);
    }

    private void handleResult(DetectionResult result) {
        if (result == null) {
            return;
        }
        String action = "DETECTED";
        if (result.isQuarantinable() && Prefs.autoQuarantine(context) && result.isMalicious()) {
            String error = quarantine.quarantine(result.file, result);
            if (error == null) {
                action = "QUARANTINED";
                quarantined.incrementAndGet();
            } else {
                database.recordDetection(result, "DETECTED");
            }
        } else {
            database.recordDetection(result, action);
        }
        threats.incrementAndGet();
        final String finalAction = action;
        main.post(() -> {
            ScanListener current = listener;
            if (current != null) {
                current.onThreat(result, finalAction);
            }
        });
    }

    private void tick(String currentPath) {
        int done = processed.incrementAndGet();
        long now = System.currentTimeMillis();
        if (now - lastProgress.get() < 120 && done < total) {
            return;
        }
        lastProgress.set(now);
        final int progress = done;
        main.post(() -> {
            ScanListener current = listener;
            if (current != null) {
                current.onProgress(progress, total, currentPath);
            }
        });
    }

    private void finish(ScanType type, long started) {
        if (!finished.compareAndSet(false, true)) {
            return;
        }
        running.set(false);
        ExecutorService activeDiscovery = discovery;
        if (activeDiscovery != null) {
            activeDiscovery.shutdownNow();
        }
        ScanSummary summary = new ScanSummary(type, fileCount.get(), appCount.get(),
                threats.get(), quarantined.get(), cancelled.get(), System.currentTimeMillis() - started);
        Prefs.recordScan(context, summary.files, summary.apps, summary.threats);
        main.post(() -> {
            ScanListener current = listener;
            if (current != null) {
                current.onFinished(summary);
            }
        });
    }

    private void awaitResume() {
        while (paused.get() && !cancelled.get()) {
            try {
                Thread.sleep(120L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void collectFiles(File root, List<File> output, boolean full) {
        if (root == null || !root.isDirectory() || !root.canRead()) {
            return;
        }
        Deque<File> queue = new ArrayDeque<>();
        queue.add(root);
        while (!queue.isEmpty() && output.size() < MAX_FILES && !cancelled.get()) {
            File current = queue.removeFirst();
            if (StorageUtils.shouldSkip(current)) {
                continue;
            }
            File[] children;
            try {
                children = current.listFiles();
            } catch (SecurityException exception) {
                continue;
            }
            if (children == null) {
                continue;
            }
            for (File child : children) {
                if (child.isDirectory()) {
                    if (child.getName().equals("anav_quarantine")) {
                        continue;
                    }
                    queue.add(child);
                } else if (child.isFile() && child.length() > 0 && child.canRead()) {
                    if (full || StorageUtils.isQuickCandidate(child)) {
                        output.add(child);
                    }
                    if (output.size() >= MAX_FILES) {
                        break;
                    }
                }
            }
        }
    }

    private void collectDocuments(DocumentFile parent, List<DocumentFile> output, int depth) {
        if (parent == null || depth > 12 || output.size() >= MAX_FILES || cancelled.get()) {
            return;
        }
        DocumentFile[] children;
        try {
            children = parent.listFiles();
        } catch (Exception exception) {
            return;
        }
        for (DocumentFile child : children) {
            if (child.isDirectory()) {
                collectDocuments(child, output, depth + 1);
            } else if (child.isFile() && child.length() > 0) {
                output.add(child);
            }
            if (output.size() >= MAX_FILES) {
                return;
            }
        }
    }

    private List<PackageInfo> installedPackages() {
        PackageManager manager = context.getPackageManager();
        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_SIGNATURES
                | PackageManager.GET_META_DATA;
        try {
            return manager.getInstalledPackages(flags);
        } catch (Exception exception) {
            return Collections.emptyList();
        }
    }

    private void notifyDiscovering(String message) {
        main.post(() -> {
            ScanListener current = listener;
            if (current != null) {
                current.onDiscovering(message);
            }
        });
    }
}
