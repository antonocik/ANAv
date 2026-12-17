package io.github.antonocik.anav.core;

import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.IBinder;

import java.io.File;

public final class BackgroundScanService extends Service {

    public static final String EXTRA_TYPE = "type";
    public static final String EXTRA_ROOT = "root";
    public static final String EXTRA_TREE = "tree";

    private ScanEngine engine;

    public static void start(Context context, ScanType type, File root, Uri tree) {
        Intent intent = new Intent(context, BackgroundScanService.class)
                .putExtra(EXTRA_TYPE, type.name());
        if (root != null) {
            intent.putExtra(EXTRA_ROOT, root.getAbsolutePath());
        }
        if (tree != null) {
            intent.putExtra(EXTRA_TREE, tree.toString());
        }
        try {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception exception) {
            Notifications.ensureChannels(context);
            Notifications.scan(context, "Scan needs the app open",
                    "Android blocked a background scan start. Open An AV and run the scan.");
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        Notifications.ensureChannels(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForeground(Notifications.ID_SCAN, Notifications.progress(this,
                "An AV scan in progress", "Preparing scan engine"));
        if (engine != null && engine.isRunning()) {
            return START_NOT_STICKY;
        }
        AppDatabase database = new AppDatabase(this);
        database.seedFromAssets();
        engine = new ScanEngine(this, database);
        ScanType type = ScanType.QUICK;
        if (intent != null && intent.getStringExtra(EXTRA_TYPE) != null) {
            try {
                type = ScanType.valueOf(intent.getStringExtra(EXTRA_TYPE));
            } catch (IllegalArgumentException ignored) {
                type = ScanType.QUICK;
            }
        }
        File root = null;
        if (intent != null && intent.getStringExtra(EXTRA_ROOT) != null) {
            root = new File(intent.getStringExtra(EXTRA_ROOT));
        }
        Uri tree = null;
        if (intent != null && intent.getStringExtra(EXTRA_TREE) != null) {
            tree = Uri.parse(intent.getStringExtra(EXTRA_TREE));
        }

        final ScanType scanType = type;
        engine.start(scanType, root, tree, new ScanListener() {
            @Override
            public void onDiscovering(String message) {
                update("An AV scan in progress", message);
            }

            @Override
            public void onScanStarted(int totalObjects) {
                update("An AV scan in progress", totalObjects + " objects queued");
            }

            @Override
            public void onProgress(int processed, int total, String currentPath) {
                update("Scanning " + processed + "/" + total,
                        currentPath == null ? "" : shorten(currentPath));
            }

            @Override
            public void onThreat(DetectionResult result, String action) {
                Notifications.threat(BackgroundScanService.this, result, action);
            }

            @Override
            public void onFinished(ScanSummary summary) {
                String title = summary.cancelled ? "Scan stopped" : "Background scan complete";
                String text = summary.scannedObjects() + " objects · "
                        + summary.threats + " threats · " + summary.quarantined + " quarantined";
                Notifications.scan(BackgroundScanService.this, title, text);
                stopForeground(true);
                stopSelf();
            }

            @Override
            public void onError(String message) {
                Notifications.scan(BackgroundScanService.this, "Scan failed", message);
                stopForeground(true);
                stopSelf();
            }
        });
        return START_NOT_STICKY;
    }

    private void update(String title, String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.notify(Notifications.ID_SCAN, Notifications.progress(this, title, text));
        }
    }

    private String shorten(String path) {
        return path.length() > 72 ? "…" + path.substring(path.length() - 71) : path;
    }

    @Override
    public void onDestroy() {
        if (engine != null) {
            engine.stop();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
