package io.github.antonocik.anav.core;

import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.FileObserver;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class GuardService extends Service {

    public static final String ACTION_STOP = "io.github.antonocik.anav.STOP_GUARD";
    private static final int MASK = FileObserver.CREATE | FileObserver.CLOSE_WRITE
            | FileObserver.MOVED_TO | FileObserver.DELETE | FileObserver.MOVED_FROM
            | FileObserver.MODIFY | FileObserver.ATTRIB;

    private final List<FileObserver> observers = new ArrayList<>();
    private final Map<String, Runnable> pending = new HashMap<>();
    private final Handler main = new Handler(Looper.getMainLooper());
    private ExecutorService executor;
    private AppDatabase database;
    private DetectionEngine detector;
    private QuarantineManager quarantine;
    private BroadcastReceiver packageReceiver;
    private boolean watching;

    public static void start(Context context) {
        Intent intent = new Intent(context, GuardService.class);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception ignored) {
            // Android can refuse a background foreground-service start; the next app open retries.
        }
    }

    public static void stop(Context context) {
        context.stopService(new Intent(context, GuardService.class));
    }

    @Override
    public void onCreate() {
        super.onCreate();
        Notifications.ensureChannels(this);
        foreground();
        database = new AppDatabase(this);
        detector = new DetectionEngine(this, database);
        quarantine = new QuarantineManager(this, database);
        executor = Executors.newFixedThreadPool(3);
        database.seedFromAssets();
    }

    private void foreground() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(Notifications.ID_GUARD, Notifications.guard(this),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(Notifications.ID_GUARD, Notifications.guard(this));
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            Prefs.setRealtime(this, false);
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        foreground();
        if (!watching) {
            startWatching();
        }
        return START_STICKY;
    }

    private void startWatching() {
        watching = true;
        CanaryManager.ensure(this);
        for (File root : StorageUtils.quickRoots(this)) {
            watchTree(root, 0);
        }
        for (File root : StorageUtils.removableRoots(this)) {
            watchTree(root, 0);
        }
        registerPackageReceiver();
    }

    private void watchTree(File directory, int depth) {
        if (directory == null || !directory.isDirectory() || !directory.canRead()
                || depth > 8 || observers.size() >= 600) {
            return;
        }
        final File parent = directory;
        final int childDepth = depth + 1;
        FileObserver observer = new FileObserver(directory.getAbsolutePath(), MASK) {
            @Override
            public void onEvent(int event, String path) {
                handleEvent(parent, path, event, childDepth);
            }
        };
        observer.startWatching();
        observers.add(observer);

        File[] children = directory.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory() && !child.getName().equals("anav_quarantine")) {
                watchTree(child, childDepth);
            }
        }
    }

    private void handleEvent(File directory, String path, int event, int depth) {
        if (path == null) {
            return;
        }
        File target = new File(directory, path);
        if (CanaryManager.isCanary(target)) {
            if ((event & (FileObserver.MODIFY | FileObserver.CLOSE_WRITE | FileObserver.DELETE
                    | FileObserver.MOVED_FROM | FileObserver.ATTRIB)) != 0) {
                main.post(() -> CanaryManager.tampered(this, database, target));
            }
            return;
        }
        if ((event & (FileObserver.CREATE | FileObserver.MOVED_TO)) != 0 && target.isDirectory()) {
            watchTree(target, depth);
            return;
        }
        if (!target.isFile() || target.length() <= 0) {
            return;
        }
        if ((event & (FileObserver.CLOSE_WRITE | FileObserver.MOVED_TO | FileObserver.CREATE)) != 0) {
            debounce(target);
        }
    }

    private void debounce(File file) {
        String key = file.getAbsolutePath();
        Runnable old = pending.remove(key);
        if (old != null) {
            main.removeCallbacks(old);
        }
        Runnable task = () -> {
            pending.remove(key);
            executor.execute(() -> scanFile(file));
        };
        pending.put(key, task);
        main.postDelayed(task, 1200L);
    }

    private void scanFile(File file) {
        if (!file.isFile() || file.length() <= 0) {
            return;
        }
        DetectionResult result = detector.inspectFile(file, true, true);
        if (result == null) {
            return;
        }
        String action = "DETECTED";
        if (result.isQuarantinable() && Prefs.autoQuarantine(this) && result.isMalicious()) {
            String error = quarantine.quarantine(file, result);
            if (error == null) {
                action = "QUARANTINED";
            } else {
                database.recordDetection(result, action);
            }
        } else {
            database.recordDetection(result, action);
        }
        Notifications.threat(this, result, action);
    }

    private void registerPackageReceiver() {
        packageReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (intent == null || intent.getData() == null) {
                    return;
                }
                String packageName = intent.getData().getSchemeSpecificPart();
                if (packageName == null) {
                    return;
                }
                scanPackage(packageName);
            }
        };
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(packageReceiver, filter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(packageReceiver, filter);
        }
    }

    private void scanPackage(String packageName) {
        executor.execute(() -> {
            try {
                PackageManager manager = getPackageManager();
                int flags = PackageManager.GET_PERMISSIONS
                        | PackageManager.GET_SERVICES
                        | PackageManager.GET_RECEIVERS
                        | PackageManager.GET_SIGNATURES
                        | PackageManager.GET_META_DATA;
                PackageInfo info = manager.getPackageInfo(packageName, flags);
                DetectionResult result = detector.inspectPackage(info, true);
                if (result != null) {
                    database.recordDetection(result, "DETECTED");
                    Notifications.threat(this, result, "DETECTED");
                }
            } catch (Exception ignored) {
                // Package disappeared or is not readable.
            }
        });
    }

    @Override
    public void onDestroy() {
        watching = false;
        for (FileObserver observer : observers) {
            observer.stopWatching();
        }
        observers.clear();
        if (packageReceiver != null) {
            try {
                unregisterReceiver(packageReceiver);
            } catch (Exception ignored) {
                // Receiver was already unregistered.
            }
            packageReceiver = null;
        }
        if (executor != null) {
            executor.shutdownNow();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
