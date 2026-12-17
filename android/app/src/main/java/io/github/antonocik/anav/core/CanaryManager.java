package io.github.antonocik.anav.core;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

public final class CanaryManager {

    public static final String PREFIX = ".anav_canary_";

    private CanaryManager() {
    }

    public static void ensure(Context context) {
        Set<String> existing = Prefs.canaries(context);
        Set<String> alive = new HashSet<>();
        for (String path : existing) {
            File file = new File(path);
            if (file.isFile()) {
                alive.add(path);
            }
        }
        for (File root : StorageUtils.quickRoots(context)) {
            if (!root.isDirectory() || !root.canWrite()) {
                continue;
            }
            boolean hasCanary = false;
            for (String path : alive) {
                File parent = new File(path).getParentFile();
                if (parent != null && root.equals(parent)) {
                    hasCanary = true;
                    break;
                }
            }
            if (hasCanary) {
                continue;
            }
            File canary = new File(root, PREFIX + UUID.randomUUID().toString().substring(0, 8) + ".txt");
            try (FileOutputStream output = new FileOutputStream(canary)) {
                output.write(("An AV canary file. Do not edit. "
                        + "If this file changes, the ransomware shield raises an alert.\n")
                        .getBytes(StandardCharsets.UTF_8));
                output.getFD().sync();
                alive.add(canary.getAbsolutePath());
            } catch (Exception ignored) {
                // A read-only public folder simply gets no canary.
            }
        }
        Prefs.setCanaries(context, alive);
    }

    public static boolean isCanary(File file) {
        return file != null && file.getName().startsWith(PREFIX);
    }

    public static void tampered(Context context, AppDatabase database, File file) {
        Notifications.canary(context, file.getAbsolutePath());
        DetectionResult result = new DetectionResult(file.getName(), file.getAbsolutePath(), "",
                "Ransomware canary tampered", DetectionResult.SUSPICIOUS,
                "Canary file was modified or deleted", "", false, null);
        database.recordDetection(result, "ALERT");
    }
}
