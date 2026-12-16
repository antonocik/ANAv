package io.github.antonocik.anav.core;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.Settings;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class StorageUtils {

    private static final Set<String> QUICK_EXTENSIONS = new HashSet<>(Arrays.asList(
            "apk", "dex", "jar", "zip", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
            "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "scr", "exe", "lnk",
            "txt", "html", "htm", "xml", "json", "tar", "gz", "7z", "rar"
    ));

    private StorageUtils() {
    }

    public static boolean hasAllFilesAccess(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }
        return context.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    public static void requestAllFilesAccess(Activity activity, int requestCode) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + activity.getPackageName()));
                activity.startActivityForResult(intent, requestCode);
                return;
            } catch (Exception ignored) {
                try {
                    activity.startActivityForResult(
                            new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION), requestCode);
                    return;
                } catch (Exception ignoredAgain) {
                    return;
                }
            }
        }
        activity.requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, requestCode);
    }

    public static List<File> quickRoots(Context context) {
        LinkedHashSet<File> roots = new LinkedHashSet<>();
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS));
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS));
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM));
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_PICTURES));
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_MOVIES));
        addIfDirectory(roots, Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_MUSIC));
        File media = new File(Environment.getExternalStorageDirectory(), "Android/media");
        addIfDirectory(roots, media);
        addIfDirectory(roots, context.getExternalFilesDir(null));
        return new ArrayList<>(roots);
    }

    public static List<File> fullRoots(Context context) {
        LinkedHashSet<File> roots = new LinkedHashSet<>();
        addIfDirectory(roots, Environment.getExternalStorageDirectory());
        addIfDirectory(roots, context.getExternalFilesDir(null));
        return new ArrayList<>(roots);
    }

    public static List<File> removableRoots(Context context) {
        LinkedHashSet<File> roots = new LinkedHashSet<>();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            StorageManager manager = (StorageManager) context.getSystemService(Context.STORAGE_SERVICE);
            if (manager != null) {
                for (StorageVolume volume : manager.getStorageVolumes()) {
                    if (!volume.isRemovable()) {
                        continue;
                    }
                    File directory = volume.getDirectory();
                    if (directory != null && directory.isDirectory()) {
                        roots.add(directory);
                    }
                }
            }
        }
        File storage = new File("/storage");
        File[] children = storage.listFiles();
        if (children != null) {
            for (File child : children) {
                String name = child.getName().toLowerCase(Locale.US);
                if (name.equals("emulated") || name.equals("self") || name.equals("sdcard0")) {
                    continue;
                }
                if (child.isDirectory() && child.canRead()) {
                    roots.add(child);
                }
            }
        }
        return new ArrayList<>(roots);
    }

    public static boolean isQuickCandidate(File file) {
        String name = file.getName().toLowerCase(Locale.US);
        int dot = name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) {
            return false;
        }
        return QUICK_EXTENSIONS.contains(name.substring(dot + 1));
    }

    public static boolean shouldSkip(File file) {
        if (file == null) {
            return true;
        }
        String path = file.getAbsolutePath();
        return path.contains("/proc/")
                || path.contains("/sys/")
                || path.contains("/dev/")
                || path.contains("/anav_quarantine/")
                || file.getName().startsWith(".anav_canary_");
    }

    public static String humanBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KB", "MB", "GB", "TB"};
        for (String unit : units) {
            value /= 1024.0;
            if (value < 1024.0) {
                return String.format(Locale.US, "%.1f %s", value, unit);
            }
        }
        return String.format(Locale.US, "%.1f PB", value / 1024.0);
    }

    private static void addIfDirectory(Set<File> roots, File file) {
        if (file != null && file.isDirectory() && file.canRead()) {
            roots.add(file);
        }
    }
}
