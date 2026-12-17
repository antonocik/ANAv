package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class AppRiskAnalyzer {

    private AppRiskAnalyzer() {
    }

    public static AppRisk assess(Context context, PackageManager manager, PackageInfo info, boolean archive) {
        ApplicationInfo application = info.applicationInfo;
        String packageName = info.packageName == null ? "" : info.packageName;
        String label = packageName;
        if (application != null) {
            CharSequence loaded = manager.getApplicationLabel(application);
            if (loaded != null && loaded.length() > 0) {
                label = loaded.toString();
            }
        }

        Set<String> permissions = new HashSet<>();
        if (info.requestedPermissions != null) {
            for (int i = 0; i < info.requestedPermissions.length; i++) {
                if (!archive && info.requestedPermissionsFlags != null
                        && (info.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) == 0) {
                    continue;
                }
                permissions.add(info.requestedPermissions[i]);
            }
        }

        boolean system = application != null && (application.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        boolean debuggable = application != null && (application.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        int targetSdk = application == null ? 0 : application.targetSdkVersion;
        String installer = archive ? "archive" : installerOf(manager, packageName);
        boolean sideloaded = !archive && !system && !installer.isEmpty()
                && !"com.android.vending".equals(installer)
                && !"com.google.android.packageinstaller".equals(installer);

        boolean accessibility = hasServicePermission(info, "android.permission.BIND_ACCESSIBILITY_SERVICE");
        boolean deviceAdmin = hasServicePermission(info, "android.permission.BIND_DEVICE_ADMIN");
        boolean bootReceiver = hasBootReceiver(manager, packageName);

        int score = 0;
        List<String> reasons = new ArrayList<>();
        boolean internet = permissions.contains("android.permission.INTERNET");

        if (permissions.contains("android.permission.READ_SMS")
                || permissions.contains("android.permission.RECEIVE_SMS")
                || permissions.contains("android.permission.SEND_SMS")) {
            score += 35;
            reasons.add("SMS access");
            if (internet) {
                score += 10;
                reasons.add("SMS + internet");
            }
        }
        if (accessibility) {
            score += 30;
            reasons.add("Accessibility service");
        }
        if (deviceAdmin) {
            score += 30;
            reasons.add("Device administrator");
        }
        if (permissions.contains("android.permission.SYSTEM_ALERT_WINDOW")) {
            score += 20;
            reasons.add("Draw over other apps");
        }
        if (permissions.contains("android.permission.REQUEST_INSTALL_PACKAGES")) {
            score += 20;
            reasons.add("Can install APKs");
        }
        if (bootReceiver) {
            score += 10;
            reasons.add("Starts at boot");
        }
        if (permissions.contains("android.permission.CAMERA")) {
            score += 8;
            reasons.add("Camera access");
        }
        if (permissions.contains("android.permission.RECORD_AUDIO")) {
            score += 8;
            reasons.add("Microphone access");
        }
        if (permissions.contains("android.permission.READ_CONTACTS") && internet) {
            score += 8;
            reasons.add("Contacts + internet");
        }
        if (sideloaded) {
            score += 15;
            reasons.add("Sideloaded");
        }
        if (debuggable) {
            score += 20;
            reasons.add("Debuggable build");
        }
        if (targetSdk > 0 && targetSdk < 23) {
            score += 8;
            reasons.add("Old target SDK");
        }
        score = Math.min(score, 100);

        if (reasons.isEmpty()) {
            reasons.add("No high-risk permissions detected");
        }

        String level;
        if (score >= 70) {
            level = "HIGH";
        } else if (score >= 45) {
            level = "MEDIUM";
        } else if (score >= 25) {
            level = "LOW";
        } else {
            level = "CLEAN";
        }

        String sourceDir = application == null ? "" : application.sourceDir;
        return new AppRisk(packageName, label, score, level, reasons, system, installer, sourceDir);
    }

    private static String installerOf(PackageManager manager, String packageName) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                String installer = manager.getInstallSourceInfo(packageName).getInstallingPackageName();
                return installer == null ? "" : installer;
            }
            String installer = manager.getInstallerPackageName(packageName);
            return installer == null ? "" : installer;
        } catch (Exception exception) {
            return "";
        }
    }

    private static boolean hasServicePermission(PackageInfo info, String permission) {
        if (info.services == null) {
            return false;
        }
        for (ServiceInfo service : info.services) {
            if (service.permission != null && service.permission.equals(permission)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasBootReceiver(PackageManager manager, String packageName) {
        try {
            Intent intent = new Intent(Intent.ACTION_BOOT_COMPLETED);
            for (ResolveInfo info : manager.queryBroadcastReceivers(intent, 0)) {
                if (info.activityInfo != null && packageName.equals(info.activityInfo.packageName)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        return false;
    }
}
