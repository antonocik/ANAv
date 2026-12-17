package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class FileHeuristics {

    private static final String EICAR_MARKER = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE";

    private FileHeuristics() {
    }

    public static Result inspect(Context context, File file) {
        if (file == null || !file.isFile()) {
            return Result.none();
        }
        String name = file.getName().toLowerCase(Locale.US);
        List<String> reasons = new ArrayList<>();
        String severity = DetectionResult.RISK;
        String threatName = "Potentially unwanted file";

        if (name.matches(".*\\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|rar|7z|mp3|mp4)\\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|wsf|apk|lnk|jar|dex)$")) {
            severity = DetectionResult.SUSPICIOUS;
            threatName = "Double-extension masquerade";
            reasons.add("Double extension: " + file.getName());
        }

        if (name.startsWith(".") && isExecutable(name)) {
            severity = DetectionResult.SUSPICIOUS;
            threatName = "Hidden executable";
            reasons.add("Hidden executable name");
        }

        if ("autorun.inf".equals(name) || "desktop.ini".equals(name)) {
            severity = DetectionResult.SUSPICIOUS;
            threatName = "USB autorun payload";
            reasons.add("Autorun/desktop control file on removable storage");
        }

        if (containsEicar(file)) {
            return new Result(DetectionResult.TEST, "EICAR-Test-File",
                    "EICAR antivirus test string detected");
        }

        if (name.endsWith(".apk")) {
            Result apk = inspectApk(context, file);
            if (apk.severity.equals(DetectionResult.SUSPICIOUS)) {
                return apk;
            }
            if (!apk.reason.isEmpty()) {
                severity = apk.severity;
                threatName = apk.threatName;
                reasons.add(apk.reason);
            }
        } else if (name.endsWith(".zip") || name.endsWith(".jar")) {
            if (containsDex(file)) {
                severity = DetectionResult.SUSPICIOUS;
                threatName = "Hidden DEX payload";
                reasons.add("classes.dex found inside an archive");
            }
        } else if (isExecutable(name)) {
            if (severity.equals(DetectionResult.RISK)) {
                threatName = "Executable payload";
                reasons.add("Executable or script on shared storage");
            }
        }

        if (file.length() > 2L * 1024L * 1024L && hasHighEntropy(file)) {
            reasons.add("High entropy payload");
            if (severity.equals(DetectionResult.RISK)) {
                threatName = "Packed or encrypted payload";
            }
        }

        if (reasons.isEmpty()) {
            return Result.none();
        }
        return new Result(severity, threatName, android.text.TextUtils.join(" · ", reasons));
    }

    private static Result inspectApk(Context context, File file) {
        PackageManager manager = context.getPackageManager();
        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_SIGNATURES
                | PackageManager.GET_META_DATA;
        PackageInfo info;
        try {
            info = manager.getPackageArchiveInfo(file.getAbsolutePath(), flags);
        } catch (Exception exception) {
            return new Result(DetectionResult.SUSPICIOUS, "Unreadable APK", "APK parser rejected the file");
        }
        if (info == null || info.applicationInfo == null) {
            return new Result(DetectionResult.SUSPICIOUS, "Malformed APK",
                    "APK has no readable package manifest");
        }
        info.applicationInfo.sourceDir = file.getAbsolutePath();
        info.applicationInfo.publicSourceDir = file.getAbsolutePath();
        AppRisk risk = AppRiskAnalyzer.assess(context, manager, info, true);
        boolean debuggable = (info.applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        if (debuggable) {
            return new Result(DetectionResult.SUSPICIOUS, "Debuggable APK",
                    "Debuggable build · " + risk.reasonText());
        }
        if (risk.score >= 55) {
            return new Result(DetectionResult.SUSPICIOUS, "High-risk APK permissions", risk.reasonText());
        }
        if (risk.score >= 30) {
            return new Result(DetectionResult.RISK, "Potentially risky APK", risk.reasonText());
        }
        return Result.none();
    }

    private static boolean containsEicar(File file) {
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[4096];
            int read = input.read(buffer);
            if (read <= 0) {
                return false;
            }
            String text = new String(buffer, 0, read, java.nio.charset.StandardCharsets.ISO_8859_1);
            return text.toUpperCase(Locale.US).contains(EICAR_MARKER);
        } catch (IOException exception) {
            return false;
        }
    }

    private static boolean containsDex(File file) {
        try (ZipFile zip = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                String entry = entries.nextElement().getName().toLowerCase(Locale.US);
                if (entry.endsWith("classes.dex") || entry.endsWith(".dex")) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        return false;
    }

    private static boolean hasHighEntropy(File file) {
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[256 * 1024];
            int read = input.read(buffer);
            if (read <= 0) {
                return false;
            }
            double entropy = HashUtils.entropy(java.util.Arrays.copyOf(buffer, read));
            return entropy > 7.85;
        } catch (IOException exception) {
            return false;
        }
    }

    private static boolean isExecutable(String name) {
        return name.endsWith(".apk")
                || name.endsWith(".dex")
                || name.endsWith(".jar")
                || name.endsWith(".scr")
                || name.endsWith(".bat")
                || name.endsWith(".cmd")
                || name.endsWith(".vbs")
                || name.endsWith(".js")
                || name.endsWith(".lnk")
                || name.endsWith(".exe")
                || name.endsWith(".com")
                || name.endsWith(".pif");
    }

    public static final class Result {
        public final String severity;
        public final String threatName;
        public final String reason;

        public Result(String severity, String threatName, String reason) {
            this.severity = severity;
            this.threatName = threatName;
            this.reason = reason;
        }

        public static Result none() {
            return new Result("", "", "");
        }

        public boolean found() {
            return severity != null && !severity.isEmpty();
        }
    }
}
