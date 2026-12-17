package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import androidx.documentfile.provider.DocumentFile;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

public final class DetectionEngine {

    private static final long MAX_SCAN_SIZE = 512L * 1024L * 1024L;

    private final Context context;
    private final AppDatabase database;
    private final CloudLookup cloudLookup;

    public DetectionEngine(Context context, AppDatabase database) {
        this.context = context.getApplicationContext();
        this.database = database;
        this.cloudLookup = new CloudLookup(context, database);
    }

    public DetectionResult inspectFile(File file, boolean deep, boolean allowCloud) {
        if (file == null || !file.isFile() || file.length() <= 0 || file.length() > MAX_SCAN_SIZE) {
            return null;
        }
        if (file.getAbsolutePath().contains("/anav_quarantine/")) {
            return null;
        }
        try {
            String[] hashes = HashUtils.hashes(file);
            if (database.isWhitelisted(hashes[0]) || database.isWhitelisted(hashes[1])) {
                return null;
            }
            Signature signature = signatureFor(hashes);
            FileHeuristics.Result heuristic = FileHeuristics.inspect(context, file);
            DetectionResult result = resultForFile(file, hashes[0], signature, heuristic);
            if (result == null && deep && allowCloud && shouldAskCloud(file, heuristic)) {
                CloudLookup.LookupResult cloud = cloudLookup.lookup(hashes[0]);
                if (cloud != null && cloud.malicious()) {
                    return new DetectionResult(file.getName(), file.getAbsolutePath(), hashes[0],
                            "Cloud detection", DetectionResult.MALICIOUS,
                            cloud.message, "", false, file);
                }
            }
            return result;
        } catch (Exception exception) {
            return null;
        }
    }

    public DetectionResult inspectPackage(PackageInfo info, boolean allowCloud) {
        if (info == null || info.applicationInfo == null || info.applicationInfo.sourceDir == null) {
            return null;
        }
        PackageManager manager = context.getPackageManager();
        AppRisk risk = AppRiskAnalyzer.assess(context, manager, info, false);
        if (risk.score < 25 || risk.system) {
            return null;
        }
        File apk = new File(info.applicationInfo.sourceDir);
        String hash = "";
        Signature signature = null;
        try {
            if (apk.isFile() && apk.length() <= MAX_SCAN_SIZE) {
                String[] hashes = HashUtils.hashes(apk);
                hash = hashes[0];
                if (database.isWhitelisted(hashes[0]) || database.isWhitelisted(hashes[1])) {
                    return null;
                }
                signature = database.lookup(hashes[0]);
                if (signature == null) {
                    signature = database.lookup(hashes[1]);
                }
            }
        } catch (Exception ignored) {
            hash = "";
        }

        String severity;
        String threatName;
        String reason;
        if (signature != null) {
            severity = "test".equalsIgnoreCase(signature.severity)
                    ? DetectionResult.TEST : DetectionResult.MALICIOUS;
            threatName = signature.name;
            reason = "Signature match in installed APK";
        } else {
            boolean debuggable = (info.applicationInfo.flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            severity = risk.score >= 55 || debuggable
                    ? DetectionResult.SUSPICIOUS : DetectionResult.RISK;
            threatName = debuggable ? "Debuggable installed app" : "High-risk app permissions";
            reason = risk.reasonText();
        }

        if (allowCloud && signature == null && hash.length() == 64
                && Prefs.cloudLookup(context) && !Prefs.vtKey(context).isEmpty()) {
            CloudLookup.LookupResult cloud = cloudLookup.lookup(hash);
            if (cloud != null && cloud.malicious()) {
                severity = DetectionResult.MALICIOUS;
                threatName = "Cloud detection";
                reason = cloud.message;
            }
        }

        return new DetectionResult(risk.label, info.applicationInfo.sourceDir, hash, threatName,
                severity, reason, info.packageName, true, apk);
    }

    public DetectionResult inspectDocument(DocumentFile document, boolean allowCloud) {
        if (document == null || !document.isFile()) {
            return null;
        }
        String name = document.getName() == null ? "Document" : document.getName();
        long length = document.length();
        if (length > MAX_SCAN_SIZE) {
            return null;
        }
        File temporary = null;
        try {
            temporary = File.createTempFile("anav_scan_", ".tmp", context.getCacheDir());
            try (InputStream input = context.getContentResolver().openInputStream(document.getUri());
                 OutputStream output = new FileOutputStream(temporary)) {
                if (input == null) {
                    return null;
                }
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = input.read(buffer)) != -1) {
                    output.write(buffer, 0, read);
                }
            }
            DetectionResult result = inspectFile(temporary, true, allowCloud);
            if (result == null) {
                return null;
            }
            return new DetectionResult(name, document.getUri().toString(), result.hash,
                    result.threatName, result.severity, result.reason, "", false, null);
        } catch (Exception exception) {
            return null;
        } finally {
            if (temporary != null) {
                //noinspection ResultOfMethodCallIgnored
                temporary.delete();
            }
        }
    }

    private Signature signatureFor(String[] hashes) {
        Signature signature = database.lookup(hashes[0]);
        if (signature == null) {
            signature = database.lookup(hashes[1]);
        }
        return signature;
    }

    private DetectionResult resultForFile(File file, String sha256, Signature signature,
                                          FileHeuristics.Result heuristic) {
        if (signature != null) {
            String severity = "test".equalsIgnoreCase(signature.severity)
                    ? DetectionResult.TEST : DetectionResult.MALICIOUS;
            String reason = "Signature: " + signature.name;
            if (heuristic.found()) {
                reason += " · " + heuristic.reason;
            }
            return new DetectionResult(file.getName(), file.getAbsolutePath(), sha256,
                    signature.name, severity, reason, "", false, file);
        }
        if (heuristic.found()) {
            return new DetectionResult(file.getName(), file.getAbsolutePath(), sha256,
                    heuristic.threatName, heuristic.severity, heuristic.reason, "", false, file);
        }
        return null;
    }

    private boolean shouldAskCloud(File file, FileHeuristics.Result heuristic) {
        if (!Prefs.cloudLookup(context) || Prefs.vtKey(context).isEmpty()) {
            return false;
        }
        String name = file.getName().toLowerCase(java.util.Locale.US);
        return heuristic.found() || name.endsWith(".apk") || name.endsWith(".dex") || name.endsWith(".jar");
    }
}
