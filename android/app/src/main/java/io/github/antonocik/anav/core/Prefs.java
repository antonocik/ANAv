package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashSet;
import java.util.Set;

public final class Prefs {

    private static final String FILE = "anav_prefs";

    public static final String REALTIME = "realtime";
    public static final String AUTO_QUARANTINE = "auto_quarantine";
    public static final String CLOUD_LOOKUP = "cloud_lookup";
    public static final String VT_KEY = "vt_key";
    public static final String UPDATE_URL = "update_url";
    public static final String SCHEDULE = "schedule";
    public static final String LAST_SCAN_TIME = "last_scan_time";
    public static final String LAST_FILES = "last_files";
    public static final String LAST_APPS = "last_apps";
    public static final String LAST_THREATS = "last_threats";
    public static final String SIGNATURE_VERSION = "signature_version";
    public static final String CANARIES = "canaries";
    public static final String FIRST_RUN = "first_run";
    public static final String NOTIFICATIONS_ASKED = "notifications_asked";
    public static final String ALL_FILES_ASKED = "all_files_asked";
    public static final String SENTINEL_URL = "sentinel_url";

    public static final String DEFAULT_UPDATE_URL =
            "https://raw.githubusercontent.com/antonocik/ANAv/main/data/signatures.json";

    private Prefs() {
    }

    public static SharedPreferences get(Context context) {
        return context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
    }

    public static boolean realtime(Context context) {
        return get(context).getBoolean(REALTIME, true);
    }

    public static void setRealtime(Context context, boolean value) {
        get(context).edit().putBoolean(REALTIME, value).apply();
    }

    public static String sentinelUrl(Context context) {
        return get(context).getString(SENTINEL_URL, "");
    }

    public static void setSentinelUrl(Context context, String value) {
        get(context).edit().putString(SENTINEL_URL, value == null ? "" : value.trim()).apply();
    }

    public static boolean autoQuarantine(Context context) {
        return get(context).getBoolean(AUTO_QUARANTINE, true);
    }

    public static void setAutoQuarantine(Context context, boolean value) {
        get(context).edit().putBoolean(AUTO_QUARANTINE, value).apply();
    }

    public static boolean cloudLookup(Context context) {
        return get(context).getBoolean(CLOUD_LOOKUP, false);
    }

    public static void setCloudLookup(Context context, boolean value) {
        get(context).edit().putBoolean(CLOUD_LOOKUP, value).apply();
    }

    public static String vtKey(Context context) {
        return get(context).getString(VT_KEY, "").trim();
    }

    public static void setVtKey(Context context, String value) {
        get(context).edit().putString(VT_KEY, value == null ? "" : value.trim()).apply();
    }

    public static String updateUrl(Context context) {
        return get(context).getString(UPDATE_URL, DEFAULT_UPDATE_URL);
    }

    public static void setUpdateUrl(Context context, String value) {
        get(context).edit().putString(UPDATE_URL, value == null || value.trim().isEmpty() ? DEFAULT_UPDATE_URL : value.trim()).apply();
    }

    public static String schedule(Context context) {
        return get(context).getString(SCHEDULE, "off");
    }

    public static void setSchedule(Context context, String value) {
        get(context).edit().putString(SCHEDULE, value).apply();
    }

    public static void recordScan(Context context, int files, int apps, int threats) {
        get(context).edit()
                .putLong(LAST_SCAN_TIME, System.currentTimeMillis())
                .putInt(LAST_FILES, files)
                .putInt(LAST_APPS, apps)
                .putInt(LAST_THREATS, threats)
                .apply();
    }

    public static long lastScanTime(Context context) {
        return get(context).getLong(LAST_SCAN_TIME, 0L);
    }

    public static int lastFiles(Context context) {
        return get(context).getInt(LAST_FILES, 0);
    }

    public static int lastApps(Context context) {
        return get(context).getInt(LAST_APPS, 0);
    }

    public static int lastThreats(Context context) {
        return get(context).getInt(LAST_THREATS, 0);
    }

    public static String signatureVersion(Context context) {
        return get(context).getString(SIGNATURE_VERSION, "bundled");
    }

    public static void setSignatureVersion(Context context, String version) {
        get(context).edit().putString(SIGNATURE_VERSION, version == null ? "unknown" : version).apply();
    }

    public static Set<String> canaries(Context context) {
        Set<String> stored = get(context).getStringSet(CANARIES, new HashSet<>());
        return new HashSet<>(stored);
    }

    public static void setCanaries(Context context, Set<String> paths) {
        get(context).edit().putStringSet(CANARIES, new HashSet<>(paths)).apply();
    }

    public static boolean firstRun(Context context) {
        boolean first = get(context).getBoolean(FIRST_RUN, true);
        if (first) {
            get(context).edit().putBoolean(FIRST_RUN, false).apply();
        }
        return first;
    }

    public static boolean notificationsAsked(Context context) {
        return get(context).getBoolean(NOTIFICATIONS_ASKED, false);
    }

    public static void setNotificationsAsked(Context context) {
        get(context).edit().putBoolean(NOTIFICATIONS_ASKED, true).apply();
    }

    public static boolean allFilesAsked(Context context) {
        return get(context).getBoolean(ALL_FILES_ASKED, false);
    }

    public static void setAllFilesAsked(Context context) {
        get(context).edit().putBoolean(ALL_FILES_ASKED, true).apply();
    }
}
