package io.github.antonocik.anav.core;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public final class AppDatabase extends SQLiteOpenHelper {

    private static final String DB_NAME = "anav.db";
    private static final int DB_VERSION = 1;

    private final Context context;

    public AppDatabase(Context context) {
        super(context.getApplicationContext(), DB_NAME, null, DB_VERSION);
        this.context = context.getApplicationContext();
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE signatures (" +
                "hash TEXT PRIMARY KEY, name TEXT NOT NULL, severity TEXT, source TEXT, added INTEGER)");
        db.execSQL("CREATE TABLE detections (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, display_name TEXT, threat_name TEXT, " +
                "severity TEXT, reason TEXT, package_name TEXT, hash TEXT, action TEXT, created INTEGER)");
        db.execSQL("CREATE TABLE quarantine (" +
                "id TEXT PRIMARY KEY, original_path TEXT, display_name TEXT, threat_name TEXT, " +
                "severity TEXT, size INTEGER, created INTEGER, file_name TEXT)");
        db.execSQL("CREATE TABLE vt_cache (" +
                "hash TEXT PRIMARY KEY, status TEXT, positives INTEGER, total INTEGER, checked INTEGER)");
        db.execSQL("CREATE TABLE whitelist (" +
                "hash TEXT PRIMARY KEY, path TEXT, created INTEGER)");
        db.execSQL("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS signatures");
        db.execSQL("DROP TABLE IF EXISTS detections");
        db.execSQL("DROP TABLE IF EXISTS quarantine");
        db.execSQL("DROP TABLE IF EXISTS vt_cache");
        db.execSQL("DROP TABLE IF EXISTS whitelist");
        db.execSQL("DROP TABLE IF EXISTS meta");
        onCreate(db);
    }

    public synchronized int seedFromAssets() {
        try {
            String json = readAsset("signatures.json");
            JSONObject root = new JSONObject(json);
            JSONArray signatures = root.optJSONArray("signatures");
            int count = upsertSignatures(signatures, "bundled");
            String version = root.optString("version", "bundled");
            setMeta("signature_version", version);
            Prefs.setSignatureVersion(context, version);
            return count;
        } catch (Exception exception) {
            return 0;
        }
    }

    public synchronized int upsertSignatures(JSONArray signatures, String source) {
        if (signatures == null) {
            return 0;
        }
        SQLiteDatabase db = getWritableDatabase();
        int count = 0;
        db.beginTransaction();
        try {
            for (int i = 0; i < signatures.length(); i++) {
                JSONObject item = signatures.optJSONObject(i);
                if (item == null) {
                    continue;
                }
                String hash = item.optString("hash", "").trim().toLowerCase();
                if (!isHash(hash)) {
                    continue;
                }
                ContentValues values = new ContentValues();
                values.put("hash", hash);
                values.put("name", item.optString("name", "Unknown threat"));
                values.put("severity", item.optString("severity", "malicious"));
                values.put("source", source == null ? "local" : source);
                values.put("added", System.currentTimeMillis());
                db.insertWithOnConflict("signatures", null, values, SQLiteDatabase.CONFLICT_REPLACE);
                count++;
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return count;
    }

    public synchronized int upsertSignaturesFromJson(String json, String source) throws Exception {
        JSONObject root = new JSONObject(json);
        JSONArray signatures = root.optJSONArray("signatures");
        int count = upsertSignatures(signatures, source);
        String version = root.optString("version", "");
        if (!version.isEmpty()) {
            setMeta("signature_version", version);
            Prefs.setSignatureVersion(context, version);
        }
        return count;
    }

    public synchronized Signature lookup(String hash) {
        if (hash == null || hash.isEmpty()) {
            return null;
        }
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT hash, name, severity, source FROM signatures WHERE hash = ? LIMIT 1",
                new String[]{hash.toLowerCase()})) {
            if (cursor.moveToFirst()) {
                return new Signature(cursor.getString(0), cursor.getString(1), cursor.getString(2), cursor.getString(3));
            }
        }
        return null;
    }

    public synchronized int signatureCount() {
        try (Cursor cursor = getReadableDatabase().rawQuery("SELECT COUNT(*) FROM signatures", null)) {
            return cursor.moveToFirst() ? cursor.getInt(0) : 0;
        }
    }

    public synchronized String signatureVersion() {
        return getMeta("signature_version", Prefs.signatureVersion(context));
    }

    public synchronized long recordDetection(DetectionResult result, String action) {
        ContentValues values = new ContentValues();
        values.put("path", result.path);
        values.put("display_name", result.displayName);
        values.put("threat_name", result.threatName);
        values.put("severity", result.severity);
        values.put("reason", result.reason);
        values.put("package_name", result.packageName);
        values.put("hash", result.hash);
        values.put("action", action == null ? "DETECTED" : action);
        values.put("created", System.currentTimeMillis());
        return getWritableDatabase().insert("detections", null, values);
    }

    public synchronized List<DetectionRecord> recentDetections(int limit) {
        List<DetectionRecord> result = new ArrayList<>();
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT display_name, threat_name, severity, reason, path, action, created " +
                        "FROM detections ORDER BY created DESC LIMIT ?",
                new String[]{String.valueOf(limit)})) {
            while (cursor.moveToNext()) {
                result.add(new DetectionRecord(cursor.getString(0), cursor.getString(1),
                        cursor.getString(2), cursor.getString(3), cursor.getString(4),
                        cursor.getString(5), cursor.getLong(6)));
            }
        }
        return result;
    }

    public synchronized int detectionCount() {
        try (Cursor cursor = getReadableDatabase().rawQuery("SELECT COUNT(*) FROM detections", null)) {
            return cursor.moveToFirst() ? cursor.getInt(0) : 0;
        }
    }

    public synchronized void clearDetections() {
        getWritableDatabase().delete("detections", null, null);
    }

    public synchronized void insertQuarantine(QuarantineEntry entry) {
        ContentValues values = new ContentValues();
        values.put("id", entry.id);
        values.put("original_path", entry.originalPath);
        values.put("display_name", entry.displayName);
        values.put("threat_name", entry.threatName);
        values.put("severity", entry.severity);
        values.put("size", entry.size);
        values.put("created", entry.created);
        values.put("file_name", entry.fileName);
        getWritableDatabase().insertWithOnConflict("quarantine", null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized List<QuarantineEntry> quarantineEntries() {
        List<QuarantineEntry> result = new ArrayList<>();
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT id, original_path, display_name, threat_name, severity, size, created, file_name " +
                        "FROM quarantine ORDER BY created DESC", null)) {
            while (cursor.moveToNext()) {
                result.add(new QuarantineEntry(cursor.getString(0), cursor.getString(1),
                        cursor.getString(2), cursor.getString(3), cursor.getString(4),
                        cursor.getLong(5), cursor.getLong(6), cursor.getString(7)));
            }
        }
        return result;
    }

    public synchronized QuarantineEntry quarantineEntry(String id) {
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT id, original_path, display_name, threat_name, severity, size, created, file_name " +
                        "FROM quarantine WHERE id = ? LIMIT 1", new String[]{id})) {
            if (cursor.moveToFirst()) {
                return new QuarantineEntry(cursor.getString(0), cursor.getString(1),
                        cursor.getString(2), cursor.getString(3), cursor.getString(4),
                        cursor.getLong(5), cursor.getLong(6), cursor.getString(7));
            }
        }
        return null;
    }

    public synchronized int quarantineCount() {
        try (Cursor cursor = getReadableDatabase().rawQuery("SELECT COUNT(*) FROM quarantine", null)) {
            return cursor.moveToFirst() ? cursor.getInt(0) : 0;
        }
    }

    public synchronized void deleteQuarantine(String id) {
        getWritableDatabase().delete("quarantine", "id = ?", new String[]{id});
    }

    public synchronized void cacheVt(String hash, String status, int positives, int total) {
        ContentValues values = new ContentValues();
        values.put("hash", hash);
        values.put("status", status);
        values.put("positives", positives);
        values.put("total", total);
        values.put("checked", System.currentTimeMillis());
        getWritableDatabase().insertWithOnConflict("vt_cache", null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized VtCache vtCache(String hash, long maxAgeMs) {
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT status, positives, total, checked FROM vt_cache WHERE hash = ? LIMIT 1",
                new String[]{hash})) {
            if (cursor.moveToFirst()) {
                long checked = cursor.getLong(3);
                if (System.currentTimeMillis() - checked <= maxAgeMs) {
                    return new VtCache(cursor.getString(0), cursor.getInt(1), cursor.getInt(2), checked);
                }
            }
        }
        return null;
    }

    public synchronized boolean isWhitelisted(String hash) {
        if (hash == null || hash.isEmpty()) {
            return false;
        }
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT 1 FROM whitelist WHERE hash = ? LIMIT 1", new String[]{hash})) {
            return cursor.moveToFirst();
        }
    }

    public synchronized void whitelist(String hash, String path) {
        ContentValues values = new ContentValues();
        values.put("hash", hash);
        values.put("path", path == null ? "" : path);
        values.put("created", System.currentTimeMillis());
        getWritableDatabase().insertWithOnConflict("whitelist", null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized void setMeta(String key, String value) {
        ContentValues values = new ContentValues();
        values.put("key", key);
        values.put("value", value);
        getWritableDatabase().insertWithOnConflict("meta", null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public synchronized String getMeta(String key, String fallback) {
        try (Cursor cursor = getReadableDatabase().rawQuery(
                "SELECT value FROM meta WHERE key = ? LIMIT 1", new String[]{key})) {
            if (cursor.moveToFirst()) {
                return cursor.getString(0);
            }
        }
        return fallback;
    }

    private String readAsset(String name) throws Exception {
        try (InputStream input = context.getAssets().open(name);
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = input.read(buffer)) != -1) {
                output.write(buffer, 0, read);
            }
            return new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static boolean isHash(String value) {
        if (value == null) {
            return false;
        }
        int length = value.length();
        if (length != 32 && length != 40 && length != 64) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    public static final class DetectionRecord {
        public final String displayName;
        public final String threatName;
        public final String severity;
        public final String reason;
        public final String path;
        public final String action;
        public final long created;

        public DetectionRecord(String displayName, String threatName, String severity, String reason,
                               String path, String action, long created) {
            this.displayName = displayName;
            this.threatName = threatName;
            this.severity = severity;
            this.reason = reason;
            this.path = path;
            this.action = action;
            this.created = created;
        }
    }

    public static final class VtCache {
        public final String status;
        public final int positives;
        public final int total;
        public final long checked;

        public VtCache(String status, int positives, int total, long checked) {
            this.status = status;
            this.positives = positives;
            this.total = total;
            this.checked = checked;
        }
    }
}
