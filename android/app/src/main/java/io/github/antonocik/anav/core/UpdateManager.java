package io.github.antonocik.anav.core;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public final class UpdateManager {

    private final Context context;
    private final AppDatabase database;

    public UpdateManager(Context context, AppDatabase database) {
        this.context = context.getApplicationContext();
        this.database = database;
    }

    public UpdateResult updateFromNetwork() {
        HttpURLConnection connection = null;
        try {
            URL url = new URL(Prefs.updateUrl(context));
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(10000);
            connection.setRequestProperty("User-Agent", "AnAV-Android/1.1.0");
            connection.setRequestProperty("Accept", "application/json, text/plain, */*");
            int code = connection.getResponseCode();
            if (code != 200) {
                return new UpdateResult(false, 0, "Update server returned HTTP " + code);
            }
            String payload = read(connection.getInputStream());
            if (payload.trim().startsWith("{")) {
                JSONObject root = new JSONObject(payload);
                int count = database.upsertSignaturesFromJson(payload, "network");
                String version = root.optString("version", Prefs.signatureVersion(context));
                Prefs.setSignatureVersion(context, version);
                return new UpdateResult(true, count, "Signature database " + version + " · " + count + " records");
            }
            return importClamAv(payload);
        } catch (Exception exception) {
            return new UpdateResult(false, 0, "Update failed: " + exception.getClass().getSimpleName());
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    public UpdateResult importJson(String json) {
        try {
            int count = database.upsertSignaturesFromJson(json, "import");
            return new UpdateResult(true, count, "Imported " + count + " signatures");
        } catch (Exception exception) {
            return new UpdateResult(false, 0, "Import failed: invalid JSON");
        }
    }

    public UpdateResult importClamAv(String text) {
        try {
            JSONArray signatures = ClamAvParser.parse(text);
            if (signatures.length() == 0) {
                return new UpdateResult(false, 0,
                        "No ClamAV hash records found (use .hdb, .mdb or .hsb text files)");
            }
            int count = database.upsertSignatures(signatures, "clamav");
            String version = "clamav-" + new java.text.SimpleDateFormat("yyyyMMdd",
                    java.util.Locale.US).format(new java.util.Date());
            Prefs.setSignatureVersion(context, version);
            return new UpdateResult(true, count, "ClamAV hash database · " + count + " records");
        } catch (Exception exception) {
            return new UpdateResult(false, 0, "ClamAV import failed");
        }
    }

    private String read(InputStream input) throws Exception {
        StringBuilder builder = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line).append('\n');
            }
        }
        return builder.toString();
    }

    public static final class UpdateResult {
        public final boolean success;
        public final int count;
        public final String message;

        public UpdateResult(boolean success, int count, String message) {
            this.success = success;
            this.count = count;
            this.message = message;
        }
    }
}
