package io.github.antonocik.anav.core;

import android.content.Context;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

public final class CloudLookup {

    private static final long CACHE_MAX_AGE = 7L * 24L * 60L * 60L * 1000L;
    private static final long NOT_FOUND_MAX_AGE = 24L * 60L * 60L * 1000L;
    private static final Deque<Long> REQUESTS = new ArrayDeque<>();

    private final Context context;
    private final AppDatabase database;
    private final Prefs prefs;

    public CloudLookup(Context context, AppDatabase database) {
        this.context = context.getApplicationContext();
        this.database = database;
        this.prefs = null;
    }

    public LookupResult lookup(String sha256) {
        if (sha256 == null || sha256.length() != 64) {
            return null;
        }
        AppDatabase.VtCache cached = database.vtCache(sha256, CACHE_MAX_AGE);
        if (cached != null) {
            if ("not_found".equals(cached.status)) {
                AppDatabase.VtCache recent = database.vtCache(sha256, NOT_FOUND_MAX_AGE);
                if (recent != null) {
                    return new LookupResult(cached.status, cached.positives, cached.total, "Cached result");
                }
            } else {
                return new LookupResult(cached.status, cached.positives, cached.total, "Cached result");
            }
        }

        String key = Prefs.vtKey(context);
        if (key.isEmpty() || !allowRequest()) {
            return null;
        }

        HttpURLConnection connection = null;
        try {
            URL url = new URL("https://www.virustotal.com/api/v3/files/" + sha256);
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(8000);
            connection.setRequestMethod("GET");
            connection.setRequestProperty("x-apikey", key);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("User-Agent", "AnAV-Android/1.1.0");

            int code = connection.getResponseCode();
            if (code == 404) {
                database.cacheVt(sha256, "not_found", 0, 0);
                return new LookupResult("not_found", 0, 0, "Hash is not in VirusTotal");
            }
            if (code == 401 || code == 403) {
                return new LookupResult("invalid_key", 0, 0, "VirusTotal API key was rejected");
            }
            if (code == 429) {
                return new LookupResult("rate_limited", 0, 0, "VirusTotal rate limit reached");
            }
            if (code != 200) {
                return new LookupResult("error", 0, 0, "VirusTotal returned HTTP " + code);
            }

            String body = read(connection.getInputStream());
            JSONObject root = new JSONObject(body);
            JSONObject attributes = root.optJSONObject("data") == null
                    ? null : root.getJSONObject("data").optJSONObject("attributes");
            if (attributes == null) {
                return new LookupResult("error", 0, 0, "VirusTotal response was incomplete");
            }
            JSONObject stats = attributes.optJSONObject("last_analysis_stats");
            if (stats == null) {
                return new LookupResult("error", 0, 0, "VirusTotal has no analysis yet");
            }
            int malicious = stats.optInt("malicious", 0);
            int suspicious = stats.optInt("suspicious", 0);
            int undetected = stats.optInt("undetected", 0);
            int harmless = stats.optInt("harmless", 0);
            int total = malicious + suspicious + undetected + harmless;
            String status;
            if (malicious > 0) {
                status = "malicious";
            } else if (suspicious > 0) {
                status = "suspicious";
            } else {
                status = "clean";
            }
            database.cacheVt(sha256, status, malicious + suspicious, total);
            return new LookupResult(status, malicious + suspicious, total,
                    "VirusTotal: " + (malicious + suspicious) + "/" + total);
        } catch (Exception exception) {
            return new LookupResult("error", 0, 0, "VirusTotal lookup failed");
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private boolean allowRequest() {
        long now = System.currentTimeMillis();
        synchronized (REQUESTS) {
            while (!REQUESTS.isEmpty() && now - REQUESTS.peekFirst() > 60_000L) {
                REQUESTS.removeFirst();
            }
            if (REQUESTS.size() >= 4) {
                return false;
            }
            REQUESTS.addLast(now);
            return true;
        }
    }

    private String read(InputStream input) throws Exception {
        StringBuilder builder = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line);
            }
        }
        return builder.toString();
    }

    public static final class LookupResult {
        public final String status;
        public final int positives;
        public final int total;
        public final String message;

        public LookupResult(String status, int positives, int total, String message) {
            this.status = status;
            this.positives = positives;
            this.total = total;
            this.message = message;
        }

        public boolean malicious() {
            return "malicious".equals(status) || "suspicious".equals(status);
        }
    }
}
