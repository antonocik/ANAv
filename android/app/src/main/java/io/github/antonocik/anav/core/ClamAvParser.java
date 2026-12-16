package io.github.antonocik.anav.core;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Locale;

/**
 * Reads the text hash formats used by ClamAV: .hdb/.mdb (MD5) and .hsb (SHA-256).
 * Pattern databases (.ndb/.ldb) need a ClamAV engine and are intentionally not claimed.
 */
public final class ClamAvParser {

    private ClamAvParser() {
    }

    public static JSONArray parse(String text) throws Exception {
        JSONArray signatures = new JSONArray();
        if (text == null) {
            return signatures;
        }
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] fields = line.split(":", 3);
            if (fields.length < 3) {
                continue;
            }
            String hash = fields[0].trim().toLowerCase(Locale.US);
            if (!(hash.length() == 32 || hash.length() == 64) || !hash.matches("[0-9a-f]+")) {
                continue;
            }
            String name = fields[2].trim();
            if (name.isEmpty()) {
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("hash", hash);
            item.put("name", name.length() > 120 ? name.substring(0, 120) : name);
            item.put("severity", "malicious");
            signatures.put(item);
        }
        return signatures;
    }
}
