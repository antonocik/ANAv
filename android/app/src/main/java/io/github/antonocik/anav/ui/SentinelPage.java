package io.github.antonocik.anav.ui;

import android.content.Intent;
import android.net.Uri;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.core.Prefs;

/**
 * Companion view for a running AI Sentinel instance.
 *
 * The scanner protects files on this device; Sentinel scores the traffic that
 * reaches a web service, and that service runs on a PC or server. This page
 * reads its REST API and shows what it decided.
 */
public final class SentinelPage {

    private static final int TIMEOUT_MS = 6000;

    private final MainActivity activity;
    private final ScrollView view;
    private final EditText urlField;
    private final TextView status;
    private final LinearLayout statsRow;
    private final LinearLayout attackersContainer;
    private final LinearLayout detectionsContainer;
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    public SentinelPage(MainActivity activity) {
        this.activity = activity;

        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(Theme.dp(activity, 18), Theme.dp(activity, 8),
                Theme.dp(activity, 18), Theme.dp(activity, 28));
        content.addView(Theme.label(activity, "Traffic defense / AI Sentinel"));
        content.addView(Theme.title(activity, "Watch the traffic, not just the files.", 26f));
        TextView copy = Theme.text(activity,
                "The scanner guards files on this device. AI Sentinel scores the requests that reach your web services: model probability, signature rules, and per-IP behaviour, with MITRE ATT&CK mapping.",
                12f, Theme.MUTED, false);
        copy.setPadding(0, Theme.dp(activity, 6), 0, Theme.dp(activity, 14));
        content.addView(copy);

        LinearLayout connect = Theme.card(activity);
        connect.setLayoutParams(Theme.matchWrap(activity));
        connect.addView(Theme.label(activity, "Sentinel endpoint"));
        urlField = new EditText(activity);
        urlField.setHint("https://host:8770");
        urlField.setText(Prefs.sentinelUrl(activity));
        urlField.setTextColor(Theme.TEXT);
        urlField.setHintTextColor(Theme.MUTED);
        urlField.setTextSize(12f);
        urlField.setSingleLine(true);
        urlField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        urlField.setBackground(Theme.round(activity, Theme.PANEL_2, 12, Theme.LINE, 1));
        urlField.setPadding(Theme.dp(activity, 12), Theme.dp(activity, 10),
                Theme.dp(activity, 12), Theme.dp(activity, 10));
        urlField.setLayoutParams(Theme.matchWrap(activity));
        connect.addView(urlField);

        LinearLayout buttons = new LinearLayout(activity);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setPadding(0, Theme.dp(activity, 8), 0, 0);
        buttons.addView(Theme.smallButton(activity, "Connect", Theme.ACID, new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Prefs.setSentinelUrl(activity, urlField.getText().toString().trim());
                refresh();
            }
        }), Theme.weighted(activity));
        buttons.addView(Theme.smallButton(activity, "Open dashboard", Theme.BLUE,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View view) {
                        openDashboard();
                    }
                }), Theme.weighted(activity));
        connect.addView(buttons);

        status = Theme.text(activity, "Not connected yet.", 10.5f, Theme.MUTED, false);
        status.setPadding(0, Theme.dp(activity, 8), 0, 0);
        connect.addView(status);
        content.addView(connect);

        statsRow = new LinearLayout(activity);
        statsRow.setOrientation(LinearLayout.HORIZONTAL);
        statsRow.setPadding(0, Theme.dp(activity, 10), 0, 0);
        content.addView(statsRow);

        LinearLayout attackers = Theme.card(activity);
        attackers.setLayoutParams(Theme.matchWrap(activity));
        attackers.addView(Theme.label(activity, "Top attackers"));
        attackersContainer = new LinearLayout(activity);
        attackersContainer.setOrientation(LinearLayout.VERTICAL);
        attackersContainer.setPadding(0, Theme.dp(activity, 8), 0, 0);
        attackers.addView(attackersContainer);
        content.addView(attackers);

        LinearLayout detections = Theme.card(activity);
        detections.setLayoutParams(Theme.matchWrap(activity));
        detections.addView(Theme.label(activity, "Latest detections"));
        detectionsContainer = new LinearLayout(activity);
        detectionsContainer.setOrientation(LinearLayout.VERTICAL);
        detectionsContainer.setPadding(0, Theme.dp(activity, 8), 0, 0);
        detections.addView(detectionsContainer);
        content.addView(detections);

        TextView note = Theme.text(activity,
                "Sentinel only sees what you expose to it. Point it at a trusted host, prefer HTTPS, and keep the port off the public internet.",
                10.5f, Theme.MUTED, false);
        note.setPadding(0, Theme.dp(activity, 14), 0, 0);
        content.addView(note);

        view = new ScrollView(activity);
        view.setFillViewport(true);
        view.addView(content);
    }

    public View view() {
        return view;
    }

    public void refresh() {
        String base = normalize(urlField.getText().toString());
        if (base.isEmpty()) {
            setStatus("Set the Sentinel URL first, for example https://192.168.1.10:8770.",
                    Theme.AMBER);
            return;
        }
        setStatus("Contacting " + base + " ...", Theme.MUTED);
        io.execute(() -> {
            try {
                JSONObject overview = getObject(base + "/api/overview");
                JSONArray detections = getArray(base + "/api/detections?limit=8");
                activity.runOnUiThread(() -> render(overview, detections));
            } catch (Exception error) {
                activity.runOnUiThread(() -> showError(error));
            }
        });
    }

    private void render(JSONObject overview, JSONArray detections) {
        JSONObject protection = overview.optJSONObject("protection");
        String state = protection == null ? "unknown" : protection.optString("status", "unknown");
        JSONObject model = overview.optJSONObject("model");
        double accuracy = model == null ? 0d : model.optDouble("holdout_accuracy", 0d);

        setStatus("Connected - " + state + " - model " + modelName(model), Theme.ACID);

        statsRow.removeAllViews();
        addTile(String.valueOf(overview.optInt("events_total")), "events", Theme.TEXT);
        addTile(String.valueOf(overview.optInt("threats_total")), "threats", Theme.DANGER);
        addTile(String.valueOf(overview.optInt("blocked_ips")), "blocked", Theme.AMBER);
        addTile(String.format(Locale.US, "%.0f%%", accuracy * 100d), "accuracy", Theme.EMERALD);

        attackersContainer.removeAllViews();
        JSONArray attackers = overview.optJSONArray("top_attackers");
        if (attackers == null || attackers.length() == 0) {
            attackersContainer.addView(empty("No attacker traffic recorded."));
        } else {
            for (int i = 0; i < Math.min(4, attackers.length()); i++) {
                JSONObject attacker = attackers.optJSONObject(i);
                if (attacker == null) {
                    continue;
                }
                String right = attacker.optInt("hits") + "x - " + attacker.optString("top_rule", "-");
                addRow(attackersContainer, attacker.optString("ip"), right,
                        verdictColor(riskVerdict(attacker.optDouble("max_risk", 0d))));
            }
        }

        detectionsContainer.removeAllViews();
        if (detections.length() == 0) {
            detectionsContainer.addView(empty("No detections above the alert threshold yet."));
        } else {
            for (int i = 0; i < detections.length(); i++) {
                JSONObject item = detections.optJSONObject(i);
                if (item == null) {
                    continue;
                }
                JSONObject event = item.optJSONObject("event");
                JSONArray rules = item.optJSONArray("rules");
                String rule = "-";
                if (rules != null && rules.length() > 0) {
                    JSONObject first = rules.optJSONObject(0);
                    rule = first == null ? "-" : first.optString("name", "-");
                }
                String verdict = item.optString("verdict", "info");
                String head = verdict.toUpperCase(Locale.US) + " "
                        + String.format(Locale.US, "%.2f", item.optDouble("risk", 0d));
                String ip = event == null ? "-" : event.optString("ip", "-");
                String path = event == null ? "-"
                        : event.optString("method", "") + " " + event.optString("path", "");
                addDetection(head, verdictColor(verdict), ip, path, rule);
            }
        }
    }

    private void addTile(String value, String label, int accent) {
        LinearLayout tile = Theme.statTile(activity, value, label, accent);
        LinearLayout.LayoutParams params = Theme.weighted(activity);
        tile.setLayoutParams(params);
        statsRow.addView(tile);
    }

    private void addRow(LinearLayout parent, String left, String right, int color) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, Theme.dp(activity, 6), 0, Theme.dp(activity, 6));

        TextView name = Theme.text(activity, left, 12f, Theme.TEXT, true);
        name.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(name);

        TextView meta = Theme.text(activity, right, 10.5f, color, false);
        meta.setGravity(Gravity.END);
        row.addView(meta);
        parent.addView(row);
    }

    private void addDetection(String head, int color, String ip, String path, String rule) {
        LinearLayout block = new LinearLayout(activity);
        block.setOrientation(LinearLayout.VERTICAL);
        block.setPadding(0, Theme.dp(activity, 8), 0, Theme.dp(activity, 8));

        LinearLayout top = new LinearLayout(activity);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView verdict = Theme.text(activity, head, 10.5f, color, true);
        verdict.setBackground(Theme.round(activity, Theme.PANEL_2, 9, Theme.LINE, 1));
        verdict.setPadding(Theme.dp(activity, 8), Theme.dp(activity, 4),
                Theme.dp(activity, 8), Theme.dp(activity, 4));
        top.addView(verdict);

        TextView address = Theme.text(activity, " " + ip, 11f, Theme.TEXT, false);
        address.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(address);
        block.addView(top);

        TextView request = Theme.text(activity, clip(path, 72), 11f, Theme.TEXT, false);
        request.setPadding(0, Theme.dp(activity, 5), 0, 0);
        block.addView(request);

        TextView ruleView = Theme.text(activity, rule, 10f, Theme.MUTED, false);
        ruleView.setPadding(0, Theme.dp(activity, 2), 0, 0);
        block.addView(ruleView);

        View divider = Theme.divider(activity);
        block.addView(divider);
        detectionsContainer.addView(block);
    }

    private TextView empty(String message) {
        TextView view = Theme.text(activity, message, 11f, Theme.MUTED, false);
        view.setPadding(0, Theme.dp(activity, 6), 0, Theme.dp(activity, 6));
        return view;
    }

    private void showError(Exception error) {
        String message = error.getMessage() == null ? error.toString() : error.getMessage();
        String hint = message.toLowerCase(Locale.US).contains("cleartext")
                ? "Android blocks plain HTTP. Use https://, or add the host to network_security_config.xml."
                : "Check the address, the port, and that Sentinel is running.";
        setStatus("Not reachable - " + hint, Theme.DANGER);
    }

    private void setStatus(String message, int color) {
        status.setText(message);
        status.setTextColor(color);
    }

    private void openDashboard() {
        String base = normalize(urlField.getText().toString());
        if (base.isEmpty()) {
            activity.toast("Set the Sentinel URL first");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(base));
        activity.startActivity(intent);
    }

    private JSONObject getObject(String url) throws Exception {
        return new JSONObject(fetch(url));
    }

    private JSONArray getArray(String url) throws Exception {
        return new JSONArray(fetch(url));
    }

    private String fetch(String address) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(address).openConnection();
        connection.setConnectTimeout(TIMEOUT_MS);
        connection.setReadTimeout(TIMEOUT_MS);
        connection.setRequestProperty("Accept", "application/json");
        try {
            int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("HTTP " + code + " from " + address);
            }
            try (InputStream stream = connection.getInputStream();
                 BufferedReader reader = new BufferedReader(
                         new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                StringBuilder builder = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    builder.append(line);
                }
                return builder.toString();
            }
        } finally {
            connection.disconnect();
        }
    }

    private static String normalize(String raw) {
        String value = raw == null ? "" : raw.trim();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        if (value.isEmpty()) {
            return "";
        }
        if (!value.startsWith("http://") && !value.startsWith("https://")) {
            value = "https://" + value;
        }
        return value;
    }

    private static String clip(String value, int limit) {
        if (value == null) {
            return "";
        }
        return value.length() <= limit ? value : value.substring(0, limit - 1) + "...";
    }

    private static String modelName(JSONObject model) {
        return model == null ? "-" : model.optString("version", "-");
    }

    private static String riskVerdict(double risk) {
        if (risk >= 0.9d) {
            return "critical";
        }
        if (risk >= 0.75d) {
            return "high";
        }
        if (risk >= 0.55d) {
            return "medium";
        }
        if (risk >= 0.35d) {
            return "low";
        }
        return "info";
    }

    private static int verdictColor(String verdict) {
        if ("critical".equals(verdict)) {
            return Theme.DANGER;
        }
        if ("high".equals(verdict)) {
            return 0xFFFF9F6B;
        }
        if ("medium".equals(verdict)) {
            return Theme.AMBER;
        }
        if ("low".equals(verdict)) {
            return Theme.BLUE;
        }
        return Theme.MUTED;
    }
}
