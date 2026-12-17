package io.github.antonocik.anav.ui;

import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.core.AppAuditor;
import io.github.antonocik.anav.core.AppDatabase;
import io.github.antonocik.anav.core.AppRisk;
import io.github.antonocik.anav.core.QuarantineEntry;
import io.github.antonocik.anav.core.QuarantineManager;
import io.github.antonocik.anav.core.StorageUtils;

public final class ThreatsPage {

    private final MainActivity activity;
    private final AppDatabase database;
    private final QuarantineManager quarantine;
    private final ScrollView view;
    private final LinearLayout quarantineContainer;
    private final LinearLayout detectionsContainer;
    private final LinearLayout auditContainer;
    private final TextView quarantineCount;
    private final TextView detectionCount;
    private final TextView auditStatus;

    public ThreatsPage(MainActivity activity, AppDatabase database) {
        this.activity = activity;
        this.database = database;
        this.quarantine = new QuarantineManager(activity, database);
        Context context = activity;

        LinearLayout content = new LinearLayout(context);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(Theme.dp(context, 18), Theme.dp(context, 8),
                Theme.dp(context, 18), Theme.dp(context, 28));
        content.addView(Theme.label(context, "Recovery / detections / audit"));
        content.addView(Theme.title(context, "Nothing gets a free pass.", 27f));
        TextView copy = Theme.text(context,
                "Quarantine is encrypted with an Android Keystore key. Detection history and the permission audit show what the scanner can actually observe.",
                12f, Theme.MUTED, false);
        copy.setPadding(0, Theme.dp(context, 6), 0, Theme.dp(context, 14));
        content.addView(copy);

        LinearLayout vault = Theme.card(context);
        vault.setLayoutParams(Theme.matchWrap(context));
        LinearLayout vaultHead = new LinearLayout(context);
        vaultHead.setOrientation(LinearLayout.HORIZONTAL);
        vaultHead.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout vaultCopy = new LinearLayout(context);
        vaultCopy.setOrientation(LinearLayout.VERTICAL);
        vaultCopy.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        vaultCopy.addView(Theme.label(context, "Encrypted vault"));
        vaultCopy.addView(Theme.title(context, "Quarantine", 18f));
        vaultHead.addView(vaultCopy);
        quarantineCount = Theme.text(context, "0", 26f, Theme.ACID, true);
        vaultHead.addView(quarantineCount);
        vault.addView(vaultHead);
        quarantineContainer = new LinearLayout(context);
        quarantineContainer.setOrientation(LinearLayout.VERTICAL);
        quarantineContainer.setPadding(0, Theme.dp(context, 8), 0, 0);
        vault.addView(quarantineContainer);
        content.addView(vault);

        LinearLayout history = Theme.card(context);
        history.setLayoutParams(Theme.matchWrap(context));
        LinearLayout historyHead = new LinearLayout(context);
        historyHead.setOrientation(LinearLayout.HORIZONTAL);
        historyHead.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout historyCopy = new LinearLayout(context);
        historyCopy.setOrientation(LinearLayout.VERTICAL);
        historyCopy.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        historyCopy.addView(Theme.label(context, "Signal / history"));
        historyCopy.addView(Theme.title(context, "Detection log", 18f));
        historyHead.addView(historyCopy);
        detectionCount = Theme.text(context, "0", 26f, Theme.AMBER, true);
        historyHead.addView(detectionCount);
        history.addView(historyHead);
        TextView clear = Theme.smallButton(context, "Clear history", Theme.MUTED, view -> confirmClear());
        clear.setPadding(0, Theme.dp(context, 8), 0, 0);
        history.addView(clear);
        detectionsContainer = new LinearLayout(context);
        detectionsContainer.setOrientation(LinearLayout.VERTICAL);
        detectionsContainer.setPadding(0, Theme.dp(context, 6), 0, 0);
        history.addView(detectionsContainer);
        content.addView(history);

        LinearLayout audit = Theme.card(context);
        audit.setLayoutParams(Theme.matchWrap(context));
        audit.addView(Theme.label(context, "Privacy / persistence"));
        audit.addView(Theme.title(context, "App permission audit", 18f));
        audit.addView(Theme.text(context,
                "Flags SMS + internet combinations, accessibility services, device administrators, overlay permissions, install-package rights, boot receivers, sideloaded APKs and camera/microphone access.",
                11.5f, Theme.MUTED, false));
        TextView auditButton = Theme.button(context, "Run app audit", false, view -> runAudit());
        auditButton.setPadding(0, Theme.dp(context, 10), 0, 0);
        audit.addView(auditButton);
        auditStatus = Theme.text(context, "", 10.5f, Theme.MUTED, false);
        auditStatus.setPadding(0, Theme.dp(context, 8), 0, 0);
        audit.addView(auditStatus);
        auditContainer = new LinearLayout(context);
        auditContainer.setOrientation(LinearLayout.VERTICAL);
        auditContainer.setPadding(0, Theme.dp(context, 4), 0, 0);
        audit.addView(auditContainer);
        content.addView(audit);

        LinearLayout limits = Theme.card(context);
        limits.setLayoutParams(Theme.matchWrap(context));
        limits.addView(Theme.label(context, "What Android allows"));
        limits.addView(Theme.text(context,
                "Webcam/microphone indicators are OS-owned. This app audits grants; it cannot read another app's live camera stream. Network sockets of other apps require a VPN service or root, so this build does not claim a firewall it cannot enforce.",
                11.5f, Theme.MUTED, false));
        content.addView(limits);

        view = new ScrollView(context);
        view.setBackgroundColor(Theme.INK);
        view.setFillViewport(true);
        view.addView(content);
        refresh();
    }

    public View view() {
        return view;
    }

    public void refresh() {
        quarantineCount.setText(String.valueOf(database.quarantineCount()));
        detectionCount.setText(String.valueOf(database.detectionCount()));
        renderQuarantine();
        renderDetections();
    }

    private void renderQuarantine() {
        quarantineContainer.removeAllViews();
        List<QuarantineEntry> entries = database.quarantineEntries();
        if (entries.isEmpty()) {
            TextView empty = Theme.text(activity, "Vault is empty.", 12f, Theme.MUTED, false);
            empty.setPadding(0, Theme.dp(activity, 8), 0, Theme.dp(activity, 4));
            quarantineContainer.addView(empty);
            return;
        }
        for (QuarantineEntry entry : entries) {
            LinearLayout row = new LinearLayout(activity);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, Theme.dp(activity, 9), 0, Theme.dp(activity, 9));
            LinearLayout top = new LinearLayout(activity);
            top.setOrientation(LinearLayout.HORIZONTAL);
            TextView name = Theme.text(activity, entry.displayName, 13f, Theme.TEXT, true);
            name.setLayoutParams(new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            top.addView(name);
            TextView size = Theme.text(activity, StorageUtils.humanBytes(entry.size), 10f, Theme.MUTED, false);
            top.addView(size);
            row.addView(top);
            TextView detail = Theme.text(activity, entry.threatName + " · " + entry.severity
                    + " · " + formatDate(entry.created), 10.5f, Theme.MUTED, false);
            detail.setPadding(0, Theme.dp(activity, 3), 0, Theme.dp(activity, 5));
            row.addView(detail);

            LinearLayout actions = new LinearLayout(activity);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.addView(Theme.smallButton(activity, "Restore", Theme.ACID, view -> {
                String message = quarantine.restore(entry);
                activity.toast(message);
                refresh();
            }));
            View gap = new View(activity);
            gap.setLayoutParams(new LinearLayout.LayoutParams(Theme.dp(activity, 8), 1));
            actions.addView(gap);
            actions.addView(Theme.smallButton(activity, "Delete", Theme.DANGER, view ->
                    new AlertDialog.Builder(activity)
                            .setTitle("Delete permanently?")
                            .setMessage(entry.displayName + " cannot be recovered after this.")
                            .setPositiveButton("Delete", (dialog, which) -> {
                                activity.toast(quarantine.delete(entry));
                                refresh();
                            })
                            .setNegativeButton("Cancel", null)
                            .show()));
            row.addView(actions);
            quarantineContainer.addView(row);
        }
    }

    private void renderDetections() {
        detectionsContainer.removeAllViews();
        List<AppDatabase.DetectionRecord> records = database.recentDetections(30);
        if (records.isEmpty()) {
            TextView empty = Theme.text(activity, "No detections recorded.", 12f, Theme.MUTED, false);
            empty.setPadding(0, Theme.dp(activity, 8), 0, Theme.dp(activity, 4));
            detectionsContainer.addView(empty);
            return;
        }
        for (AppDatabase.DetectionRecord record : records) {
            LinearLayout row = new LinearLayout(activity);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, Theme.dp(activity, 7), 0, Theme.dp(activity, 7));
            LinearLayout top = new LinearLayout(activity);
            top.setOrientation(LinearLayout.HORIZONTAL);
            TextView name = Theme.text(activity, record.displayName, 12.5f, Theme.TEXT, true);
            name.setLayoutParams(new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            top.addView(name);
            TextView severity = Theme.text(activity, record.severity, 9f,
                    severityColor(record.severity), true);
            top.addView(severity);
            row.addView(top);
            TextView detail = Theme.text(activity, record.threatName + " · " + record.action
                    + " · " + formatDate(record.created), 10f, Theme.MUTED, false);
            detail.setPadding(0, Theme.dp(activity, 2), 0, 0);
            row.addView(detail);
            detectionsContainer.addView(row);
        }
    }

    private void runAudit() {
        auditStatus.setText("Auditing installed applications…");
        auditContainer.removeAllViews();
        activity.runBackground(() -> {
            List<AppRisk> risks = AppAuditor.risky(activity, 35);
            activity.runOnUiThread(() -> {
                auditStatus.setText(risks.isEmpty() ? "No high-risk app permission combinations found."
                        : risks.size() + " apps need review");
                auditContainer.removeAllViews();
                int shown = 0;
                for (AppRisk risk : risks) {
                    if (shown >= 30) {
                        break;
                    }
                    shown++;
                    LinearLayout row = new LinearLayout(activity);
                    row.setOrientation(LinearLayout.VERTICAL);
                    row.setPadding(0, Theme.dp(activity, 9), 0, Theme.dp(activity, 9));
                    LinearLayout top = new LinearLayout(activity);
                    top.setOrientation(LinearLayout.HORIZONTAL);
                    top.setGravity(Gravity.CENTER_VERTICAL);
                    TextView label = Theme.text(activity, risk.label, 13f, Theme.TEXT, true);
                    label.setLayoutParams(new LinearLayout.LayoutParams(0,
                            ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                    top.addView(label);
                    TextView score = Theme.text(activity, risk.level + " " + risk.score,
                            9.5f, "HIGH".equals(risk.level) ? Theme.DANGER
                                    : "MEDIUM".equals(risk.level) ? Theme.AMBER : Theme.BLUE, true);
                    top.addView(score);
                    row.addView(top);
                    TextView pkg = Theme.text(activity, risk.packageName
                            + (risk.system ? " · system" : ""), 10f, Theme.MUTED, false);
                    pkg.setPadding(0, Theme.dp(activity, 2), 0, 0);
                    row.addView(pkg);
                    TextView reasons = Theme.text(activity, risk.reasonText(), 10.5f, Theme.MUTED, false);
                    reasons.setPadding(0, Theme.dp(activity, 3), 0, Theme.dp(activity, 4));
                    row.addView(reasons);
                    row.addView(Theme.smallButton(activity, "App info", Theme.ACID, view -> {
                        try {
                            activity.startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.parse("package:" + risk.packageName)));
                        } catch (Exception exception) {
                            activity.toast("App info is unavailable");
                        }
                    }));
                    auditContainer.addView(row);
                }
            });
        });
    }

    private void confirmClear() {
        new AlertDialog.Builder(activity)
                .setTitle("Clear detection history?")
                .setMessage("Quarantine files and app audit results are not removed.")
                .setPositiveButton("Clear", (dialog, which) -> {
                    database.clearDetections();
                    refresh();
                    activity.toast("Detection history cleared");
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private String formatDate(long timestamp) {
        return new SimpleDateFormat("dd MMM · HH:mm", Locale.US).format(new Date(timestamp));
    }

    private int severityColor(String severity) {
        if ("MALICIOUS".equals(severity) || "TEST".equals(severity)) {
            return Theme.DANGER;
        }
        if ("SUSPICIOUS".equals(severity)) {
            return Theme.AMBER;
        }
        return Theme.BLUE;
    }
}
