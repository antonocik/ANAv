package io.github.antonocik.anav.ui;

import android.content.Context;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.R;
import io.github.antonocik.anav.core.AppDatabase;
import io.github.antonocik.anav.core.Prefs;
import io.github.antonocik.anav.core.ScanType;
import io.github.antonocik.anav.core.StorageUtils;
import io.github.antonocik.anav.core.UpdateManager;

public final class DashboardPage {

    private final MainActivity activity;
    private final AppDatabase database;
    private final ScrollView view;
    private final LinearLayout content;
    private final TextView statusTitle;
    private final TextView statusCopy;
    private final TextView scoreValue;
    private final TextView filesValue;
    private final TextView appsValue;
    private final TextView threatsValue;
    private final TextView quarantineValue;
    private final TextView permissionTitle;
    private final TextView permissionCopy;
    private final TextView permissionAction;
    private final LinearLayout recentContainer;
    private final Switch realtimeSwitch;
    private final Switch autoSwitch;
    private final Switch cloudSwitch;
    private final Switch scheduleSwitch;

    public DashboardPage(MainActivity activity, AppDatabase database) {
        this.activity = activity;
        this.database = database;
        Context context = activity;

        content = new LinearLayout(context);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(Theme.dp(context, 18), Theme.dp(context, 8),
                Theme.dp(context, 18), Theme.dp(context, 28));

        content.addView(Theme.label(context, "Endpoint security / live posture"));

        TextView headline = Theme.title(context, "Your device,", 31f);
        headline.setPadding(0, Theme.dp(context, 8), 0, 0);
        content.addView(headline);
        TextView accent = Theme.title(context, "watched.", 31f);
        accent.setTextColor(Theme.ACID);
        accent.setPadding(0, 0, 0, Theme.dp(context, 12));
        content.addView(accent);

        LinearLayout statusCard = Theme.card(context);
        statusCard.setBackground(Theme.round(context, Theme.PANEL_2, 20, 0x665FFFC4, 1));
        LinearLayout statusTop = new LinearLayout(context);
        statusTop.setOrientation(LinearLayout.HORIZONTAL);
        statusTop.setGravity(Gravity.CENTER_VERTICAL);
        statusTop.addView(Theme.icon(context, R.drawable.ic_shield, Theme.EMERALD, 38));

        LinearLayout statusText = new LinearLayout(context);
        statusText.setOrientation(LinearLayout.VERTICAL);
        statusText.setPadding(Theme.dp(context, 14), 0, 0, 0);
        statusText.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusTitle = Theme.title(context, "CHECKING", 18f);
        statusText.addView(statusTitle);
        statusCopy = Theme.text(context, "Starting protection", 12f, Theme.MUTED, false);
        statusCopy.setPadding(0, Theme.dp(context, 3), 0, 0);
        statusText.addView(statusCopy);
        statusTop.addView(statusText);

        LinearLayout scoreBlock = new LinearLayout(context);
        scoreBlock.setOrientation(LinearLayout.VERTICAL);
        scoreBlock.setGravity(Gravity.END);
        scoreValue = Theme.title(context, "98", 30f);
        scoreValue.setTextColor(Theme.ACID);
        scoreValue.setGravity(Gravity.END);
        scoreBlock.addView(scoreValue);
        TextView scoreLabel = Theme.label(context, "posture");
        scoreLabel.setGravity(Gravity.END);
        scoreBlock.addView(scoreLabel);
        statusTop.addView(scoreBlock);
        statusCard.addView(statusTop);

        LinearLayout quickRow = new LinearLayout(context);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        quickRow.setPadding(0, Theme.dp(context, 15), 0, 0);
        TextView quick = Theme.button(context, "Run quick scan", true,
                view -> activity.startScan(ScanType.QUICK));
        quick.setLayoutParams(Theme.weighted(context));
        quickRow.addView(quick);
        TextView full = Theme.button(context, "Full scan", false,
                view -> activity.startScan(ScanType.FULL));
        full.setLayoutParams(Theme.weighted(context));
        quickRow.addView(full);
        statusCard.addView(quickRow);
        content.addView(statusCard);

        LinearLayout statsRow = new LinearLayout(context);
        statsRow.setOrientation(LinearLayout.HORIZONTAL);
        statsRow.setPadding(0, Theme.dp(context, 12), 0, 0);
        filesValue = Theme.text(context, "0", 22f, Theme.TEXT, true);
        appsValue = Theme.text(context, "0", 22f, Theme.TEXT, true);
        threatsValue = Theme.text(context, "0", 22f, Theme.DANGER, true);
        quarantineValue = Theme.text(context, "0", 22f, Theme.AMBER, true);
        statsRow.addView(tile(context, filesValue, "files scanned"));
        statsRow.addView(tile(context, appsValue, "apps scanned"));
        content.addView(statsRow);

        LinearLayout statsRow2 = new LinearLayout(context);
        statsRow2.setOrientation(LinearLayout.HORIZONTAL);
        statsRow2.setPadding(0, Theme.dp(context, 8), 0, 0);
        statsRow2.addView(tile(context, threatsValue, "threats found"));
        statsRow2.addView(tile(context, quarantineValue, "in quarantine"));
        content.addView(statsRow2);

        LinearLayout protection = Theme.card(context);
        LinearLayout.LayoutParams protectionParams = Theme.matchWrap(context);
        protection.setLayoutParams(protectionParams);
        protection.addView(Theme.label(context, "Protection layers"));
        protection.addView(Theme.text(context, "On-device controls", 18f, Theme.TEXT, true));
        protection.addView(Theme.text(context,
                "Android restricts background access. An AV scans what the OS exposes, audits installed apps, and watches shared folders.",
                11.5f, Theme.MUTED, false));

        realtimeSwitch = new Switch(context);
        autoSwitch = new Switch(context);
        cloudSwitch = new Switch(context);
        scheduleSwitch = new Switch(context);
        protection.addView(switchRow(context, "Real-time guard",
                "Foreground service · file observer · app installs", realtimeSwitch,
                (button, checked) -> activity.setRealtime(checked)));
        protection.addView(Theme.divider(context));
        protection.addView(switchRow(context, "Auto-quarantine",
                "Encrypt malicious files with AES-GCM", autoSwitch,
                (button, checked) -> {
                    Prefs.setAutoQuarantine(context, checked);
                    activity.toast(checked ? "Auto-quarantine enabled" : "Auto-quarantine disabled");
                }));
        protection.addView(Theme.divider(context));
        protection.addView(switchRow(context, "VirusTotal lookup",
                "Hash-only cloud check · API key in Settings", cloudSwitch,
                (button, checked) -> {
                    if (checked && Prefs.vtKey(context).isEmpty()) {
                        button.setChecked(false);
                        activity.toast("Add a VirusTotal API key in Settings first");
                        return;
                    }
                    Prefs.setCloudLookup(context, checked);
                }));
        protection.addView(Theme.divider(context));
        protection.addView(switchRow(context, "Scheduled scan",
                "Daily or weekly at 03:00 · AlarmManager", scheduleSwitch,
                (button, checked) -> {
                    Prefs.setSchedule(context, checked ? "daily" : "off");
                    io.github.antonocik.anav.core.ScheduleManager.apply(context);
                    activity.toast(checked ? "Daily quick scan scheduled" : "Schedule disabled");
                }));
        content.addView(protection);

        LinearLayout permission = Theme.card(context);
        permission.setLayoutParams(Theme.matchWrap(context));
        permissionTitle = Theme.title(context, "Storage access", 16f);
        permission.addView(permissionTitle);
        permissionCopy = Theme.text(context, "Checking permission", 11.5f, Theme.MUTED, false);
        permissionCopy.setPadding(0, Theme.dp(context, 4), 0, Theme.dp(context, 10));
        permission.addView(permissionCopy);
        permissionAction = Theme.button(context, "Manage access", false,
                view -> activity.requestAllFiles());
        permission.addView(permissionAction);
        content.addView(permission);

        LinearLayout recentCard = Theme.card(context);
        recentCard.setLayoutParams(Theme.matchWrap(context));
        LinearLayout recentHead = new LinearLayout(context);
        recentHead.setOrientation(LinearLayout.HORIZONTAL);
        recentHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView recentTitle = Theme.title(context, "Recent detections", 16f);
        recentTitle.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        recentHead.addView(recentTitle);
        TextView all = Theme.smallButton(context, "View all", Theme.ACID,
                view -> activity.selectTab(2));
        recentHead.addView(all);
        recentCard.addView(recentHead);
        recentContainer = new LinearLayout(context);
        recentContainer.setOrientation(LinearLayout.VERTICAL);
        recentContainer.setPadding(0, Theme.dp(context, 8), 0, 0);
        recentCard.addView(recentContainer);
        content.addView(recentCard);

        LinearLayout limits = Theme.card(context);
        limits.setLayoutParams(Theme.matchWrap(context));
        limits.addView(Theme.label(context, "Platform limits"));
        limits.addView(Theme.text(context,
                "A non-root Android app cannot read every app's private data, kill arbitrary processes, inspect other apps' sockets, or change the hosts file. An AV is transparent about that boundary.",
                11.5f, Theme.MUTED, false));
        content.addView(limits);

        view = new ScrollView(context);
        view.setBackgroundColor(Theme.INK);
        view.setFillViewport(true);
        view.addView(content);
    }

    private LinearLayout tile(Context context, TextView value, String label) {
        LinearLayout tile = new LinearLayout(context);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setPadding(Theme.dp(context, 14), Theme.dp(context, 13),
                Theme.dp(context, 14), Theme.dp(context, 13));
        tile.setBackground(Theme.round(context, Theme.PANEL_2, 15, Theme.LINE, 1));
        tile.setLayoutParams(Theme.weighted(context));
        tile.addView(value);
        TextView name = Theme.label(context, label);
        name.setPadding(0, Theme.dp(context, 3), 0, 0);
        tile.addView(name);
        return tile;
    }

    private LinearLayout switchRow(Context context, String title, String subtitle,
                                   Switch toggle, CompoundButton.OnCheckedChangeListener listener) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, Theme.dp(context, 9), 0, Theme.dp(context, 9));
        LinearLayout copy = new LinearLayout(context);
        copy.setOrientation(LinearLayout.VERTICAL);
        copy.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        copy.addView(Theme.text(context, title, 14f, Theme.TEXT, true));
        TextView detail = Theme.text(context, subtitle, 11f, Theme.MUTED, false);
        detail.setPadding(0, Theme.dp(context, 3), 0, 0);
        copy.addView(detail);
        row.addView(copy);
        toggle.setOnCheckedChangeListener(listener);
        row.addView(toggle);
        return row;
    }

    public View view() {
        return view;
    }

    public void refresh() {
        Context context = activity;
        boolean allFiles = StorageUtils.hasAllFilesAccess(context);
        boolean realtime = Prefs.realtime(context);
        int detections = database.detectionCount();
        int quarantine = database.quarantineCount();

        if (realtime && allFiles) {
            statusTitle.setText("PROTECTED");
            statusTitle.setTextColor(Theme.ACID);
            statusCopy.setText("Real-time guard active · full storage access");
            scoreValue.setText(String.valueOf(Math.max(82, 100 - Math.min(18, detections / 8))));
        } else if (realtime) {
            statusTitle.setText("LIMITED");
            statusTitle.setTextColor(Theme.AMBER);
            statusCopy.setText("Guard active · shared storage access not granted");
            scoreValue.setText("64");
        } else {
            statusTitle.setText("PROTECTION OFF");
            statusTitle.setTextColor(Theme.DANGER);
            statusCopy.setText("Real-time guard is stopped");
            scoreValue.setText("28");
        }

        filesValue.setText(String.valueOf(Prefs.lastFiles(context)));
        appsValue.setText(String.valueOf(Prefs.lastApps(context)));
        threatsValue.setText(String.valueOf(detections));
        quarantineValue.setText(String.valueOf(quarantine));

        setChecked(realtimeSwitch, realtime);
        setChecked(autoSwitch, Prefs.autoQuarantine(context));
        setChecked(cloudSwitch, Prefs.cloudLookup(context));
        setChecked(scheduleSwitch, !"off".equals(Prefs.schedule(context)));

        if (allFiles) {
            permissionTitle.setText("All-files access granted");
            permissionTitle.setTextColor(Theme.EMERALD);
            permissionCopy.setText("Full shared-storage scans are available. Android/data of other apps remains private.");
            permissionAction.setText("Review access");
        } else {
            permissionTitle.setText("Storage access is limited");
            permissionTitle.setTextColor(Theme.AMBER);
            permissionCopy.setText("Grant all-files access to scan Downloads, Documents and removable storage.");
            permissionAction.setText("Grant access");
        }

        recentContainer.removeAllViews();
        List<AppDatabase.DetectionRecord> records = database.recentDetections(4);
        if (records.isEmpty()) {
            TextView empty = Theme.text(context, "No detections yet. Run a quick scan.", 12f, Theme.MUTED, false);
            empty.setPadding(0, Theme.dp(context, 8), 0, Theme.dp(context, 4));
            recentContainer.addView(empty);
        } else {
            for (AppDatabase.DetectionRecord record : records) {
                LinearLayout row = new LinearLayout(context);
                row.setOrientation(LinearLayout.VERTICAL);
                row.setPadding(0, Theme.dp(context, 8), 0, Theme.dp(context, 8));
                LinearLayout top = new LinearLayout(context);
                top.setOrientation(LinearLayout.HORIZONTAL);
                TextView name = Theme.text(context, record.displayName, 13f, Theme.TEXT, true);
                name.setLayoutParams(new LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                top.addView(name);
                TextView severity = Theme.text(context, record.severity, 9.5f,
                        severityColor(record.severity), true);
                top.addView(severity);
                row.addView(top);
                TextView reason = Theme.text(context, record.threatName + " · " + record.action,
                        10.5f, Theme.MUTED, false);
                reason.setPadding(0, Theme.dp(context, 2), 0, 0);
                row.addView(reason);
                recentContainer.addView(row);
            }
        }
    }

    private void setChecked(Switch toggle, boolean checked) {
        toggle.setOnCheckedChangeListener(null);
        toggle.setChecked(checked);
        if (toggle == realtimeSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> activity.setRealtime(value));
        } else if (toggle == autoSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> {
                Prefs.setAutoQuarantine(activity, value);
                activity.toast(value ? "Auto-quarantine enabled" : "Auto-quarantine disabled");
            });
        } else if (toggle == cloudSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> {
                if (value && Prefs.vtKey(activity).isEmpty()) {
                    button.setChecked(false);
                    activity.toast("Add a VirusTotal API key in Settings first");
                    return;
                }
                Prefs.setCloudLookup(activity, value);
            });
        } else if (toggle == scheduleSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> {
                Prefs.setSchedule(activity, value ? "daily" : "off");
                io.github.antonocik.anav.core.ScheduleManager.apply(activity);
                activity.toast(value ? "Daily quick scan scheduled" : "Schedule disabled");
            });
        }
    }

    private int severityColor(String severity) {
        if ("MALICIOUS".equals(severity) || "TEST".equals(severity)) {
            return Theme.DANGER;
        }
        if ("SUSPICIOUS".equals(severity)) {
            return Theme.AMBER;
        }
        return Theme.MUTED;
    }
}
