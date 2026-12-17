package io.github.antonocik.anav.ui;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.Locale;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.R;
import io.github.antonocik.anav.core.AppDatabase;
import io.github.antonocik.anav.core.DetectionResult;
import io.github.antonocik.anav.core.Prefs;
import io.github.antonocik.anav.core.QuarantineManager;
import io.github.antonocik.anav.core.ScanEngine;
import io.github.antonocik.anav.core.ScanListener;
import io.github.antonocik.anav.core.ScanSummary;
import io.github.antonocik.anav.core.ScanType;
import io.github.antonocik.anav.core.StorageUtils;

public final class ScanPage {

    private final MainActivity activity;
    private final AppDatabase database;
    private final ScanEngine engine;
    private final QuarantineManager quarantine;
    private final ScrollView view;
    private final TextView status;
    private final TextView subStatus;
    private final TextView currentPath;
    private final TextView summary;
    private final ProgressBar progress;
    private final LinearLayout results;
    private final TextView quickButton;
    private final TextView fullButton;
    private final TextView customButton;
    private final TextView startButton;
    private final TextView pauseButton;
    private final TextView stopButton;
    private ScanType selected = ScanType.QUICK;
    private boolean paused;
    private int resultCount;

    public ScanPage(MainActivity activity, AppDatabase database) {
        this.activity = activity;
        this.database = database;
        this.engine = new ScanEngine(activity, database);
        this.quarantine = new QuarantineManager(activity, database);
        Context context = activity;

        LinearLayout content = new LinearLayout(context);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(Theme.dp(context, 18), Theme.dp(context, 8),
                Theme.dp(context, 18), Theme.dp(context, 28));
        content.addView(Theme.label(context, "Scan engine / multi-threaded"));
        content.addView(Theme.title(context, "Sweep the device.", 28f));
        TextView copy = Theme.text(context,
                "Four worker threads hash files, audit APKs, inspect DEX payloads and check signatures. Pause or stop at any time.",
                12f, Theme.MUTED, false);
        copy.setPadding(0, Theme.dp(context, 6), 0, Theme.dp(context, 14));
        content.addView(copy);

        LinearLayout modes = new LinearLayout(context);
        modes.setOrientation(LinearLayout.HORIZONTAL);
        quickButton = modeButton(context, "Quick", ScanType.QUICK);
        fullButton = modeButton(context, "Full", ScanType.FULL);
        customButton = modeButton(context, "Custom", ScanType.CUSTOM);
        modes.addView(quickButton, Theme.weighted(context));
        modes.addView(fullButton, Theme.weighted(context));
        modes.addView(customButton, Theme.weighted(context));
        content.addView(modes);

        LinearLayout progressCard = Theme.card(context);
        progressCard.setLayoutParams(Theme.matchWrap(context));
        LinearLayout progressHead = new LinearLayout(context);
        progressHead.setOrientation(LinearLayout.HORIZONTAL);
        progressHead.setGravity(Gravity.CENTER_VERTICAL);
        status = Theme.title(context, "Ready", 16f);
        status.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        progressHead.addView(status);
        TextView signatureCount = Theme.text(context, database.signatureCount() + " sigs",
                10.5f, Theme.ACID, true);
        progressHead.addView(signatureCount);
        progressCard.addView(progressHead);
        subStatus = Theme.text(context, "Choose a scan mode", 11.5f, Theme.MUTED, false);
        subStatus.setPadding(0, Theme.dp(context, 3), 0, Theme.dp(context, 8));
        progressCard.addView(subStatus);

        progress = new ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        progress.setProgress(0);
        progress.setProgressTintList(ColorStateList.valueOf(Theme.ACID));
        progress.setProgressBackgroundTintList(ColorStateList.valueOf(Theme.LINE));
        progress.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                Theme.dp(context, 6)));
        progressCard.addView(progress);

        currentPath = Theme.text(context, "", 10f, Theme.MUTED, false);
        currentPath.setSingleLine(true);
        currentPath.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        currentPath.setPadding(0, Theme.dp(context, 6), 0, Theme.dp(context, 10));
        progressCard.addView(currentPath);

        LinearLayout controls = new LinearLayout(context);
        controls.setOrientation(LinearLayout.HORIZONTAL);
        startButton = Theme.button(context, "Start scan", true, view -> start(selected));
        startButton.setLayoutParams(Theme.weighted(context));
        controls.addView(startButton);
        pauseButton = Theme.button(context, "Pause", false, view -> togglePause());
        pauseButton.setLayoutParams(Theme.weighted(context));
        pauseButton.setVisibility(View.GONE);
        controls.addView(pauseButton);
        stopButton = Theme.button(context, "Stop", false, view -> stop());
        stopButton.setLayoutParams(Theme.weighted(context));
        stopButton.setVisibility(View.GONE);
        controls.addView(stopButton);
        progressCard.addView(controls);
        summary = Theme.text(context, "", 11f, Theme.MUTED, false);
        summary.setPadding(0, Theme.dp(context, 9), 0, 0);
        progressCard.addView(summary);
        content.addView(progressCard);
        updateMode();

        LinearLayout appCard = Theme.card(context);
        appCard.setLayoutParams(Theme.matchWrap(context));
        appCard.addView(Theme.label(context, "Installed applications"));
        appCard.addView(Theme.text(context, "Permission and persistence audit",
                16f, Theme.TEXT, true));
        appCard.addView(Theme.text(context,
                "Checks APK hashes, requested permissions, accessibility services, device-admin hooks, boot receivers and sideload status.",
                11.5f, Theme.MUTED, false));
        TextView appsButton = Theme.button(context, "Scan installed apps", false,
                view -> start(ScanType.APPS));
        appsButton.setPadding(0, Theme.dp(context, 10), 0, 0);
        appCard.addView(appsButton);
        content.addView(appCard);

        LinearLayout resultCard = Theme.card(context);
        resultCard.setLayoutParams(Theme.matchWrap(context));
        resultCard.addView(Theme.label(context, "Findings"));
        resultCard.addView(Theme.title(context, "Scan results", 16f));
        results = new LinearLayout(context);
        results.setOrientation(LinearLayout.VERTICAL);
        results.setPadding(0, Theme.dp(context, 8), 0, 0);
        resultCard.addView(results);
        content.addView(resultCard);

        view = new ScrollView(context);
        view.setBackgroundColor(Theme.INK);
        view.setFillViewport(true);
        view.addView(content);
        refresh();
    }

    private TextView modeButton(Context context, String label, ScanType type) {
        TextView button = Theme.button(context, label, false, view -> {
            selected = type;
            updateMode();
            if (type == ScanType.CUSTOM) {
                activity.pickFolder();
            }
        });
        return button;
    }

    private void updateMode() {
        styleMode(quickButton, selected == ScanType.QUICK);
        styleMode(fullButton, selected == ScanType.FULL);
        styleMode(customButton, selected == ScanType.CUSTOM);
        if (subStatus != null && !engine.isRunning()) {
            subStatus.setText(selected == ScanType.QUICK ? "Downloads, documents, media and installed apps"
                    : selected == ScanType.FULL ? "Full shared storage and every installed app"
                    : "Pick a folder through the system document picker");
        }
    }

    private void styleMode(TextView button, boolean active) {
        button.setTextColor(active ? Theme.INK : Theme.TEXT);
        button.setBackground(Theme.round(activity, active ? Theme.ACID : Theme.PANEL_2,
                14, active ? Theme.ACID : Theme.LINE, 1));
    }

    public View view() {
        return view;
    }

    public void refresh() {
        if (!engine.isRunning()) {
            if (summary.getText().length() == 0) {
                summary.setText(Prefs.lastScanTime(activity) == 0
                        ? "No scan has run yet on this device."
                        : "Last scan: " + Prefs.lastFiles(activity) + " files · "
                        + Prefs.lastApps(activity) + " apps · " + Prefs.lastThreats(activity) + " threats");
            }
        }
    }

    public void start(ScanType type) {
        if (engine.isRunning()) {
            activity.toast("A scan is already running");
            return;
        }
        if (type == ScanType.CUSTOM) {
            activity.pickFolder();
            return;
        }
        selected = type;
        updateMode();
        resultCount = 0;
        results.removeAllViews();
        paused = false;
        progress.setIndeterminate(true);
        progress.setProgress(0);
        status.setText("Discovering");
        subStatus.setText("Building the scan queue");
        currentPath.setText("");
        summary.setText("");
        startButton.setVisibility(View.GONE);
        pauseButton.setVisibility(View.VISIBLE);
        pauseButton.setText("Pause");
        stopButton.setVisibility(View.VISIBLE);

        engine.start(type, null, null, new ScanListener() {
            @Override
            public void onDiscovering(String message) {
                status.setText("Discovering");
                subStatus.setText(message);
            }

            @Override
            public void onScanStarted(int totalObjects) {
                progress.setIndeterminate(false);
                progress.setMax(Math.max(1, totalObjects));
                progress.setProgress(0);
                status.setText("Scanning");
                subStatus.setText(totalObjects + " objects queued · 4 workers");
            }

            @Override
            public void onProgress(int processed, int total, String currentPathValue) {
                progress.setIndeterminate(false);
                progress.setMax(Math.max(1, total));
                progress.setProgress(processed);
                status.setText(String.format(Locale.US, "Scanning %d/%d", processed, total));
                currentPath.setText(currentPathValue == null ? "" : currentPathValue);
            }

            @Override
            public void onThreat(DetectionResult result, String action) {
                addResult(result, action);
            }

            @Override
            public void onFinished(ScanSummary scanSummary) {
                progress.setIndeterminate(false);
                status.setText(scanSummary.cancelled ? "Stopped" : "Scan complete");
                subStatus.setText(scanSummary.files + " files · " + scanSummary.apps + " apps");
                summary.setText(scanSummary.threats + " findings · " + scanSummary.quarantined
                        + " quarantined · " + (scanSummary.elapsedMs / 1000) + "s");
                startButton.setVisibility(View.VISIBLE);
                pauseButton.setVisibility(View.GONE);
                stopButton.setVisibility(View.GONE);
                if (resultCount == 0) {
                    addCleanRow();
                }
                activity.refreshAfterScan();
            }

            @Override
            public void onError(String message) {
                status.setText("Scan error");
                subStatus.setText(message);
                startButton.setVisibility(View.VISIBLE);
                pauseButton.setVisibility(View.GONE);
                stopButton.setVisibility(View.GONE);
                activity.toast(message);
            }
        });
    }

    public void startCustom(Uri treeUri) {
        if (engine.isRunning()) {
            activity.toast("A scan is already running");
            return;
        }
        selected = ScanType.CUSTOM;
        updateMode();
        resultCount = 0;
        results.removeAllViews();
        paused = false;
        progress.setIndeterminate(true);
        progress.setProgress(0);
        status.setText("Discovering folder");
        subStatus.setText("Reading the document tree");
        currentPath.setText("");
        summary.setText("");
        startButton.setVisibility(View.GONE);
        pauseButton.setVisibility(View.VISIBLE);
        stopButton.setVisibility(View.VISIBLE);
        engine.start(ScanType.CUSTOM, null, treeUri, new ScanListener() {
            @Override
            public void onDiscovering(String message) {
                subStatus.setText(message);
            }

            @Override
            public void onScanStarted(int totalObjects) {
                progress.setIndeterminate(false);
                progress.setMax(Math.max(1, totalObjects));
                status.setText("Scanning");
                subStatus.setText(totalObjects + " documents queued");
            }

            @Override
            public void onProgress(int processed, int total, String currentPathValue) {
                progress.setIndeterminate(false);
                progress.setMax(Math.max(1, total));
                progress.setProgress(processed);
                status.setText(String.format(Locale.US, "Scanning %d/%d", processed, total));
                currentPath.setText(currentPathValue == null ? "" : currentPathValue);
            }

            @Override
            public void onThreat(DetectionResult result, String action) {
                addResult(result, action);
            }

            @Override
            public void onFinished(ScanSummary scanSummary) {
                progress.setIndeterminate(false);
                status.setText(scanSummary.cancelled ? "Stopped" : "Scan complete");
                subStatus.setText(scanSummary.files + " documents");
                summary.setText(scanSummary.threats + " findings · " + (scanSummary.elapsedMs / 1000) + "s");
                startButton.setVisibility(View.VISIBLE);
                pauseButton.setVisibility(View.GONE);
                stopButton.setVisibility(View.GONE);
                if (resultCount == 0) {
                    addCleanRow();
                }
                activity.refreshAfterScan();
            }

            @Override
            public void onError(String message) {
                status.setText("Scan error");
                subStatus.setText(message);
                startButton.setVisibility(View.VISIBLE);
                pauseButton.setVisibility(View.GONE);
                stopButton.setVisibility(View.GONE);
            }
        });
    }

    private void togglePause() {
        if (!engine.isRunning()) {
            return;
        }
        paused = !paused;
        if (paused) {
            engine.pause();
            pauseButton.setText("Resume");
            status.setText("Paused");
        } else {
            engine.resume();
            pauseButton.setText("Pause");
            status.setText("Scanning");
        }
    }

    private void stop() {
        if (!engine.isRunning()) {
            return;
        }
        engine.stop();
        status.setText("Stopping");
        subStatus.setText("Waiting for workers to stop");
    }

    private void addCleanRow() {
        TextView empty = Theme.text(activity, "No threats found in this scan.", 12f, Theme.EMERALD, false);
        empty.setPadding(0, Theme.dp(activity, 10), 0, Theme.dp(activity, 4));
        results.addView(empty);
    }

    private void addResult(DetectionResult result, String action) {
        if (resultCount >= 100) {
            return;
        }
        resultCount++;
        Context context = activity;
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(0, Theme.dp(context, 10), 0, Theme.dp(context, 10));

        LinearLayout top = new LinearLayout(context);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView severity = Theme.text(context, result.severity, 9f, severityColor(result.severity), true);
        severity.setPadding(Theme.dp(context, 7), Theme.dp(context, 3),
                Theme.dp(context, 7), Theme.dp(context, 3));
        severity.setBackground(Theme.round(context, 0x12FFFFFF, 8, Theme.LINE, 1));
        top.addView(severity);
        TextView name = Theme.text(context, result.displayName, 13f, Theme.TEXT, true);
        name.setPadding(Theme.dp(context, 8), 0, 0, 0);
        name.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(name);
        TextView actionLabel = Theme.text(context, action, 9f,
                "QUARANTINED".equals(action) ? Theme.EMERALD : Theme.AMBER, true);
        top.addView(actionLabel);
        row.addView(top);

        TextView detail = Theme.text(context, result.threatName + " · " + result.reason,
                10.5f, Theme.MUTED, false);
        detail.setPadding(0, Theme.dp(context, 3), 0, 0);
        row.addView(detail);
        TextView path = Theme.text(context, result.path, 9.5f, Theme.MUTED, false);
        path.setSingleLine(true);
        path.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        path.setPadding(0, Theme.dp(context, 2), 0, Theme.dp(context, 5));
        row.addView(path);

        LinearLayout actions = new LinearLayout(context);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        if (result.isQuarantinable()) {
            actions.addView(Theme.smallButton(context, "Quarantine", Theme.ACID, view ->
                    activity.runBackground(() -> {
                        String error = quarantine.quarantine(result.file, result);
                        activity.runOnUiThread(() -> {
                            activity.toast(error == null ? "File encrypted and quarantined" : error);
                            if (error == null) {
                                actionLabel.setText("QUARANTINED");
                                actionLabel.setTextColor(Theme.EMERALD);
                                activity.refreshAfterScan();
                            }
                        });
                    })));
        }
        if (result.installedApp && !result.packageName.isEmpty()) {
            actions.addView(Theme.smallButton(context, "Uninstall", Theme.DANGER, view -> {
                Intent intent = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + result.packageName));
                try {
                    activity.startActivity(intent);
                } catch (Exception exception) {
                    activity.toast("Uninstall dialog unavailable");
                }
            }));
        }
        if (result.hash.length() == 64) {
            actions.addView(Theme.smallButton(context, "Whitelist", Theme.MUTED, view -> {
                database.whitelist(result.hash, result.path);
                activity.toast("Hash added to whitelist");
            }));
        }
        if (actions.getChildCount() > 0) {
            row.addView(actions);
        }

        View divider = new View(context);
        divider.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                Theme.dp(context, 1)));
        divider.setBackgroundColor(Theme.LINE);
        results.addView(row);
        results.addView(divider);
    }

    private int severityColor(String severity) {
        if (DetectionResult.MALICIOUS.equals(severity) || DetectionResult.TEST.equals(severity)) {
            return Theme.DANGER;
        }
        if (DetectionResult.SUSPICIOUS.equals(severity)) {
            return Theme.AMBER;
        }
        return Theme.BLUE;
    }
}
