package io.github.antonocik.anav.ui;

import android.Manifest;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.core.AppDatabase;
import io.github.antonocik.anav.core.Cleaner;
import io.github.antonocik.anav.core.Prefs;
import io.github.antonocik.anav.core.ScheduleManager;
import io.github.antonocik.anav.core.Shredder;
import io.github.antonocik.anav.core.StorageUtils;
import io.github.antonocik.anav.core.UpdateManager;

public final class SettingsPage {

    private final MainActivity activity;
    private final AppDatabase database;
    private final ScrollView view;
    private final Switch realtimeSwitch;
    private final Switch autoSwitch;
    private final Switch cloudSwitch;
    private final TextView scheduleValue;
    private final TextView signatureValue;
    private final TextView updateStatus;
    private final TextView accessValue;
    private final TextView notificationValue;
    private final TextView batteryValue;
    private final EditText keyField;
    private final EditText urlField;

    public SettingsPage(MainActivity activity, AppDatabase database) {
        this.activity = activity;
        this.database = database;
        Context context = activity;

        LinearLayout content = new LinearLayout(context);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(Theme.dp(context, 18), Theme.dp(context, 8),
                Theme.dp(context, 18), Theme.dp(context, 28));
        content.addView(Theme.label(context, "Control / intelligence / tools"));
        content.addView(Theme.title(context, "Tune the perimeter.", 27f));
        TextView copy = Theme.text(context,
                "Every toggle maps to a real Android capability. Unsupported platform features are documented instead of faked.",
                12f, Theme.MUTED, false);
        copy.setPadding(0, Theme.dp(context, 6), 0, Theme.dp(context, 14));
        content.addView(copy);

        LinearLayout control = Theme.card(context);
        control.setLayoutParams(Theme.matchWrap(context));
        control.addView(Theme.label(context, "Protection"));
        control.addView(Theme.title(context, "Runtime controls", 17f));
        realtimeSwitch = new Switch(context);
        autoSwitch = new Switch(context);
        cloudSwitch = new Switch(context);
        control.addView(switchRow(context, "Real-time guard",
                "Foreground service · FileObserver · package installs", realtimeSwitch,
                (button, checked) -> activity.setRealtime(checked)));
        control.addView(Theme.divider(context));
        control.addView(switchRow(context, "Auto-quarantine",
                "Encrypt confirmed malicious files with AES-GCM", autoSwitch,
                (button, checked) -> Prefs.setAutoQuarantine(context, checked)));
        control.addView(Theme.divider(context));
        control.addView(switchRow(context, "VirusTotal cloud lookup",
                "Only SHA-256 hashes are sent, never file content", cloudSwitch,
                (button, checked) -> {
                    if (checked && Prefs.vtKey(context).isEmpty()) {
                        button.setChecked(false);
                        activity.toast("Add an API key below first");
                        return;
                    }
                    Prefs.setCloudLookup(context, checked);
                }));
        content.addView(control);

        LinearLayout schedule = Theme.card(context);
        schedule.setLayoutParams(Theme.matchWrap(context));
        schedule.addView(Theme.label(context, "Scheduler"));
        LinearLayout scheduleHead = new LinearLayout(context);
        scheduleHead.setOrientation(LinearLayout.HORIZONTAL);
        scheduleHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView scheduleTitle = Theme.title(context, "Automatic scan", 17f);
        scheduleTitle.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        scheduleHead.addView(scheduleTitle);
        scheduleValue = Theme.text(context, "", 11f, Theme.ACID, true);
        scheduleHead.addView(scheduleValue);
        schedule.addView(scheduleHead);
        schedule.addView(Theme.text(context,
                "Inexact AlarmManager schedule at 03:00. Android may shift the exact minute to preserve battery.",
                11f, Theme.MUTED, false));
        LinearLayout scheduleButtons = new LinearLayout(context);
        scheduleButtons.setOrientation(LinearLayout.HORIZONTAL);
        scheduleButtons.setPadding(0, Theme.dp(context, 8), 0, 0);
        scheduleButtons.addView(Theme.smallButton(context, "Off", Theme.MUTED,
                view -> setSchedule("off")), Theme.weighted(context));
        scheduleButtons.addView(Theme.smallButton(context, "Daily", Theme.ACID,
                view -> setSchedule("daily")), Theme.weighted(context));
        scheduleButtons.addView(Theme.smallButton(context, "Weekly", Theme.BLUE,
                view -> setSchedule("weekly")), Theme.weighted(context));
        schedule.addView(scheduleButtons);
        content.addView(schedule);

        LinearLayout cloud = Theme.card(context);
        cloud.setLayoutParams(Theme.matchWrap(context));
        cloud.addView(Theme.label(context, "Cloud threat intelligence"));
        cloud.addView(Theme.title(context, "VirusTotal API v3", 17f));
        cloud.addView(Theme.text(context,
                "Free public keys allow four lookups per minute. Results are cached locally for seven days. A missing hash is cached for one day.",
                11f, Theme.MUTED, false));
        keyField = new EditText(context);
        keyField.setHint("Paste x-apikey");
        keyField.setTextColor(Theme.TEXT);
        keyField.setHintTextColor(Theme.MUTED);
        keyField.setTextSize(12f);
        keyField.setSingleLine(true);
        keyField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        keyField.setBackground(Theme.round(context, Theme.PANEL_2, 12, Theme.LINE, 1));
        keyField.setPadding(Theme.dp(context, 12), Theme.dp(context, 10),
                Theme.dp(context, 12), Theme.dp(context, 10));
        keyField.setLayoutParams(Theme.matchWrap(context));
        cloud.addView(keyField);
        TextView saveKey = Theme.button(context, "Save API key", false, view -> {
            Prefs.setVtKey(context, keyField.getText().toString());
            activity.toast(Prefs.vtKey(context).isEmpty() ? "API key cleared" : "API key saved locally");
            if (Prefs.vtKey(context).isEmpty()) {
                Prefs.setCloudLookup(context, false);
                cloudSwitch.setChecked(false);
            }
            refresh();
        });
        saveKey.setLayoutParams(Theme.matchWrap(context));
        cloud.addView(saveKey);
        content.addView(cloud);

        LinearLayout signatures = Theme.card(context);
        signatures.setLayoutParams(Theme.matchWrap(context));
        signatures.addView(Theme.label(context, "Signature database"));
        LinearLayout signatureHead = new LinearLayout(context);
        signatureHead.setOrientation(LinearLayout.HORIZONTAL);
        signatureHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView signatureTitle = Theme.title(context, "Definitions", 17f);
        signatureTitle.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        signatureHead.addView(signatureTitle);
        signatureValue = Theme.text(context, "", 11f, Theme.ACID, true);
        signatureHead.addView(signatureValue);
        signatures.addView(signatureHead);
        signatures.addView(Theme.text(context,
                "Import JSON, or a ClamAV .hdb/.mdb/.hsb hash database. Pattern-only .ndb/.ldb files need the ClamAV engine and are not claimed here.",
                11f, Theme.MUTED, false));
        urlField = new EditText(context);
        urlField.setHint("https://…/signatures.json");
        urlField.setTextColor(Theme.TEXT);
        urlField.setHintTextColor(Theme.MUTED);
        urlField.setTextSize(11.5f);
        urlField.setSingleLine(true);
        urlField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        urlField.setBackground(Theme.round(context, Theme.PANEL_2, 12, Theme.LINE, 1));
        urlField.setPadding(Theme.dp(context, 12), Theme.dp(context, 10),
                Theme.dp(context, 12), Theme.dp(context, 10));
        urlField.setLayoutParams(Theme.matchWrap(context));
        signatures.addView(urlField);
        LinearLayout signatureButtons = new LinearLayout(context);
        signatureButtons.setOrientation(LinearLayout.HORIZONTAL);
        signatureButtons.setPadding(0, Theme.dp(context, 8), 0, 0);
        signatureButtons.addView(Theme.smallButton(context, "Update now", Theme.ACID,
                view -> updateSignatures()), Theme.weighted(context));
        signatureButtons.addView(Theme.smallButton(context, "Import JSON / ClamAV", Theme.BLUE,
                view -> activity.pickSignatureFile()), Theme.weighted(context));
        signatures.addView(signatureButtons);
        updateStatus = Theme.text(context, "", 10.5f, Theme.MUTED, false);
        updateStatus.setPadding(0, Theme.dp(context, 8), 0, 0);
        signatures.addView(updateStatus);
        content.addView(signatures);

        LinearLayout access = Theme.card(context);
        access.setLayoutParams(Theme.matchWrap(context));
        access.addView(Theme.label(context, "Android permissions"));
        access.addView(Theme.title(context, "What the OS grants", 17f));
        accessValue = Theme.text(context, "", 11.5f, Theme.MUTED, false);
        accessValue.setPadding(0, Theme.dp(context, 5), 0, Theme.dp(context, 7));
        access.addView(accessValue);
        TextView grant = Theme.smallButton(context, "All-files access", Theme.ACID,
                view -> activity.requestAllFiles());
        access.addView(grant);
        notificationValue = Theme.text(context, "", 11.5f, Theme.MUTED, false);
        notificationValue.setPadding(0, Theme.dp(context, 10), 0, Theme.dp(context, 7));
        access.addView(notificationValue);
        TextView notifications = Theme.smallButton(context, "Notification permission", Theme.BLUE,
                view -> requestNotifications());
        access.addView(notifications);
        batteryValue = Theme.text(context, "", 11.5f, Theme.MUTED, false);
        batteryValue.setPadding(0, Theme.dp(context, 10), 0, Theme.dp(context, 7));
        access.addView(batteryValue);
        TextView battery = Theme.smallButton(context, "Battery optimization", Theme.MUTED,
                view -> requestBattery());
        access.addView(battery);
        content.addView(access);

        LinearLayout tools = Theme.card(context);
        tools.setLayoutParams(Theme.matchWrap(context));
        tools.addView(Theme.label(context, "Security tools"));
        tools.addView(Theme.title(context, "Shred and clean", 17f));
        tools.addView(Theme.text(context,
                "Shredding overwrites a file with random data. Flash wear leveling means no app can promise physical erasure on every storage controller.",
                11f, Theme.MUTED, false));
        LinearLayout toolButtons = new LinearLayout(context);
        toolButtons.setOrientation(LinearLayout.HORIZONTAL);
        toolButtons.setPadding(0, Theme.dp(context, 8), 0, 0);
        toolButtons.addView(Theme.smallButton(context, "Shred file", Theme.DANGER,
                view -> activity.pickShredFile()), Theme.weighted(context));
        toolButtons.addView(Theme.smallButton(context, "Clean cache", Theme.ACID,
                view -> cleanCache()), Theme.weighted(context));
        tools.addView(toolButtons);
        TextView junk = Theme.smallButton(context, "Find and remove junk files", Theme.BLUE,
                view -> findJunk());
        junk.setPadding(0, Theme.dp(context, 8), 0, 0);
        tools.addView(junk);
        content.addView(tools);

        LinearLayout about = Theme.card(context);
        about.setLayoutParams(Theme.matchWrap(context));
        about.addView(Theme.label(context, "About this build"));
        about.addView(Theme.title(context, "An AV for Android", 17f));
        about.addView(Theme.text(context,
                "Version 1.1.0 · package io.github.antonocik.anav\n\n"
                        + "Real on-device scanner: SHA-256/MD5 signatures, APK permission risk, DEX/archive heuristics, EICAR test detection, AES-GCM quarantine, foreground guard, package install monitoring, VirusTotal hash lookup, scheduled scans and removable-storage scans.\n\n"
                        + "Not claimed: kernel driver, real-time socket firewall, other apps' private storage, cross-app webcam capture, or a hosts-file editor. Those need root or OS privileges a normal APK does not have.",
                11.5f, Theme.MUTED, false));
        content.addView(about);

        view = new ScrollView(context);
        view.setBackgroundColor(Theme.INK);
        view.setFillViewport(true);
        view.addView(content);
        refresh();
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
        setChecked(realtimeSwitch, Prefs.realtime(context));
        setChecked(autoSwitch, Prefs.autoQuarantine(context));
        setChecked(cloudSwitch, Prefs.cloudLookup(context));
        scheduleValue.setText(ScheduleManager.describe(context));
        signatureValue.setText(database.signatureCount() + " · " + Prefs.signatureVersion(context));
        if (!keyField.hasFocus()) {
            keyField.setText(Prefs.vtKey(context));
        }
        if (!urlField.hasFocus()) {
            urlField.setText(Prefs.updateUrl(context));
        }
        boolean allFiles = StorageUtils.hasAllFilesAccess(context);
        accessValue.setText(allFiles
                ? "All-files access granted. Shared storage scans are available."
                : "All-files access not granted. Scans fall back to app-visible folders.");
        boolean notifications = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
                || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        notificationValue.setText(notifications ? "Notifications are allowed." : "Notifications are blocked.");
        PowerManager power = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        boolean ignoring = power != null && power.isIgnoringBatteryOptimizations(context.getPackageName());
        batteryValue.setText(ignoring ? "Battery optimization is disabled for An AV."
                : "Battery optimization may delay the guard on some phones.");
    }

    private void setChecked(Switch toggle, boolean checked) {
        toggle.setOnCheckedChangeListener(null);
        toggle.setChecked(checked);
        if (toggle == realtimeSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> activity.setRealtime(value));
        } else if (toggle == autoSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> Prefs.setAutoQuarantine(activity, value));
        } else if (toggle == cloudSwitch) {
            toggle.setOnCheckedChangeListener((button, value) -> {
                if (value && Prefs.vtKey(activity).isEmpty()) {
                    button.setChecked(false);
                    activity.toast("Add an API key first");
                    return;
                }
                Prefs.setCloudLookup(activity, value);
            });
        }
    }

    private void setSchedule(String mode) {
        Prefs.setSchedule(activity, mode);
        ScheduleManager.apply(activity);
        scheduleValue.setText(ScheduleManager.describe(activity));
        activity.toast("off".equals(mode) ? "Schedule disabled" : "Scan scheduled " + mode);
    }

    private void updateSignatures() {
        Prefs.setUpdateUrl(activity, urlField.getText().toString());
        updateStatus.setText("Downloading signatures…");
        activity.runBackground(() -> {
            UpdateManager.UpdateResult result = new UpdateManager(activity, database).updateFromNetwork();
            activity.runOnUiThread(() -> {
                updateStatus.setText(result.message);
                if (result.success) {
                    signatureValue.setText(database.signatureCount() + " · " + Prefs.signatureVersion(activity));
                    activity.toast("Signature database updated");
                } else {
                    activity.toast(result.message);
                }
            });
        });
    }

    public void onImportPicked(Uri uri) {
        updateStatus.setText("Importing signature database…");
        activity.runBackground(() -> {
            String payload = readUri(uri);
            UpdateManager manager = new UpdateManager(activity, database);
            UpdateManager.UpdateResult result = payload.trim().startsWith("{")
                    ? manager.importJson(payload) : manager.importClamAv(payload);
            activity.runOnUiThread(() -> {
                updateStatus.setText(result.message);
                signatureValue.setText(database.signatureCount() + " · " + Prefs.signatureVersion(activity));
                activity.toast(result.message);
            });
        });
    }

    public void onShredPicked(Uri uri) {
        new AlertDialog.Builder(activity)
                .setTitle("Shred this file?")
                .setMessage("The file will be overwritten with three random passes, truncated and removed. This cannot be undone.")
                .setPositiveButton("Shred", (dialog, which) -> activity.runBackground(() -> {
                    Shredder.Result result = Shredder.shred(activity, uri, 3);
                    activity.runOnUiThread(() -> activity.toast(result.message));
                }))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void cleanCache() {
        activity.runBackground(() -> {
            Cleaner.CleanResult result = Cleaner.cleanCache(activity);
            activity.runOnUiThread(() -> activity.toast("Removed " + result.count + " cache files · "
                    + StorageUtils.humanBytes(result.bytes)));
        });
    }

    private void findJunk() {
        activity.runBackground(() -> {
            Cleaner.JunkResult result = Cleaner.findJunk(activity);
            activity.runOnUiThread(() -> {
                if (result.files.isEmpty()) {
                    activity.toast("No old temp or log files found");
                    return;
                }
                new AlertDialog.Builder(activity)
                        .setTitle("Junk files found")
                        .setMessage(result.files.size() + " files · " + StorageUtils.humanBytes(result.bytes)
                                + "\n\nOnly .tmp, .log, .bak, .part and .crdownload files older than 7 days are listed.")
                        .setPositiveButton("Remove", (dialog, which) -> activity.runBackground(() -> {
                            Cleaner.CleanResult cleaned = Cleaner.deleteJunk(result.files);
                            activity.runOnUiThread(() -> activity.toast("Removed " + cleaned.count
                                    + " files · " + StorageUtils.humanBytes(cleaned.bytes)));
                        }))
                        .setNegativeButton("Cancel", null)
                        .show();
            });
        });
    }

    private void requestNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    MainActivity.REQUEST_NOTIFICATIONS);
        } else {
            activity.toast("Notifications are allowed by this Android version");
        }
    }

    private void requestBattery() {
        try {
            Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + activity.getPackageName()));
            activity.startActivity(intent);
        } catch (Exception exception) {
            try {
                activity.startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (Exception ignored) {
                activity.toast("Battery settings are unavailable");
            }
        }
    }

    private String readUri(Uri uri) {
        try (InputStream input = activity.getContentResolver().openInputStream(uri);
             BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            StringBuilder builder = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                builder.append(line).append('\n');
            }
            return builder.toString();
        } catch (Exception exception) {
            return "";
        }
    }
}
