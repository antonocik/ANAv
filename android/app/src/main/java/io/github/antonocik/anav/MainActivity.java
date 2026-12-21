package io.github.antonocik.anav;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.github.antonocik.anav.core.AppDatabase;
import io.github.antonocik.anav.core.GuardService;
import io.github.antonocik.anav.core.Notifications;
import io.github.antonocik.anav.core.Prefs;
import io.github.antonocik.anav.core.ScheduleManager;
import io.github.antonocik.anav.core.ScanType;
import io.github.antonocik.anav.core.StorageUtils;
import io.github.antonocik.anav.ui.DashboardPage;
import io.github.antonocik.anav.ui.ScanPage;
import io.github.antonocik.anav.ui.SentinelPage;
import io.github.antonocik.anav.ui.SettingsPage;
import io.github.antonocik.anav.ui.Theme;
import io.github.antonocik.anav.ui.ThreatsPage;

public final class MainActivity extends Activity {

    public static final int REQUEST_ALL_FILES = 100;
    public static final int REQUEST_TREE = 101;
    public static final int REQUEST_SHRED = 102;
    public static final int REQUEST_IMPORT = 103;
    public static final int REQUEST_NOTIFICATIONS = 104;

    private AppDatabase database;
    private FrameLayout content;
    private LinearLayout nav;
    private TextView statusChip;
    private int currentTab;
    private DashboardPage dashboard;
    private ScanPage scanPage;
    private ThreatsPage threatsPage;
    private SentinelPage sentinelPage;
    private SettingsPage settingsPage;
    private ExecutorService background;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(Theme.INK);
        getWindow().setNavigationBarColor(Theme.INK_DEEP);
        Notifications.ensureChannels(this);
        database = new AppDatabase(this);
        background = Executors.newSingleThreadExecutor();
        background.execute(() -> database.seedFromAssets());

        buildShell();
        selectTab(0);
        ScheduleManager.apply(this);

        if (Prefs.realtime(this)) {
            GuardService.start(this);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !Prefs.notificationsAsked(this)) {
            Prefs.setNotificationsAsked(this);
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQUEST_NOTIFICATIONS);
        }
    }

    private void buildShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Theme.INK);
        root.setFitsSystemWindows(true);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setPadding(Theme.dp(this, 18), Theme.dp(this, 13),
                Theme.dp(this, 18), Theme.dp(this, 12));

        LinearLayout brandBlock = new LinearLayout(this);
        brandBlock.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams brandParams = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        brandBlock.setLayoutParams(brandParams);
        TextView brand = Theme.title(this, "AN AV", 20f);
        brand.setLetterSpacing(0.08f);
        brandBlock.addView(brand);
        TextView tagline = Theme.label(this, "On-device protection");
        tagline.setPadding(0, Theme.dp(this, 2), 0, 0);
        brandBlock.addView(tagline);
        top.addView(brandBlock);

        statusChip = Theme.text(this, "CHECKING", 10f, Theme.ACID, true);
        statusChip.setLetterSpacing(0.1f);
        statusChip.setGravity(Gravity.CENTER);
        statusChip.setPadding(Theme.dp(this, 11), Theme.dp(this, 7),
                Theme.dp(this, 11), Theme.dp(this, 7));
        statusChip.setBackground(Theme.round(this, 0x1FD8FF6B, 20, 0x66D8FF6B, 1));
        statusChip.setOnClickListener(view -> requestAllFiles());
        top.addView(statusChip);
        root.addView(top);

        View rule = new View(this);
        rule.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                Theme.dp(this, 1)));
        rule.setBackgroundColor(Theme.LINE);
        root.addView(rule);

        content = new FrameLayout(this);
        content.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                0, 1f));
        root.addView(content);

        nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setGravity(Gravity.CENTER_VERTICAL);
        nav.setPadding(Theme.dp(this, 8), Theme.dp(this, 6),
                Theme.dp(this, 8), Theme.dp(this, 8));
        nav.setBackgroundColor(Theme.PANEL);
        nav.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                Theme.dp(this, 68)));
        root.addView(nav);

        addNavItem("Overview", R.drawable.ic_shield, 0);
        addNavItem("Scan", R.drawable.ic_scan, 1);
        addNavItem("Threats", R.drawable.ic_warning, 2);
        addNavItem("Sentinel", R.drawable.ic_sentinel, 3);
        addNavItem("Settings", R.drawable.ic_settings, 4);

        setContentView(root);
        updateStatus();
    }

    private void addNavItem(String label, int icon, int index) {
        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.VERTICAL);
        item.setGravity(Gravity.CENTER);
        item.setPadding(0, Theme.dp(this, 4), 0, 0);
        item.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        ImageView image = Theme.icon(this, icon, Theme.MUTED, 21);
        image.setLayoutParams(new LinearLayout.LayoutParams(Theme.dp(this, 21), Theme.dp(this, 21)));
        item.addView(image);
        TextView text = Theme.text(this, label, 10f, Theme.MUTED, true);
        text.setPadding(0, Theme.dp(this, 3), 0, 0);
        item.addView(text);
        item.setTag(new View[]{image, text});
        item.setOnClickListener(view -> selectTab(index));
        nav.addView(item);
    }

    public void selectTab(int index) {
        currentTab = index;
        content.removeAllViews();
        View page;
        if (index == 0) {
            if (dashboard == null) {
                dashboard = new DashboardPage(this, database);
            }
            page = dashboard.view();
            dashboard.refresh();
        } else if (index == 1) {
            if (scanPage == null) {
                scanPage = new ScanPage(this, database);
            }
            page = scanPage.view();
            scanPage.refresh();
        } else if (index == 2) {
            if (threatsPage == null) {
                threatsPage = new ThreatsPage(this, database);
            }
            page = threatsPage.view();
            threatsPage.refresh();
        } else if (index == 3) {
            if (sentinelPage == null) {
                sentinelPage = new SentinelPage(this);
            }
            page = sentinelPage.view();
            sentinelPage.refresh();
        } else {
            if (settingsPage == null) {
                settingsPage = new SettingsPage(this, database);
            }
            page = settingsPage.view();
            settingsPage.refresh();
        }
        content.addView(page);
        updateNav();
        updateStatus();
    }

    private void updateNav() {
        for (int i = 0; i < nav.getChildCount(); i++) {
            View item = nav.getChildAt(i);
            Object tag = item.getTag();
            if (!(tag instanceof View[])) {
                continue;
            }
            View[] views = (View[]) tag;
            int color = i == currentTab ? Theme.ACID : Theme.MUTED;
            ((ImageView) views[0]).setColorFilter(color);
            ((TextView) views[1]).setTextColor(color);
        }
    }

    public void updateStatus() {
        if (statusChip == null) {
            return;
        }
        boolean realtime = Prefs.realtime(this);
        boolean allFiles = StorageUtils.hasAllFilesAccess(this);
        String text;
        int color;
        int background;
        int stroke;
        if (realtime && allFiles) {
            text = "PROTECTED";
            color = Theme.ACID;
            background = 0x1FD8FF6B;
            stroke = 0x66D8FF6B;
        } else if (realtime) {
            text = "LIMITED";
            color = Theme.AMBER;
            background = 0x1FFFC857;
            stroke = 0x66FFC857;
        } else {
            text = "PROTECTION OFF";
            color = Theme.DANGER;
            background = 0x1FFF6B6B;
            stroke = 0x66FF6B6B;
        }
        statusChip.setText(text);
        statusChip.setTextColor(color);
        statusChip.setBackground(Theme.round(this, background, 20, stroke, 1));
    }

    public void setRealtime(boolean enabled) {
        Prefs.setRealtime(this, enabled);
        if (enabled) {
            GuardService.start(this);
        } else {
            GuardService.stop(this);
        }
        updateStatus();
        if (dashboard != null) {
            dashboard.refresh();
        }
        if (settingsPage != null) {
            settingsPage.refresh();
        }
    }

    public void requestAllFiles() {
        Prefs.setAllFilesAsked(this);
        StorageUtils.requestAllFilesAccess(this, REQUEST_ALL_FILES);
    }

    public void pickFolder() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, REQUEST_TREE);
    }

    public void pickShredFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQUEST_SHRED);
    }

    public void pickSignatureFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQUEST_IMPORT);
    }

    public void startScan(ScanType type) {
        selectTab(1);
        if (scanPage != null) {
            scanPage.start(type);
        }
    }

    public void refreshAfterScan() {
        updateStatus();
        if (dashboard != null) {
            dashboard.refresh();
        }
        if (threatsPage != null) {
            threatsPage.refresh();
        }
        if (settingsPage != null) {
            settingsPage.refresh();
        }
    }

    public void runBackground(Runnable runnable) {
        if (background != null) {
            background.execute(runnable);
        }
    }

    public void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateStatus();
        if (dashboard != null) {
            dashboard.refresh();
        }
        if (threatsPage != null) {
            threatsPage.refresh();
        }
        if (settingsPage != null) {
            settingsPage.refresh();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) {
            if (requestCode == REQUEST_ALL_FILES) {
                updateStatus();
            }
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQUEST_TREE && uri != null) {
            try {
                getContentResolver().takePersistableUriPermission(uri,
                        Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Exception ignored) {
                // Some providers do not offer persistable permissions.
            }
            if (scanPage != null) {
                scanPage.startCustom(uri);
            }
        } else if (requestCode == REQUEST_SHRED && uri != null) {
            if (settingsPage != null) {
                settingsPage.onShredPicked(uri);
            }
        } else if (requestCode == REQUEST_IMPORT && uri != null) {
            if (settingsPage != null) {
                settingsPage.onImportPicked(uri);
            }
        } else if (requestCode == REQUEST_ALL_FILES) {
            updateStatus();
            if (dashboard != null) {
                dashboard.refresh();
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        updateStatus();
    }

    @Override
    public void onBackPressed() {
        if (currentTab != 0) {
            selectTab(0);
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (background != null) {
            background.shutdownNow();
        }
        super.onDestroy();
    }
}
