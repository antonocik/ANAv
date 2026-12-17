package io.github.antonocik.anav.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class ScheduledScanReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        String mode = Prefs.schedule(context);
        if ("off".equals(mode) || mode.isEmpty()) {
            return;
        }
        ScanType type = "weekly".equals(mode) ? ScanType.FULL : ScanType.QUICK;
        BackgroundScanService.start(context, type, null, null);
    }
}
