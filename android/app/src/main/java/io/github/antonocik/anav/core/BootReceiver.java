package io.github.antonocik.anav.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        if (Prefs.realtime(context)) {
            GuardService.start(context);
        }
        ScheduleManager.apply(context);
    }
}
