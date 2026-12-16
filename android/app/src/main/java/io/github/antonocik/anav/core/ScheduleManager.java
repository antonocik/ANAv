package io.github.antonocik.anav.core;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

import java.util.Calendar;

public final class ScheduleManager {

    public static final String ACTION_SCHEDULED_SCAN = "io.github.antonocik.anav.SCHEDULED_SCAN";

    private ScheduleManager() {
    }

    public static void apply(Context context) {
        AlarmManager manager = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
        if (manager == null) {
            return;
        }
        String mode = Prefs.schedule(context);
        PendingIntent pending = pending(context);
        manager.cancel(pending);
        if ("off".equals(mode) || mode.isEmpty()) {
            return;
        }
        long interval = "weekly".equals(mode)
                ? AlarmManager.INTERVAL_DAY * 7 : AlarmManager.INTERVAL_DAY;
        long first = nextThreeAm();
        try {
            manager.setInexactRepeating(AlarmManager.RTC_WAKEUP, first, interval, pending);
        } catch (SecurityException ignored) {
            // Inexact alarms do not require SCHEDULE_EXACT_ALARM.
        }
    }

    public static String describe(Context context) {
        String mode = Prefs.schedule(context);
        if ("weekly".equals(mode)) {
            return "Weekly · Sunday 03:00";
        }
        if ("daily".equals(mode)) {
            return "Daily · 03:00";
        }
        return "Off";
    }

    private static PendingIntent pending(Context context) {
        Intent intent = new Intent(context, ScheduledScanReceiver.class)
                .setAction(ACTION_SCHEDULED_SCAN);
        return PendingIntent.getBroadcast(context, 30, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private static long nextThreeAm() {
        Calendar calendar = Calendar.getInstance();
        calendar.set(Calendar.HOUR_OF_DAY, 3);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        if (calendar.getTimeInMillis() <= System.currentTimeMillis()) {
            calendar.add(Calendar.DAY_OF_YEAR, 1);
        }
        return calendar.getTimeInMillis();
    }
}
