package io.github.antonocik.anav.core;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import io.github.antonocik.anav.MainActivity;
import io.github.antonocik.anav.R;

public final class Notifications {

    public static final String CHANNEL_GUARD = "anav_guard";
    public static final String CHANNEL_THREAT = "anav_threats";
    public static final String CHANNEL_SCAN = "anav_scan";
    public static final String CHANNEL_CANARY = "anav_canary";

    public static final int ID_GUARD = 1001;
    public static final int ID_SCAN = 1002;
    public static final int ID_THREAT = 2001;
    public static final int ID_CANARY = 2002;
    public static final int ID_MEDIA = 2003;

    private Notifications() {
    }

    public static void ensureChannels(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return;
        }
        manager.createNotificationChannel(new NotificationChannel(CHANNEL_GUARD,
                "Protection service", NotificationManager.IMPORTANCE_LOW));
        manager.createNotificationChannel(new NotificationChannel(CHANNEL_THREAT,
                "Threat alerts", NotificationManager.IMPORTANCE_HIGH));
        manager.createNotificationChannel(new NotificationChannel(CHANNEL_SCAN,
                "Scan status", NotificationManager.IMPORTANCE_LOW));
        manager.createNotificationChannel(new NotificationChannel(CHANNEL_CANARY,
                "Ransomware canary", NotificationManager.IMPORTANCE_HIGH));
    }

    public static Notification guard(Context context) {
        Intent stop = new Intent(context, GuardService.class).setAction(GuardService.ACTION_STOP);
        PendingIntent stopIntent = PendingIntent.getService(context, 20, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return base(context, CHANNEL_GUARD)
                .setContentTitle("An AV protection is active")
                .setContentText("Watching downloads, app installs and ransomware canaries")
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(openApp(context))
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopIntent)
                .build();
    }

    public static void threat(Context context, DetectionResult result, String action) {
        String title = DetectionResult.TEST.equals(result.severity)
                ? "EICAR test detected" : "Threat detected";
        String text = result.displayName + " · " + result.threatName;
        Notification notification = base(context, CHANNEL_THREAT)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text + "\n" + result.reason
                        + "\nAction: " + action))
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentIntent(openApp(context))
                .setAutoCancel(true)
                .build();
        notify(context, ID_THREAT, notification);
    }

    public static void canary(Context context, String path) {
        Notification notification = base(context, CHANNEL_CANARY)
                .setContentTitle("Ransomware canary tampered")
                .setContentText("A protected canary file changed: " + path)
                .setStyle(new Notification.BigTextStyle().bigText(
                        "A canary file changed. Android does not allow this app to kill another app's process; "
                                + "close suspicious apps and review recent file activity."))
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentIntent(openApp(context))
                .setAutoCancel(true)
                .build();
        notify(context, ID_CANARY, notification);
    }

    public static void scan(Context context, String title, String text) {
        Notification notification = base(context, CHANNEL_SCAN)
                .setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentIntent(openApp(context))
                .setAutoCancel(true)
                .build();
        notify(context, ID_SCAN, notification);
    }

    public static void removable(Context context, String path) {
        Notification notification = base(context, CHANNEL_SCAN)
                .setContentTitle("Removable storage detected")
                .setContentText("Tap to review and scan " + path)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentIntent(openApp(context))
                .setAutoCancel(true)
                .build();
        notify(context, ID_MEDIA, notification);
    }

    public static Notification progress(Context context, String title, String text) {
        return base(context, CHANNEL_SCAN)
                .setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(true)
                .setContentIntent(openApp(context))
                .build();
    }

    private static Notification.Builder base(Context context, String channel) {
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(context, channel);
        } else {
            builder = new Notification.Builder(context);
        }
        return builder.setColor(0xFF5FFFC4).setShowWhen(true);
    }

    private static PendingIntent openApp(Context context) {
        Intent intent = new Intent(context, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(context, 10, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private static void notify(Context context, int id, Notification notification) {
        NotificationManager manager = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.notify(id, notification);
        }
    }
}
