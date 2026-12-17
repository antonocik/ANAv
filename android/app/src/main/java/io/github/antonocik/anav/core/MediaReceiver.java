package io.github.antonocik.anav.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import java.io.File;

public final class MediaReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_MEDIA_MOUNTED.equals(intent.getAction())) {
            return;
        }
        if (intent.getData() == null) {
            return;
        }
        String path = intent.getData().getPath();
        if (path == null || path.isEmpty()) {
            return;
        }
        File root = new File(path);
        if (!root.isDirectory()) {
            return;
        }
        boolean removable = false;
        for (File candidate : StorageUtils.removableRoots(context)) {
            if (candidate.getAbsolutePath().equals(root.getAbsolutePath())) {
                removable = true;
                break;
            }
        }
        if (!removable) {
            return;
        }
        Notifications.removable(context, path);
        BackgroundScanService.start(context, ScanType.CUSTOM, root, null);
    }
}
