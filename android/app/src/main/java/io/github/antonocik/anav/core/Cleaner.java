package io.github.antonocik.anav.core;

import android.content.Context;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class Cleaner {

    private Cleaner() {
    }

    public static CleanResult cleanCache(Context context) {
        long bytes = 0;
        int count = 0;
        List<File> targets = new ArrayList<>();
        targets.add(context.getCacheDir());
        targets.add(context.getExternalCacheDir());
        for (File target : targets) {
            long[] result = deleteTree(target);
            bytes += result[0];
            count += (int) result[1];
        }
        return new CleanResult(count, bytes);
    }

    public static JunkResult findJunk(Context context) {
        List<File> files = new ArrayList<>();
        long bytes = 0;
        long cutoff = System.currentTimeMillis() - 7L * 24L * 60L * 60L * 1000L;
        for (File root : StorageUtils.quickRoots(context)) {
            collectJunk(root, files, cutoff, 0);
        }
        for (File file : files) {
            bytes += file.length();
        }
        return new JunkResult(files, bytes);
    }

    public static CleanResult deleteJunk(List<File> files) {
        long bytes = 0;
        int count = 0;
        for (File file : files) {
            if (file.isFile()) {
                long length = file.length();
                if (file.delete()) {
                    bytes += length;
                    count++;
                }
            }
        }
        return new CleanResult(count, bytes);
    }

    private static void collectJunk(File root, List<File> output, long cutoff, int depth) {
        if (root == null || !root.isDirectory() || depth > 4 || output.size() >= 500) {
            return;
        }
        File[] children = root.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory()) {
                collectJunk(child, output, cutoff, depth + 1);
            } else if (child.isFile() && child.lastModified() < cutoff && isJunk(child.getName())) {
                output.add(child);
            }
        }
    }

    private static boolean isJunk(String name) {
        String lower = name.toLowerCase(Locale.US);
        return lower.endsWith(".tmp") || lower.endsWith(".log") || lower.endsWith(".bak")
                || lower.endsWith(".crdownload") || lower.endsWith(".part");
    }

    private static long[] deleteTree(File file) {
        if (file == null || !file.exists()) {
            return new long[]{0, 0};
        }
        long bytes = 0;
        long count = 0;
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    long[] result = deleteTree(child);
                    bytes += result[0];
                    count += result[1];
                }
            }
        } else {
            bytes = file.length();
            if (file.delete()) {
                count = 1;
            }
        }
        return new long[]{bytes, count};
    }

    public static final class CleanResult {
        public final int count;
        public final long bytes;

        public CleanResult(int count, long bytes) {
            this.count = count;
            this.bytes = bytes;
        }
    }

    public static final class JunkResult {
        public final List<File> files;
        public final long bytes;

        public JunkResult(List<File> files, long bytes) {
            this.files = files;
            this.bytes = bytes;
        }
    }
}
