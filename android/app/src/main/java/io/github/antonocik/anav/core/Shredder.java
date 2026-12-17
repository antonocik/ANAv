package io.github.antonocik.anav.core;

import android.content.Context;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.SecureRandom;

public final class Shredder {

    private Shredder() {
    }

    public static Result shred(File file, int passes) {
        if (file == null || !file.isFile()) {
            return new Result(false, "Choose a regular file");
        }
        long length = file.length();
        try (RandomAccessFile access = new RandomAccessFile(file, "rw")) {
            byte[] buffer = new byte[64 * 1024];
            SecureRandom random = new SecureRandom();
            for (int pass = 0; pass < Math.max(1, passes); pass++) {
                access.seek(0);
                long remaining = length;
                while (remaining > 0) {
                    random.nextBytes(buffer);
                    int write = (int) Math.min(buffer.length, remaining);
                    access.write(buffer, 0, write);
                    remaining -= write;
                }
                access.getFD().sync();
            }
            access.setLength(0);
        } catch (Exception exception) {
            return new Result(false, "Shred failed: " + exception.getClass().getSimpleName());
        }
        File renamed = new File(file.getParentFile(), ".anav_shredded_" + System.nanoTime());
        //noinspection ResultOfMethodCallIgnored
        file.renameTo(renamed);
        boolean deleted = renamed.delete();
        return new Result(deleted, deleted
                ? "Overwritten with " + passes + " passes and deleted"
                : "Overwritten, but the file could not be removed");
    }

    public static Result shred(Context context, Uri uri, int passes) {
        if (uri == null) {
            return new Result(false, "No file selected");
        }
        try (ParcelFileDescriptor descriptor = context.getContentResolver().openFileDescriptor(uri, "rw")) {
            if (descriptor == null) {
                return new Result(false, "File is not writable");
            }
            try (FileOutputStream output = new FileOutputStream(descriptor.getFileDescriptor());
                 FileChannel channel = output.getChannel()) {
                long length = channel.size();
                byte[] buffer = new byte[64 * 1024];
                SecureRandom random = new SecureRandom();
                for (int pass = 0; pass < Math.max(1, passes); pass++) {
                    channel.position(0);
                    long remaining = length;
                    while (remaining > 0) {
                        random.nextBytes(buffer);
                        int write = (int) Math.min(buffer.length, remaining);
                        channel.write(ByteBuffer.wrap(buffer, 0, write));
                        remaining -= write;
                    }
                    channel.force(true);
                }
                channel.truncate(0);
                channel.force(true);
            }
            return new Result(true, "Overwritten with " + passes + " passes");
        } catch (Exception exception) {
            return new Result(false, "Shred failed: " + exception.getClass().getSimpleName());
        }
    }

    public static final class Result {
        public final boolean success;
        public final String message;

        public Result(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }
}
