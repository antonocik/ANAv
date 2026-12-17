package io.github.antonocik.anav.core;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class QuarantineManager {

    private static final String KEY_ALIAS = "anav_quarantine_key";
    private static final byte[] MAGIC = new byte[]{'A', 'N', 'A', 'V', 'Q', '1'};

    private final Context context;
    private final AppDatabase database;

    public QuarantineManager(Context context, AppDatabase database) {
        this.context = context.getApplicationContext();
        this.database = database;
    }

    public String quarantine(File file, DetectionResult result) {
        if (file == null || !file.isFile()) {
            return "Only regular files can be quarantined";
        }
        File directory = new File(context.getFilesDir(), "anav_quarantine");
        if (!directory.exists() && !directory.mkdirs()) {
            return "Cannot create the quarantine directory";
        }
        long originalSize = file.length();
        String id = UUID.randomUUID().toString();
        String fileName = id + ".anavq";
        File target = new File(directory, fileName);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key());
            byte[] iv = cipher.getIV();
            try (OutputStream raw = new FileOutputStream(target);
                 DataOutputStream header = new DataOutputStream(raw)) {
                header.write(MAGIC);
                header.writeInt(iv.length);
                header.write(iv);
                header.flush();
                try (InputStream input = new FileInputStream(file);
                     CipherOutputStream encrypted = new CipherOutputStream(raw, cipher)) {
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = input.read(buffer)) != -1) {
                        encrypted.write(buffer, 0, read);
                    }
                }
            }
            if (!file.delete()) {
                //noinspection ResultOfMethodCallIgnored
                target.delete();
                return "File is read-only; grant all-files access and try again";
            }
            QuarantineEntry entry = new QuarantineEntry(id, file.getAbsolutePath(), result.displayName,
                    result.threatName, result.severity, originalSize, System.currentTimeMillis(), fileName);
            database.insertQuarantine(entry);
            database.recordDetection(result, "QUARANTINED");
            return null;
        } catch (Exception exception) {
            //noinspection ResultOfMethodCallIgnored
            target.delete();
            return "Quarantine failed: " + exception.getClass().getSimpleName();
        }
    }

    public String restore(QuarantineEntry entry) {
        File encrypted = new File(new File(context.getFilesDir(), "anav_quarantine"), entry.fileName);
        if (!encrypted.isFile()) {
            return "Quarantine container is missing";
        }
        File destination = new File(entry.originalPath);
        if (destination.exists()) {
            destination = new File(destination.getParentFile(),
                    destination.getName() + ".restored-" + System.currentTimeMillis());
        }
        File parent = destination.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            return "Cannot recreate the original folder";
        }
        try (DataInputStream header = new DataInputStream(new FileInputStream(encrypted))) {
            byte[] magic = new byte[MAGIC.length];
            header.readFully(magic);
            if (!java.util.Arrays.equals(magic, MAGIC)) {
                return "Quarantine header is invalid";
            }
            int ivLength = header.readInt();
            if (ivLength <= 0 || ivLength > 64) {
                return "Quarantine IV is invalid";
            }
            byte[] iv = new byte[ivLength];
            header.readFully(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new javax.crypto.spec.GCMParameterSpec(128, iv));
            try (CipherInputStream decrypted = new CipherInputStream(header, cipher);
                 OutputStream output = new FileOutputStream(destination)) {
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = decrypted.read(buffer)) != -1) {
                    output.write(buffer, 0, read);
                }
            }
            //noinspection ResultOfMethodCallIgnored
            encrypted.delete();
            database.deleteQuarantine(entry.id);
            return "Restored to " + destination.getAbsolutePath();
        } catch (Exception exception) {
            return "Restore failed: " + exception.getClass().getSimpleName();
        }
    }

    public String delete(QuarantineEntry entry) {
        File encrypted = new File(new File(context.getFilesDir(), "anav_quarantine"), entry.fileName);
        //noinspection ResultOfMethodCallIgnored
        encrypted.delete();
        database.deleteQuarantine(entry.id);
        return "Quarantine entry deleted";
    }

    private SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY_ALIAS)) {
            return (SecretKey) store.getKey(KEY_ALIAS, null);
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }
}
