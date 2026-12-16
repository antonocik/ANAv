package io.github.antonocik.anav.core;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class HashUtils {

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private HashUtils() {
    }

    public static String[] hashes(File file) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            return hashes(input);
        }
    }

    public static String[] hashes(InputStream input) throws IOException {
        MessageDigest sha = digest("SHA-256");
        MessageDigest md5 = digest("MD5");
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = input.read(buffer)) != -1) {
            sha.update(buffer, 0, read);
            md5.update(buffer, 0, read);
        }
        return new String[]{hex(sha.digest()), hex(md5.digest())};
    }

    public static String sha256(File file) throws IOException {
        return hashes(file)[0];
    }

    public static String sha256(String value) {
        MessageDigest digest = digest("SHA-256");
        return hex(digest.digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    public static String hex(byte[] bytes) {
        char[] result = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            result[i * 2] = HEX[value >>> 4];
            result[i * 2 + 1] = HEX[value & 0x0f];
        }
        return new String(result);
    }

    public static double entropy(byte[] data) {
        if (data == null || data.length == 0) {
            return 0.0;
        }
        int[] counts = new int[256];
        for (byte value : data) {
            counts[value & 0xff]++;
        }
        double result = 0.0;
        for (int count : counts) {
            if (count == 0) {
                continue;
            }
            double probability = (double) count / data.length;
            result -= probability * (Math.log(probability) / Math.log(2));
        }
        return result;
    }

    private static MessageDigest digest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(algorithm + " unavailable", exception);
        }
    }
}
