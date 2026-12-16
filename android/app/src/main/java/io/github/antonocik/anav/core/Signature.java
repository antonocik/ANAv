package io.github.antonocik.anav.core;

public final class Signature {

    public final String hash;
    public final String name;
    public final String severity;
    public final String source;

    public Signature(String hash, String name, String severity, String source) {
        this.hash = hash == null ? "" : hash.toLowerCase();
        this.name = name == null ? "Unknown threat" : name;
        this.severity = severity == null ? "malicious" : severity;
        this.source = source == null ? "local" : source;
    }
}
