package io.github.antonocik.anav.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class AppRisk {

    public final String packageName;
    public final String label;
    public final int score;
    public final String level;
    public final List<String> reasons;
    public final boolean system;
    public final String installer;
    public final String sourceDir;

    public AppRisk(String packageName, String label, int score, String level,
                   List<String> reasons, boolean system, String installer, String sourceDir) {
        this.packageName = packageName;
        this.label = label;
        this.score = score;
        this.level = level;
        this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
        this.system = system;
        this.installer = installer == null ? "" : installer;
        this.sourceDir = sourceDir == null ? "" : sourceDir;
    }

    public String reasonText() {
        return android.text.TextUtils.join(" · ", reasons);
    }
}
