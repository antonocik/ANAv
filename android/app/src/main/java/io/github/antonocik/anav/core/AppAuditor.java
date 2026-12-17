package io.github.antonocik.anav.core;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public final class AppAuditor {

    private AppAuditor() {
    }

    public static List<AppRisk> audit(Context context) {
        PackageManager manager = context.getPackageManager();
        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_SIGNATURES
                | PackageManager.GET_META_DATA;
        List<AppRisk> result = new ArrayList<>();
        try {
            List<PackageInfo> packages = manager.getInstalledPackages(flags);
            for (PackageInfo info : packages) {
                if (info.packageName == null || info.packageName.equals(context.getPackageName())) {
                    continue;
                }
                result.add(AppRiskAnalyzer.assess(context, manager, info, false));
            }
        } catch (Exception ignored) {
            return result;
        }
        Collections.sort(result, new Comparator<AppRisk>() {
            @Override
            public int compare(AppRisk left, AppRisk right) {
                return Integer.compare(right.score, left.score);
            }
        });
        return result;
    }

    public static List<AppRisk> risky(Context context, int minimumScore) {
        List<AppRisk> risky = new ArrayList<>();
        for (AppRisk risk : audit(context)) {
            if (risk.score >= minimumScore) {
                risky.add(risk);
            }
        }
        return risky;
    }
}
