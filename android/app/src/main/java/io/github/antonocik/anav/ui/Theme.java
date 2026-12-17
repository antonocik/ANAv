package io.github.antonocik.anav.ui;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

public final class Theme {

    public static final int INK = 0xFF06100E;
    public static final int INK_DEEP = 0xFF040B09;
    public static final int PANEL = 0xFF0A1714;
    public static final int PANEL_2 = 0xFF0E211B;
    public static final int LINE = 0xFF1D3A31;
    public static final int TEXT = 0xFFE9FFF8;
    public static final int MUTED = 0xFF8FA99D;
    public static final int ACID = 0xFFD8FF6B;
    public static final int EMERALD = 0xFF5FFFC4;
    public static final int DANGER = 0xFFFF6B6B;
    public static final int AMBER = 0xFFFFC857;
    public static final int BLUE = 0xFF7CC7FF;

    private Theme() {
    }

    public static int dp(Context context, float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    public static TextView text(Context context, CharSequence value, float size, int color, boolean bold) {
        TextView view = new TextView(context);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        view.setLineSpacing(dp(context, 2), 1f);
        return view;
    }

    public static TextView label(Context context, String value) {
        TextView view = text(context, value.toUpperCase(), 10.5f, MUTED, true);
        view.setLetterSpacing(0.16f);
        return view;
    }

    public static TextView title(Context context, String value, float size) {
        return text(context, value, size, TEXT, true);
    }

    public static LinearLayout card(Context context) {
        LinearLayout card = new LinearLayout(context);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(context, 18), dp(context, 17), dp(context, 18), dp(context, 17));
        card.setBackground(round(context, PANEL, 20, LINE, 1));
        return card;
    }

    public static GradientDrawable round(Context context, int color, float radius, int strokeColor, int strokeWidth) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(context, radius));
        if (strokeWidth > 0) {
            drawable.setStroke(dp(context, strokeWidth), strokeColor);
        }
        return drawable;
    }

    public static TextView button(Context context, String value, boolean primary, View.OnClickListener listener) {
        TextView button = text(context, value, 13f, primary ? INK : TEXT, true);
        button.setGravity(Gravity.CENTER);
        button.setMinHeight(dp(context, 48));
        button.setPadding(dp(context, 16), dp(context, 12), dp(context, 16), dp(context, 12));
        button.setBackground(round(context, primary ? ACID : PANEL_2, 14, primary ? ACID : LINE, 1));
        button.setClickable(true);
        button.setFocusable(true);
        button.setOnClickListener(listener);
        return button;
    }

    public static TextView smallButton(Context context, String value, int color, View.OnClickListener listener) {
        TextView button = text(context, value, 11.5f, color, true);
        button.setGravity(Gravity.CENTER);
        button.setPadding(dp(context, 12), dp(context, 8), dp(context, 12), dp(context, 8));
        button.setBackground(round(context, PANEL_2, 11, LINE, 1));
        button.setClickable(true);
        button.setFocusable(true);
        button.setOnClickListener(listener);
        return button;
    }

    public static ImageView icon(Context context, int resource, int color, int sizeDp) {
        ImageView image = new ImageView(context);
        image.setImageResource(resource);
        image.setColorFilter(color);
        image.setLayoutParams(new LinearLayout.LayoutParams(dp(context, sizeDp), dp(context, sizeDp)));
        return image;
    }

    public static LinearLayout switchRow(Context context, String title, String subtitle, boolean checked,
                                         CompoundButton.OnCheckedChangeListener listener) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(context, 9), 0, dp(context, 9));

        LinearLayout copy = new LinearLayout(context);
        copy.setOrientation(LinearLayout.VERTICAL);
        copy.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView name = text(context, title, 14f, TEXT, true);
        copy.addView(name);
        if (!TextUtils.isEmpty(subtitle)) {
            TextView detail = text(context, subtitle, 11.5f, MUTED, false);
            detail.setPadding(0, dp(context, 3), 0, 0);
            copy.addView(detail);
        }
        row.addView(copy);

        Switch toggle = new Switch(context);
        toggle.setChecked(checked);
        toggle.setThumbTintList(ColorStateList.valueOf(checked ? ACID : 0xFF6C857B));
        toggle.setTrackTintList(ColorStateList.valueOf(checked ? 0x665FFFC4 : 0x441D3A31));
        toggle.setOnCheckedChangeListener(listener);
        row.addView(toggle);
        return row;
    }

    public static View divider(Context context) {
        View view = new View(context);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(context, 1));
        params.topMargin = dp(context, 12);
        params.bottomMargin = dp(context, 12);
        view.setLayoutParams(params);
        view.setBackgroundColor(LINE);
        return view;
    }

    public static LinearLayout statTile(Context context, String value, String label, int accent) {
        LinearLayout tile = new LinearLayout(context);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setPadding(dp(context, 14), dp(context, 13), dp(context, 14), dp(context, 13));
        tile.setBackground(round(context, PANEL_2, 15, LINE, 1));
        TextView number = text(context, value, 24f, accent, true);
        tile.addView(number);
        TextView name = text(context, label.toUpperCase(), 9.5f, MUTED, true);
        name.setLetterSpacing(0.12f);
        name.setPadding(0, dp(context, 3), 0, 0);
        tile.addView(name);
        return tile;
    }

    public static LinearLayout.LayoutParams weighted(Context context) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        params.setMargins(dp(context, 4), 0, dp(context, 4), 0);
        return params;
    }

    public static LinearLayout.LayoutParams matchWrap(Context context) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(context, 12);
        return params;
    }

    public static void spacer(LinearLayout parent, Context context, int heightDp) {
        View spacer = new View(context);
        spacer.setLayoutParams(new LinearLayout.LayoutParams(1, dp(context, heightDp)));
        parent.addView(spacer);
    }

    public static String severityColor(String severity) {
        if ("MALICIOUS".equals(severity) || "TEST".equals(severity)) {
            return "#FF6B6B";
        }
        if ("SUSPICIOUS".equals(severity)) {
            return "#FFC857";
        }
        return "#8FA99D";
    }
}
