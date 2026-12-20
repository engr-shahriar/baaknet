package com.baak.sal;

import android.app.Activity;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * App 1.5.0: a bell notification (e.g. a Baak Shutro reminder) pops up in the middle of the screen, also while
 * the app is in the background or the phone is locked. Waiting pop-ups are kept in a queue (prefs "popup_queue"),
 * shown one at a time: Open (its page in the app), Dismiss (next one), Dismiss all.
 * Android lets a background app open a window only with "Display over other apps" (SYSTEM_ALERT_WINDOW);
 * without it the notification's full-screen intent still opens this pop-up on a locked / sleeping phone.
 * Setting "popup_mode": all (default) | alert (critical and approvals) | off.
 */
public class Popup extends Activity {
    static final int MAX_QUEUE = 20;

    // ------------------------------------------------------------------ queue + start (called by Push)
    static String mode(Context c) {
        return Tls.prefs(c).getString("popup_mode", "all");
    }

    static void setMode(Context c, String m) {
        Tls.prefs(c).edit().putString("popup_mode", m).apply();
    }

    static boolean wanted(Context c, String severity) {
        String m = mode(c);
        if ("off".equals(m)) return false;
        return !"alert".equals(m) || "critical".equals(severity) || "approval".equals(severity);
    }

    static boolean overlayAllowed(Context c) {
        return Build.VERSION.SDK_INT < 23 || Settings.canDrawOverlays(c);
    }

    static synchronized JSONArray queue(Context c) {
        try {
            return new JSONArray(Tls.prefs(c).getString("popup_queue", "[]"));
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    private static synchronized void save(Context c, JSONArray q) {
        Tls.prefs(c).edit().putString("popup_queue", q.toString()).apply();
    }

    /** Adds a notification (portal JSON item + Android notification id) and opens the pop-up when Android allows it. */
    static synchronized void add(Context c, JSONObject it, int notifId) {
        try {
            JSONArray q = queue(c), out = new JSONArray();
            long id = it.optLong("id");
            for (int i = 0; i < q.length(); i++) if (q.getJSONObject(i).optLong("id") != id) out.put(q.getJSONObject(i));
            JSONObject e = new JSONObject(it.toString());
            e.put("nid", notifId);
            out.put(e);
            while (out.length() > MAX_QUEUE) out.remove(0);
            save(c, out);
        } catch (Exception ignored) {
            return;
        }
        if (MainActivity.visible || overlayAllowed(c)) {
            try {
                c.getApplicationContext().startActivity(intent(c));
            } catch (Exception ignored) {
                // Android refused a background start: the notification's full-screen intent / heads-up remains
            }
        }
    }

    static Intent intent(Context c) {
        Intent i = new Intent(c, Popup.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_NO_USER_ACTION);
        return i;
    }

    /** The notification itself was tapped: its pop-up is not needed any more. */
    static synchronized void dropNotification(Context c, int nid) {
        JSONArray q = queue(c), out = new JSONArray();
        for (int i = 0; i < q.length(); i++) {
            JSONObject e = q.optJSONObject(i);
            if (e != null && e.optInt("nid") != nid) out.put(e);
        }
        save(c, out);
    }

    private static synchronized void drop(Context c, long id, boolean all) {
        JSONArray q = queue(c), out = new JSONArray();
        NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        for (int i = 0; i < q.length(); i++) {
            JSONObject e = q.optJSONObject(i);
            if (e == null) continue;
            if (all || e.optLong("id") == id) {
                try {
                    nm.cancel(e.optInt("nid"));
                } catch (Exception ignored) { }
            } else {
                out.put(e);
            }
        }
        save(c, out);
    }

    // ------------------------------------------------------------------ the window
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } else {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON);
        }
        setFinishOnTouchOutside(false);
        render();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        render();
    }

    private int dp(float v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void render() {
        final JSONArray q = queue(this);
        if (q.length() == 0) {
            finish();
            return;
        }
        final JSONObject it = q.optJSONObject(q.length() - 1);  // newest first
        String sev = it.optString("severity", "info");
        int color = "critical".equals(sev) || "approval".equals(sev) ? Color.parseColor("#dc3545")
                : "warning".equals(sev) ? Color.parseColor("#e0a800")
                : "success".equals(sev) ? Color.parseColor("#198754") : Color.parseColor("#0d6efd");

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#101828"));
        bg.setCornerRadius(dp(14));
        bg.setStroke(dp(2), color);
        box.setBackground(bg);
        box.setPadding(dp(18), dp(16), dp(18), dp(12));

        TextView head = new TextView(this);
        head.setText("Baak SHOILI · " + sev.toUpperCase() + (q.length() > 1 ? "   (" + q.length() + " waiting)" : ""));
        head.setTextColor(color);
        head.setTextSize(12);
        head.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(head);

        TextView title = new TextView(this);
        title.setText(it.optString("title", "Notification"));
        title.setTextColor(Color.WHITE);
        title.setTextSize(19);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, dp(8), 0, dp(6));
        box.addView(title);

        ScrollView sv = new ScrollView(this);
        TextView body = new TextView(this);
        body.setText(it.optString("body", ""));
        body.setTextColor(Color.parseColor("#d0d5dd"));
        body.setTextSize(15);
        body.setTextIsSelectable(true);
        sv.addView(body);
        // long texts scroll inside the pop-up: the text part takes at most ~45% of the screen height
        int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.9);
        int maxBody = (int) (getResources().getDisplayMetrics().heightPixels * 0.45);
        body.measure(View.MeasureSpec.makeMeasureSpec(width - dp(36), View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        box.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                body.getMeasuredHeight() > maxBody ? maxBody : ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView at = new TextView(this);
        at.setText(it.optString("at", ""));
        at.setTextColor(Color.parseColor("#98a2b3"));
        at.setTextSize(12);
        at.setPadding(0, dp(6), 0, dp(6));
        box.addView(at);

        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.END);
        final long id = it.optLong("id");
        if (q.length() > 1) {
            row.addView(button("Dismiss all", new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    drop(Popup.this, 0, true);
                    finish();
                }
            }));
        }
        row.addView(button("Dismiss", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                drop(Popup.this, id, false);
                render();
            }
        }));
        row.addView(button("Open", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                drop(Popup.this, id, false);
                String link = it.optString("link", "/notifications");
                Intent i = new Intent(Popup.this, MainActivity.class);
                i.setAction("com.baak.sal.OPEN");
                i.putExtra("open", link.startsWith("/") ? link : "/notifications");
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                startActivity(i);
                if (queue(Popup.this).length() == 0) finish(); else render();
            }
        }));
        box.addView(row);

        setContentView(box);
        getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        getWindow().setGravity(Gravity.CENTER);
    }

    private Button button(String text, View.OnClickListener l) {
        Button b = new Button(this, null, android.R.attr.borderlessButtonStyle);
        b.setText(text);
        b.setTextColor(Color.parseColor("#34b3d8"));
        b.setOnClickListener(l);
        return b;
    }

    @Override
    public void onBackPressed() {  // Back = Dismiss this one
        JSONArray q = queue(this);
        if (q.length() > 0) drop(this, q.optJSONObject(q.length() - 1).optLong("id"), false);
        if (queue(this).length() == 0) finish(); else render();
    }
}
