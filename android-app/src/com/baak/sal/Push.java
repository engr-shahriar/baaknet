package com.baak.sal;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;

/**
 * Push notifications without Google services: the phone asks the portal for new bell notifications
 * (GET /api/app/notifications with the device token) and shows them as Android notifications.
 * Modes: "instant" = PushService every 30 s (keeps a small silent notification, as Android requires),
 * "15min" = PushJob about every 15 minutes (Android's shortest background interval), "off".
 */
final class Push {
    private Push() { }

    static final String CH_ALERT = "alerts", CH_NOTE = "notes", CH_WATCH = "watch";
    static final int JOB_ID = 4711, WATCH_ID = 1;
    static final long INSTANT_MS = 30000;

    static SharedPreferences p(Context c) {
        return Tls.prefs(c);
    }

    static String mode(Context c) {
        return p(c).getString("push_mode", "instant");
    }

    static boolean registered(Context c) {
        return p(c).getString("push_token", "").length() > 0;
    }

    static void register(Context c, String token, String device, String user, long last) {
        p(c).edit().putString("push_token", token).putString("push_device", device).putString("push_user", user)
                .putString("push_server", Tls.server(c)).putLong("push_last", last).apply();
        schedule(c);
    }

    /** Background check heartbeat: the service writes it on every tick, the status screen shows it. */
    static void alive(Context c) {
        p(c).edit().putLong("push_alive", System.currentTimeMillis()).apply();
    }

    static boolean batteryFree(Context c) {
        android.os.PowerManager pm = (android.os.PowerManager) c.getSystemService(Context.POWER_SERVICE);
        return pm != null && pm.isIgnoringBatteryOptimizations(c.getPackageName());
    }

    /**
     * Watchdog (app 1.2.0): an alarm that also fires while the phone sleeps (Doze, at most about every 9-15 min).
     * It checks the portal itself, so a notification arrives even when Android or the phone maker killed the
     * service, and then starts the service again. Re-armed every time.
     */
    static void armWatchdog(Context c, long inMs) {
        Context app = c.getApplicationContext();
        android.app.AlarmManager am = (android.app.AlarmManager) app.getSystemService(Context.ALARM_SERVICE);
        PendingIntent pi = PendingIntent.getBroadcast(app, 7, new Intent(app, WatchdogReceiver.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        am.cancel(pi);
        if (!registered(app) || "off".equals(mode(app))) return;
        am.setAndAllowWhileIdle(android.app.AlarmManager.ELAPSED_REALTIME_WAKEUP,
                android.os.SystemClock.elapsedRealtime() + inMs, pi);
    }

    static final long WATCHDOG_MS = 10 * 60 * 1000L;

    static void forget(Context c) {
        p(c).edit().remove("push_token").remove("push_user").remove("push_server").remove("push_last").apply();
        schedule(c);
    }

    static void setMode(Context c, String mode) {
        p(c).edit().putString("push_mode", mode).apply();
        schedule(c);
    }

    /** Starts / stops the background check to match the mode. */
    static void schedule(Context c) {
        Context app = c.getApplicationContext();
        JobScheduler js = (JobScheduler) app.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        boolean on = registered(app) && !"off".equals(mode(app));
        boolean instant = on && "instant".equals(mode(app));
        if (on) {  // the 15-minute job runs in both modes: in Instant mode it is a second safety net
            if (js.getPendingJob(JOB_ID) == null) {
                JobInfo job = new JobInfo.Builder(JOB_ID, new ComponentName(app, PushJob.class))
                        .setPeriodic(15 * 60 * 1000L)
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setPersisted(true)
                        .build();
                js.schedule(job);
            }
        } else {
            js.cancel(JOB_ID);
        }
        armWatchdog(app, WATCHDOG_MS);
        Intent svc = new Intent(app, PushService.class);
        if (instant) {
            try {
                if (Build.VERSION.SDK_INT >= 26) app.startForegroundService(svc);
                else app.startService(svc);
            } catch (Exception e) {
                // Android 12+ does not let a sleeping app start it (unless battery optimisation is off for the app):
                // the watchdog alarm and the 15-minute job keep checking and try again
            }
        } else {
            app.stopService(svc);
        }
    }

    static void channels(Context c) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        NotificationChannel a = new NotificationChannel(CH_ALERT, "Critical and approvals", NotificationManager.IMPORTANCE_HIGH);
        a.setDescription("Critical events and approval requests from the Baak SHOILI bell");
        a.enableLights(true);
        a.setLightColor(Color.RED);
        a.enableVibration(true);
        nm.createNotificationChannel(a);
        NotificationChannel n = new NotificationChannel(CH_NOTE, "Other notifications", NotificationManager.IMPORTANCE_DEFAULT);
        n.setDescription("Warnings, information and results from the Baak SHOILI bell");
        nm.createNotificationChannel(n);
        NotificationChannel w = new NotificationChannel(CH_WATCH, "Background check", NotificationManager.IMPORTANCE_MIN);
        w.setDescription("Shown while the app checks for notifications every 30 seconds");
        w.setShowBadge(false);
        nm.createNotificationChannel(w);
    }

    static PendingIntent open(Context c, String path, int req) {
        Intent i = new Intent(c, MainActivity.class);
        i.setAction("com.baak.sal.OPEN");
        i.putExtra("open", path);
        i.putExtra("nid", req);  // app 1.5.0: opening the notification also removes its centre pop-up
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return PendingIntent.getActivity(c, req, i, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    @SuppressWarnings("deprecation")
    static Notification.Builder builder(Context c, String channel) {
        return Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(c, channel) : new Notification.Builder(c);
    }

    static Notification watching(Context c) {
        channels(c);
        return builder(c, CH_WATCH)
                .setSmallIcon(R.drawable.ic_stat_bell)
                .setContentTitle("Baak SHOILI notifications on")
                .setContentText("Checking " + Tls.server(c).replaceFirst("^https?://", "") + " every 30 s")
                .setContentIntent(open(c, "/notifications", 2))
                .setOngoing(true)
                .setShowWhen(false)
                .setPriority(Notification.PRIORITY_MIN)
                .build();
    }

    /** One check (background thread). Returns false when the portal no longer knows this phone. */
    static boolean check(Context c) {
        SharedPreferences p = p(c);
        String token = p.getString("push_token", ""), server = p.getString("push_server", "");
        if (token.length() == 0 || server.length() == 0) return false;
        try {
            HttpURLConnection conn = Tls.open(c, server + "/api/app/notifications?after=" + p.getLong("push_last", 0));
            conn.setRequestProperty("Authorization", "Bearer " + token);
            conn.setRequestProperty("Accept", "application/json");
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(20000);
            int code = conn.getResponseCode();
            if (code == 401) {
                conn.disconnect();
                p.edit().remove("push_token").apply();
                return false;
            }
            if (code != 200) {
                conn.disconnect();
                return true;
            }
            InputStream in = conn.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] b = new byte[8192];
            int n;
            while ((n = in.read(b)) > 0 && buf.size() < 1 << 20) buf.write(b, 0, n);
            conn.disconnect();
            JSONObject j = new JSONObject(buf.toString("UTF-8"));
            long last = j.optLong("last", 0);
            JSONArray items = j.optJSONArray("items");
            long seen = p.getLong("push_last", 0);
            if (items != null) {
                for (int i = 0; i < items.length(); i++) {
                    JSONObject it = items.getJSONObject(i);
                    show(c, it, j.optInt("unread", 0));
                    seen = Math.max(seen, it.optLong("id"));
                }
            }
            // all shown: continue after the newest id (also read ones); 20 = more waiting, continue after those
            if (items == null || items.length() < 20) seen = Math.max(seen, last);
            p.edit().putLong("push_last", seen).putLong("push_checked", System.currentTimeMillis()).apply();
            Updater.maybeCheck(c);  // app self-update, at most every 6 hours
        } catch (Exception e) {
            // offline or server down: try again next time
        }
        return true;
    }

    private static void show(Context c, JSONObject it, int unread) {
        channels(c);
        String sev = it.optString("severity", "info");
        boolean alert = "critical".equals(sev) || "approval".equals(sev);
        int color = "critical".equals(sev) || "approval".equals(sev) ? Color.parseColor("#dc3545")
                : "warning".equals(sev) ? Color.parseColor("#e0a800")
                : "success".equals(sev) ? Color.parseColor("#198754") : Color.parseColor("#0d6efd");
        int id = (int) (it.optLong("id") % 1000000) + 10;
        String body = it.optString("body", "");
        Notification.Builder nb = builder(c, alert ? CH_ALERT : CH_NOTE)
                .setSmallIcon(R.drawable.ic_stat_bell)
                .setColor(color)
                .setContentTitle(it.optString("title", "Baak SHOILI"))
                .setContentText(body.length() > 0 ? body : sev)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setSubText(sev + (unread > 1 ? " · " + unread + " unread" : ""))
                .setContentIntent(open(c, it.optString("link", "/notifications"), id))
                .setAutoCancel(true)
                .setNumber(unread)
                .setGroup("baaksal")
                .setCategory(alert ? Notification.CATEGORY_ALARM : Notification.CATEGORY_MESSAGE);
        boolean popup = Popup.wanted(c, sev);
        if (popup) {  // app 1.5.0: a locked / sleeping phone opens the centre pop-up through the full-screen intent
            nb.setFullScreenIntent(PendingIntent.getActivity(c, 500000 + id, Popup.intent(c),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE), true);
        }
        if (Build.VERSION.SDK_INT < 26) {
            nb.setPriority(alert ? Notification.PRIORITY_HIGH : Notification.PRIORITY_DEFAULT);
            if (alert) nb.setDefaults(Notification.DEFAULT_ALL);
        }
        try {
            ((NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE)).notify(id, nb.build());
        } catch (SecurityException e) {
            // notifications not allowed (Android 13+ permission refused)
        }
        if (popup) Popup.add(c, it, id);  // in the middle of the screen, also over other apps (app 1.5.0)
    }

    static String status(Context c) {
        if (!registered(c)) return "not set up yet: sign in to the portal in the app";
        long at = p(c).getLong("push_checked", 0);
        String m = mode(c);
        long alive = p(c).getLong("push_alive", 0);
        boolean running = "instant".equals(m) && System.currentTimeMillis() - alive < 2 * INSTANT_MS + 5000;
        return ("off".equals(m) ? "off" : "instant".equals(m) ? "instant (every 30 s)" : "every 15 minutes")
                + " for " + p(c).getString("push_user", "?")
                + (at > 0 ? "\nLast check: " + android.text.format.DateFormat.format("yyyy-MM-dd HH:mm:ss", at) : "")
                + ("instant".equals(m) ? "\nBackground service: " + (running ? "running" : "not running now (the watchdog checks every 10-15 min and restarts it)") : "")
                + "\nPop-up in the middle of the screen: " + ("off".equals(Popup.mode(c)) ? "off"
                        : ("alert".equals(Popup.mode(c)) ? "critical and approvals" : "every notification")
                        + (Popup.overlayAllowed(c) ? ", over other apps allowed" : ", over other apps NOT allowed (only in the app and on the lock screen)"))
                + "\nBattery optimisation: " + (batteryFree(c) ? "off for this app (good)" : "ON: Android may stop the background check. Tap Battery settings")
                + (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                        != android.content.pm.PackageManager.PERMISSION_GRANTED ? "\nNotifications: NOT allowed. Tap App settings" : "");
    }
}
