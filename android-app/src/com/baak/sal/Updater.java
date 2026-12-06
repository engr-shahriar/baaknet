package com.baak.sal;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Self-update (app 1.3.0), like the agent: the portal serves the newest APK (GET /api/app/version).
 * When its version code is higher, the app downloads it, checks the SHA-256 and installs it with PackageInstaller.
 * Android always asks the first time (and when the app may not install apps yet); on Android 12+ later updates
 * install without a question, because the app itself is then the installer. Android accepts only an APK signed
 * with the same key, so a wrong file can never replace the app.
 */
final class Updater {
    private Updater() { }

    static final long EVERY_MS = 6 * 60 * 60 * 1000L;
    static final String CH = "update";
    private static volatile boolean busy = false;

    private static SharedPreferences p(Context c) {
        return Tls.prefs(c);
    }

    /** Background: at most every 6 hours. */
    static void maybeCheck(Context c) {
        if (System.currentTimeMillis() - p(c).getLong("upd_checked", 0) < EVERY_MS) return;
        check(c, false);
    }

    static void checkAsync(final Context c, final boolean interactive) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                check(c.getApplicationContext(), interactive);
            }
        }).start();
    }

    private static void say(final Context c, final boolean interactive, final String msg) {
        p(c).edit().putString("upd_status", msg).apply();
        if (!interactive) return;
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(c, msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    /** Runs on a background thread. */
    static void check(Context c, boolean interactive) {
        String server = Tls.server(c);
        if (server.length() == 0 || busy) return;
        busy = true;
        try {
            p(c).edit().putLong("upd_checked", System.currentTimeMillis()).apply();
            HttpURLConnection conn = Tls.open(c, server + "/api/app/version");
            conn.setRequestProperty("Accept", "application/json");
            int code = conn.getResponseCode();
            if (code == 404) {
                conn.disconnect();
                say(c, interactive, "This portal has no app update to offer (portal older than 3.26 or no APK on it).");
                return;
            }
            if (code != 200) throw new Exception("HTTP " + code);
            JSONObject j = new JSONObject(read(conn.getInputStream(), 65536));
            conn.disconnect();
            int newCode = j.optInt("code", 0);
            String version = j.optString("version", "?");
            if (newCode <= BuildInfo.CODE) {
                say(c, interactive, "The app is up to date (" + BuildInfo.VERSION + ").");
                return;
            }
            say(c, interactive, "Downloading app " + version + " …");
            File apk = new File(c.getCacheDir(), "update.apk");
            String sha = download(c, server + j.getString("url"), apk);
            if (!sha.equalsIgnoreCase(j.optString("sha256", ""))) {
                apk.delete();
                throw new Exception("checksum does not match, not installed");
            }
            install(c, apk, version);
            say(c, interactive, "Installing app " + version + " …");
        } catch (Exception e) {
            say(c, interactive, "App update failed: " + e.getMessage());
        } finally {
            busy = false;
        }
    }

    private static String read(InputStream in, int max) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0 && buf.size() < max) buf.write(b, 0, n);
        in.close();
        return buf.toString("UTF-8");
    }

    /** Downloads to `to` and returns the lowercase hex SHA-256. */
    private static String download(Context c, String url, File to) throws Exception {
        HttpURLConnection conn = Tls.open(c, url);
        if (conn.getResponseCode() != 200) throw new Exception("download HTTP " + conn.getResponseCode());
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        InputStream in = conn.getInputStream();
        OutputStream out = new FileOutputStream(to);
        byte[] b = new byte[65536];
        int n;
        long total = 0;
        while ((n = in.read(b)) > 0) {
            out.write(b, 0, n);
            md.update(b, 0, n);
            total += n;
            if (total > 100L * 1024 * 1024) throw new Exception("file too large");
        }
        out.close();
        in.close();
        conn.disconnect();
        StringBuilder sb = new StringBuilder();
        for (byte x : md.digest()) sb.append(String.format(Locale.ROOT, "%02x", x & 0xff));
        return sb.toString();
    }

    private static void install(Context c, File apk, String version) throws Exception {
        PackageInstaller pi = c.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(c.getPackageName());
        if (Build.VERSION.SDK_INT >= 31) params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        int id = pi.createSession(params);
        PackageInstaller.Session s = pi.openSession(id);
        try {
            OutputStream out = s.openWrite("baaksal.apk", 0, apk.length());
            InputStream in = new FileInputStream(apk);
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) > 0) out.write(b, 0, n);
            in.close();
            s.fsync(out);
            out.close();
            Intent done = new Intent(c, UpdateReceiver.class).putExtra("version", version);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
            s.commit(PendingIntent.getBroadcast(c, id, done, flags).getIntentSender());
        } catch (Exception e) {
            s.abandon();
            throw e;
        } finally {
            s.close();
        }
        p(c).edit().putString("upd_pending", version).apply();
    }

    static void notify(Context c, String title, String text, PendingIntent tap) {
        if (Build.VERSION.SDK_INT >= 26) {
            android.app.NotificationChannel ch = new android.app.NotificationChannel(CH, "App updates", NotificationManager.IMPORTANCE_DEFAULT);
            ((NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE)).createNotificationChannel(ch);
        }
        Notification.Builder nb = Push.builder(c, CH).setSmallIcon(R.drawable.ic_stat_bell)
                .setContentTitle(title).setContentText(text).setAutoCancel(true);
        if (tap != null) nb.setContentIntent(tap);
        try {
            ((NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE)).notify(3, nb.build());
        } catch (SecurityException ignored) { }
    }

    static String status(Context c) {
        long at = p(c).getLong("upd_checked", 0);
        return "App " + BuildInfo.VERSION + " (code " + BuildInfo.CODE + ")"
                + (at > 0 ? "\nLast update check: " + android.text.format.DateFormat.format("yyyy-MM-dd HH:mm", at) : "")
                + "\n" + p(c).getString("upd_status", "")
                + "\n\nThe app checks the portal for a newer version every 6 hours and installs it by itself.";
    }
}
