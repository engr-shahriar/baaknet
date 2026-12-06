package com.baak.sal;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;

/** Result of an app self-update (Updater.install). */
public class UpdateReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String version = intent.getStringExtra("version");
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            // Android wants one tap (first update, or "install unknown apps" not yet allowed for this app)
            Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm == null) return;
            confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (MainActivity.visible) {
                try {
                    c.startActivity(confirm);
                    return;
                } catch (Exception ignored) { }
            }
            Updater.notify(c, "Baak SHOILI " + version + " is ready", "Tap to install the app update",
                    PendingIntent.getActivity(c, 5, confirm, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        } else if (status != PackageInstaller.STATUS_SUCCESS) {
            String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
            Tls.prefs(c).edit().putString("upd_status", "App update " + version + " not installed: " + msg).apply();
        }
    }
}
