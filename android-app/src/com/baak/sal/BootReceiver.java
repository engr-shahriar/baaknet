package com.baak.sal;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Starts the background check again after a restart of the phone or an app update. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        Push.schedule(c);
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction())) {  // after a self-update (or a manual one)
            Tls.prefs(c).edit().putString("upd_status", "Updated to " + BuildInfo.VERSION).remove("upd_pending").apply();
            Updater.notify(c, "Baak SHOILI updated", "The app is now version " + BuildInfo.VERSION, null);
        }
    }
}
