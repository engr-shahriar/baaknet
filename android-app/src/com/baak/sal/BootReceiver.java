package com.baak.sal;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Starts the background check again after a restart of the phone or an app update. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        Push.schedule(c);
    }
}
