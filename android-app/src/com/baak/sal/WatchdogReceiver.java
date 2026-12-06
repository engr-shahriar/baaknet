package com.baak.sal;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Watchdog alarm (app 1.2.0): check the portal now, then make sure the background check runs again. */
public class WatchdogReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(final Context c, Intent intent) {
        final PendingResult done = goAsync();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Push.check(c);
                    Push.schedule(c);  // restarts the service and re-arms this alarm
                } finally {
                    done.finish();
                }
            }
        }).start();
    }
}
