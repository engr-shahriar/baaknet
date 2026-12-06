package com.baak.sal;

import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;

/** "Instant" mode: checks every 30 s. Android requires a visible (silent, minimised) notification while it runs. */
public class PushService extends Service {
    private HandlerThread thread;
    private Handler handler;
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            if (!Push.registered(PushService.this) || !"instant".equals(Push.mode(PushService.this))
                    || !Push.check(PushService.this)) {
                stopSelf();
                return;
            }
            Push.alive(PushService.this);
            handler.postDelayed(this, Push.INSTANT_MS);
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(Push.WATCH_ID, Push.watching(this), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(Push.WATCH_ID, Push.watching(this));
        }
        thread = new HandlerThread("baaksal-push");
        thread.start();
        handler = new Handler(thread.getLooper());
        handler.post(tick);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    /** Swiped away from the recent apps: come back in a minute (some phones stop the service with the app). */
    @Override
    public void onTaskRemoved(Intent rootIntent) {
        Push.armWatchdog(this, 60 * 1000L);
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        if (Push.registered(this) && "instant".equals(Push.mode(this))) Push.armWatchdog(this, 60 * 1000L);
        if (handler != null) handler.removeCallbacksAndMessages(null);
        if (thread != null) thread.quitSafely();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
