package com.baak.sal;

import android.app.job.JobParameters;
import android.app.job.JobService;

/** "Every 15 minutes" mode: Android runs this about every 15 minutes (later when the phone sleeps deeply). */
public class PushJob extends JobService {
    @Override
    public boolean onStartJob(final JobParameters params) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                Push.check(PushJob.this);
                Push.schedule(PushJob.this);  // restarts the Instant service if it was stopped
                jobFinished(params, false);
            }
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
