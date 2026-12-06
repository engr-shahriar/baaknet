package com.baak.sal;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;

/** First screen: which Baak SHOILI portal to connect to. Checks /healthz and, for a self-signed certificate, asks once. */
public class SetupActivity extends Activity {
    static final String MIN_PORTAL = "3.4.0";

    private EditText urlBox;
    private TextView status;
    private Button go;

    private int dp(float v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(Color.parseColor("#070b18"));

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setPadding(dp(24), dp(40), dp(24), dp(24));

        // logo like the portal's: black box, waves, red বাক, SAL + tagline
        LinearLayout logo = new LinearLayout(this);
        logo.setOrientation(LinearLayout.VERTICAL);
        logo.setGravity(Gravity.CENTER_HORIZONTAL);
        logo.setPadding(dp(22), dp(16), dp(22), dp(16));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.BLACK);
        bg.setCornerRadius(dp(16));
        bg.setStroke(dp(1), Color.parseColor("#2b3350"));
        logo.setBackground(bg);
        ImageView waves = new ImageView(this);
        waves.setImageResource(R.drawable.logo_waves);
        logo.addView(waves, new LinearLayout.LayoutParams(dp(96), dp(96)));
        TextView sal = new TextView(this);
        sal.setText("SHOILI");
        sal.setTextColor(Color.WHITE);
        sal.setTypeface(Typeface.DEFAULT_BOLD);
        sal.setTextSize(28);
        sal.setGravity(Gravity.CENTER);
        logo.addView(sal);
        TextView tag = new TextView(this);
        tag.setText("HARDENING · ORCHESTRATION · INVENTORY · LIFECYCLE");
        tag.setTextColor(Color.parseColor("#34b3d8"));
        tag.setTypeface(Typeface.MONOSPACE);
        tag.setTextSize(9);
        tag.setLetterSpacing(0.12f);
        tag.setGravity(Gravity.CENTER);
        logo.addView(tag);
        box.addView(logo, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        TextView title = new TextView(this);
        title.setText("Baak — Network Management");
        title.setTextColor(Color.parseColor("#e7ecf6"));
        title.setTextSize(18);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, dp(24), 0, dp(4));
        box.addView(title);

        TextView hint = new TextView(this);
        hint.setText("Address of your Baak SHOILI portal, as you open it in a browser.");
        hint.setTextColor(Color.parseColor("#a7b0c8"));
        hint.setTextSize(14);
        hint.setGravity(Gravity.CENTER);
        hint.setPadding(0, 0, 0, dp(16));
        box.addView(hint);

        urlBox = new EditText(this);
        urlBox.setSingleLine(true);
        urlBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        urlBox.setImeOptions(EditorInfo.IME_ACTION_GO);
        urlBox.setHint("https://portal.example.com:14135");
        urlBox.setHintTextColor(Color.parseColor("#5d6784"));
        urlBox.setTextColor(Color.WHITE);
        GradientDrawable fb = new GradientDrawable();
        fb.setColor(Color.parseColor("#050914"));
        fb.setCornerRadius(dp(10));
        fb.setStroke(dp(1), Color.parseColor("#263050"));
        urlBox.setBackground(fb);
        urlBox.setPadding(dp(14), dp(12), dp(14), dp(12));
        String cur = Tls.server(this);
        urlBox.setText(cur.length() > 0 ? cur : "https://");
        urlBox.setSelection(urlBox.getText().length());
        urlBox.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override
            public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
                connect();
                return true;
            }
        });
        box.addView(urlBox, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        go = new Button(this);
        go.setText("Connect");
        go.setTextColor(Color.WHITE);
        go.setAllCaps(false);
        go.setTextSize(16);
        GradientDrawable gb = new GradientDrawable();
        gb.setColor(Color.parseColor("#5146e5"));
        gb.setCornerRadius(dp(10));
        go.setBackground(gb);
        LinearLayout.LayoutParams glp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(50));
        glp.topMargin = dp(14);
        go.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                connect();
            }
        });
        box.addView(go, glp);

        status = new TextView(this);
        status.setTextColor(Color.parseColor("#a7b0c8"));
        status.setTextSize(13);
        status.setGravity(Gravity.CENTER);
        status.setPadding(0, dp(14), 0, 0);
        box.addView(status);

        TextView by = new TextView(this);
        by.setText("App " + BuildInfo.VERSION + " · github.com/engr-shahriar");
        by.setTextColor(Color.parseColor("#5d6784"));
        by.setTextSize(11);
        by.setGravity(Gravity.CENTER);
        by.setPadding(0, dp(32), 0, 0);
        box.addView(by);

        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(Color.parseColor("#070b18"));
        sv.addView(box);
        setContentView(sv);
    }

    private static String normalize(String raw) {
        String s = raw.trim();
        if (s.length() == 0 || s.equals("https://") || s.equals("http://")) return "";
        if (!s.matches("(?i)^https?://.*")) s = "https://" + s;
        Uri u = Uri.parse(s);
        if (u.getHost() == null || u.getHost().length() == 0) return "";
        String out = u.getScheme().toLowerCase() + "://" + u.getHost().toLowerCase();
        if (u.getPort() > 0) out += ":" + u.getPort();
        return out;
    }

    private void connect() {
        final String url = normalize(urlBox.getText().toString());
        if (url.length() == 0) {
            status.setText("Type the portal address, e.g. https://portal.example.com:14135");
            return;
        }
        go.setEnabled(false);
        status.setText("Connecting to " + url + " …");
        new Thread(new Runnable() {
            @Override
            public void run() {
                check(url);
            }
        }).start();
    }

    /** Background thread: GET /healthz. */
    private void check(final String url) {
        String err;
        try {
            HttpURLConnection c = Tls.open(this, url + "/healthz");
            c.setRequestProperty("Accept", "application/json");
            int code = c.getResponseCode();
            InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while (in != null && (n = in.read(b)) > 0 && buf.size() < 65536) buf.write(b, 0, n);
            c.disconnect();
            String version = "";
            try {
                JSONObject j = new JSONObject(buf.toString("UTF-8"));
                if (!"ok".equals(j.optString("status"))) throw new Exception("not ok");
                version = j.optString("version", "");
            } catch (Exception e) {
                throw new Exception("This address answers, but it is not a Baak SHOILI portal (HTTP " + code + ").");
            }
            final String v = version;
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    done(url, v);
                }
            });
            return;
        } catch (final Exception e) {
            final Tls.Untrusted u = Tls.untrusted(e);
            if (u != null && u.cert != null) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        askTrust(url, u);
                    }
                });
                return;
            }
            err = e.getMessage() == null ? e.toString() : e.getMessage();
        }
        final String msg = err;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                go.setEnabled(true);
                status.setText("Could not connect: " + msg);
            }
        });
    }

    private void askTrust(final String url, final Tls.Untrusted u) {
        go.setEnabled(true);
        status.setText("");
        new AlertDialog.Builder(this)
                .setTitle("Certificate not trusted")
                .setMessage(Uri.parse(url).getHost() + " uses a certificate that this phone does not trust "
                        + "(usually the portal's own self-signed certificate).\n\nTrust it only if the fingerprint "
                        + "matches the portal's (on the server: openssl x509 -in /opt/baaknet/certs/portal.crt "
                        + "-noout -fingerprint -sha256).\n\n" + Tls.describe(u.cert))
                .setPositiveButton("Trust", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        Tls.savePin(SetupActivity.this, Tls.hostPort(Uri.parse(url)), Tls.fingerprint(u.cert));
                        connect();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void done(String url, String version) {
        go.setEnabled(true);
        Tls.prefs(this).edit().putString("server", url).putString("portal_version", version).apply();
        if (version.length() > 0 && compare(version, MIN_PORTAL) < 0) {
            android.widget.Toast.makeText(this, "Portal " + version + ": Google sign-in and downloads in the app need portal "
                    + MIN_PORTAL + " or newer. Password sign-in works.", android.widget.Toast.LENGTH_LONG).show();
        }
        Intent i = new Intent(this, MainActivity.class);
        i.putExtra("fresh", true);
        i.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP);
        startActivity(i);
        finish();
    }

    static int compare(String a, String b) {
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int p = i < x.length ? num(x[i]) : 0, q = i < y.length ? num(y[i]) : 0;
            if (p != q) return p < q ? -1 : 1;
        }
        return 0;
    }

    private static int num(String s) {
        try {
            return Integer.parseInt(s.replaceAll("[^0-9].*$", ""));
        } catch (Exception e) {
            return 0;
        }
    }
}
