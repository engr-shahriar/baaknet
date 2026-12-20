package com.baak.sal;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.net.URLEncoder;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;

/** The portal in a WebView. Sessions, terminals and pages are the portal's own; this class adds what a WebView lacks. */
public class MainActivity extends Activity {
    private static final int FILE_CHOOSER = 11;

    private WebView web;
    private ProgressBar bar;
    private FrameLayout root;
    private View errorView;
    private View customView;
    private WebChromeClient.CustomViewCallback customCallback;
    private ValueCallback<Uri[]> fileCallback;
    private Downloads downloads;
    private String server = "";
    private volatile String pageUrl = "";
    private final Set<String> askingTrust = new HashSet<>();
    private long backAt = 0;
    static volatile boolean visible = false;
    private Chrome chrome;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        server = Tls.server(this);
        if (server.length() == 0) {
            startActivity(new Intent(this, SetupActivity.class));
            finish();
            return;
        }
        downloads = new Downloads(this);
        root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#070b18"));
        web = new WebView(this);
        root.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        FrameLayout.LayoutParams blp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(4));
        blp.gravity = Gravity.TOP;
        root.addView(bar, blp);
        setContentView(root);
        setupWebView();
        if (saved != null) web.restoreState(saved);
        if (!handleIntent(getIntent()) && !openFromNotification(getIntent()) && (saved == null || web.getUrl() == null)) {
            web.loadUrl(server + "/");
        }
        Push.channels(this);
        Push.schedule(this);
        Updater.checkAsync(this, false);  // on every app start, so updates arrive quickly
    }

    private int dp(float v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void setupWebView() {
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setSupportZoom(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(false);
        s.setTextZoom(100);
        s.setSupportMultipleWindows(false);  // target=_blank opens in the same view
        s.setUserAgentString(s.getUserAgentString() + " BaakSALApp/" + BuildInfo.VERSION);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(web, false);
        web.addJavascriptInterface(new Bridge(), "BaakSALApp");
        web.setWebViewClient(new Client());
        chrome = new Chrome();
        web.setWebChromeClient(chrome);
        web.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition, String mimetype, long length) {
                if (url.startsWith("blob:") || url.startsWith("data:")) return;  // the page hands these over itself
                downloads.fromUrl(url, userAgent, contentDisposition, mimetype);
            }
        });
    }

    // ------------------------------------------------------------------ navigation
    private boolean sameServer(Uri u) {
        Uri s = Uri.parse(server);
        return u.getScheme() != null && u.getScheme().equalsIgnoreCase(s.getScheme())
                && Tls.hostPort(u).equals(Tls.hostPort(s));
    }

    private class Client extends WebViewClient {
        // Android 7+ calls this one (no @Override: the app compiles against the API 23 stubs)
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
            return route(req.getUrl());
        }

        @Override
        @SuppressWarnings("deprecation")
        public boolean shouldOverrideUrlLoading(WebView view, String url) {
            return route(Uri.parse(url));
        }

        @Override
        public void onPageStarted(WebView view, String url, Bitmap favicon) {
            pageUrl = url;
            if (signOutPage(url)) Push.forget(MainActivity.this);  // signed out by hand: no automatic sign-in
            bar.setVisibility(View.VISIBLE);
            hideError();
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            pageUrl = url;
            bar.setVisibility(View.GONE);
            CookieManager.getInstance().flush();
            resumeIfSignedOut(url);
        }

        @Override
        public void doUpdateVisitedHistory(WebView view, String url, boolean isReload) {
            pageUrl = url;
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
            if (req.isForMainFrame()) showError(String.valueOf(err.getDescription()));
        }

        @Override
        public void onReceivedSslError(WebView view, final SslErrorHandler handler, SslError error) {
            final X509Certificate cert = Tls.fromWebView(error.getCertificate());
            final Uri u = Uri.parse(error.getUrl());
            final String hp = Tls.hostPort(u);
            final String fp = cert == null ? "" : Tls.fingerprint(cert);
            if (fp.length() > 0 && fp.equals(Tls.pin(MainActivity.this, hp))) {
                handler.proceed();
                return;
            }
            if (cert == null || askingTrust.contains(hp)) {  // no certificate to show, or already asking
                handler.cancel();
                return;
            }
            askingTrust.add(hp);
            new AlertDialog.Builder(MainActivity.this)
                    .setTitle("Certificate not trusted")
                    .setMessage(u.getHost() + " uses a certificate that this phone does not trust"
                            + (Tls.pin(MainActivity.this, hp).length() > 0 ? ", and it is NOT the one you trusted before" : "")
                            + ".\n\n" + Tls.describe(cert))
                    .setPositiveButton("Trust", new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface d, int w) {
                            Tls.savePin(MainActivity.this, hp, fp);
                            handler.proceed();
                        }
                    })
                    .setNegativeButton("Cancel", new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface d, int w) {
                            handler.cancel();
                        }
                    })
                    .setOnDismissListener(new DialogInterface.OnDismissListener() {
                        @Override
                        public void onDismiss(DialogInterface d) {
                            askingTrust.remove(hp);
                        }
                    })
                    .setCancelable(false)
                    .show();
        }
    }

    /** true = handled here (not loaded in the WebView). */
    private boolean route(Uri u) {
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase();
        if (scheme.equals("baaksal")) {
            handleIntent(new Intent(Intent.ACTION_VIEW, u));
            return true;
        }
        if (sameServer(u)) {
            String p = u.getPath() == null ? "" : u.getPath();
            if (p.equals("/auth/google")) {  // Google refuses sign-in inside an app
                googleSignIn();
                return true;
            }
            return false;
        }
        if (u.getHost() != null && u.getHost().endsWith("accounts.google.com")) {
            googleSignIn();
            return true;
        }
        if (scheme.equals("http") || scheme.equals("https") || scheme.equals("mailto") || scheme.equals("tel")) {
            try {  // links to other sites open in the phone's browser / apps
                startActivity(new Intent(Intent.ACTION_VIEW, u));
            } catch (ActivityNotFoundException e) {
                Toast.makeText(this, "No app opens " + u, Toast.LENGTH_SHORT).show();
            }
            return true;
        }
        return true;
    }

    // ------------------------------------------------------------------ stay signed in (app 1.4.0, portal 3.45.0)
    // The portal's login cookie ends after some hours without use. When the app lands on the sign-in page while it
    // still holds this phone's device token, it signs itself in again with POST /auth/app/resume. Only a sign-out
    // by hand (/logout, the app menu's "Clear app data") or removing the phone on the Account page ends that.
    private long resumeAt = 0;

    private boolean signOutPage(String url) {
        try {
            Uri u = Uri.parse(url);
            return sameServer(u) && "/logout".equals(u.getPath());
        } catch (Exception e) {
            return false;
        }
    }

    private void resumeIfSignedOut(String url) {
        Uri u;
        try {
            u = Uri.parse(url);
        } catch (Exception e) {
            return;
        }
        if (!sameServer(u) || !"/login".equals(u.getPath())) return;
        if ("0".equals(u.getQueryParameter("app_resume"))) {  // the portal no longer knows this phone
            Push.forget(this);
            return;
        }
        String token = Tls.prefs(this).getString("push_token", "");
        if (token.length() == 0 || !server.equals(Tls.prefs(this).getString("push_server", ""))) return;
        long now = System.currentTimeMillis();
        if (now - resumeAt < 60000L) return;  // at most once a minute, so a failing portal cannot loop
        resumeAt = now;
        try {
            web.postUrl(server + "/auth/app/resume", ("token=" + URLEncoder.encode(token, "UTF-8")).getBytes("UTF-8"));
        } catch (Exception ignored) { }
    }

    // ------------------------------------------------------------------ Google sign-in in the phone's browser
    private static String b64url(byte[] b) {
        return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    void googleSignIn() {
        try {
            byte[] r = new byte[32];
            new SecureRandom().nextBytes(r);
            String verifier = b64url(r);
            String challenge = b64url(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes("US-ASCII")));
            Tls.prefs(this).edit().putString("verifier", verifier).putLong("verifier_at", System.currentTimeMillis()).apply();
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(server + "/auth/app/google?challenge=" + challenge));
            Bundle extras = new Bundle();
            extras.putBinder("android.support.customtabs.extra.SESSION", null);  // Chrome Custom Tab
            i.putExtras(extras);
            i.putExtra("android.support.customtabs.extra.TOOLBAR_COLOR", Color.parseColor("#0f4c5c"));
            startActivity(i);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "Google sign-in needs a web browser (Chrome) on this phone", Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, "Google sign-in failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    /** baaksal://auth?code=... from the browser: sign in inside the app. */
    private boolean handleIntent(Intent intent) {
        if (intent == null || intent.getData() == null || !"baaksal".equals(intent.getData().getScheme())) return false;
        Uri d = intent.getData();
        intent.setData(null);
        String code = d.getQueryParameter("code");
        String verifier = Tls.prefs(this).getString("verifier", "");
        long at = Tls.prefs(this).getLong("verifier_at", 0);
        Tls.prefs(this).edit().remove("verifier").remove("verifier_at").apply();
        if (code == null || verifier.length() == 0 || System.currentTimeMillis() - at > 15 * 60 * 1000L) {
            Toast.makeText(this, "That sign-in was not started here, or it is too old. Try again.", Toast.LENGTH_LONG).show();
            return false;
        }
        try {
            web.loadUrl(server + "/auth/app/redeem?code=" + URLEncoder.encode(code, "UTF-8")
                    + "&verifier=" + URLEncoder.encode(verifier, "UTF-8"));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (web != null && !handleIntent(intent)) openFromNotification(intent);
    }

    /** A tapped notification: open its page (portal paths only). */
    private boolean openFromNotification(Intent intent) {
        String path = intent == null ? null : intent.getStringExtra("open");
        if (path == null || !path.startsWith("/") || path.startsWith("//")) return false;
        intent.removeExtra("open");
        if (intent.hasExtra("nid")) Popup.dropNotification(this, intent.getIntExtra("nid", 0));
        web.loadUrl(server + path);
        return true;
    }

    // ------------------------------------------------------------------ page <-> app
    private boolean fromServer() {
        try {
            return sameServer(Uri.parse(pageUrl));
        } catch (Exception e) {
            return false;
        }
    }

    /** window.BaakSALApp in the portal's pages (see portal static/app.js, login.html, sutra-console.js). */
    private class Bridge {
        // ---- push notifications (portal 3.6.0, static/app.js)
        @JavascriptInterface
        public boolean pushRegistered(String user) {
            return Push.registered(MainActivity.this) && user != null
                    && user.equalsIgnoreCase(Tls.prefs(MainActivity.this).getString("push_user", ""))
                    && server.equals(Tls.prefs(MainActivity.this).getString("push_server", ""));
        }

        @JavascriptInterface
        public void pushRegister(String token, String device, String user, String last) {
            if (!fromServer()) return;
            long l = 0;
            try {
                l = Long.parseLong(last);
            } catch (Exception ignored) { }
            Push.register(MainActivity.this, token, device, user, l);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    askNotificationPermission();
                }
            });
        }

        @JavascriptInterface
        public String deviceName() {
            String m = android.os.Build.MODEL, b = android.os.Build.MANUFACTURER;
            return (m.toLowerCase().startsWith(b.toLowerCase()) ? m : b + " " + m) + " (Android " + android.os.Build.VERSION.RELEASE + ")";
        }

        @JavascriptInterface
        public String deviceId() {
            return Tls.prefs(MainActivity.this).getString("push_device", "");
        }

        @JavascriptInterface
        public String version() {
            return BuildInfo.VERSION;
        }

        @JavascriptInterface
        public void googleSignIn() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    MainActivity.this.googleSignIn();
                }
            });
        }

        @JavascriptInterface
        public void changeServer() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    openSetup();
                }
            });
        }

        @JavascriptInterface
        public void menu() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    showMenu();
                }
            });
        }

        @JavascriptInterface
        public void toast(final String msg) {
            downloads.toast(msg);
        }

        @JavascriptInterface
        public void setClipboard(String text) {
            if (!fromServer()) return;
            ClipboardManager cb = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cb.setPrimaryClip(ClipData.newPlainText("Baak SHOILI", text));
        }

        @JavascriptInterface
        public String getClipboard() {
            if (!fromServer()) return "";
            ClipboardManager cb = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            ClipData c = cb.getPrimaryClip();
            if (c == null || c.getItemCount() == 0) return "";
            CharSequence t = c.getItemAt(0).coerceToText(MainActivity.this);
            return t == null ? "" : t.toString();
        }

        @JavascriptInterface
        public String downloadBegin(String name, String mime, double size) {
            return fromServer() ? downloads.begin(name, mime) : "";
        }

        @JavascriptInterface
        public void downloadChunk(String id, String b64) {
            downloads.chunk(id, b64);
        }

        @JavascriptInterface
        public void downloadEnd(String id) {
            downloads.end(id);
        }

        @JavascriptInterface
        public void downloadFail(String id, String msg) {
            downloads.fail(id, msg);
        }
    }

    private void showMenu() {
        final String[] items = {"Reload", "Home (dashboard)", "Notifications on this phone…", "App update…", "Change server", "Sign out and clear app data", "About the app"};
        new AlertDialog.Builder(this)
                .setTitle("Baak SHOILI app")
                .setItems(items, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0) web.reload();
                        else if (which == 1) web.loadUrl(server + "/");
                        else if (which == 2) pushSettings();
                        else if (which == 3) updateDialog();
                        else if (which == 4) openSetup();
                        else if (which == 5) clearData();
                        else about();
                    }
                })
                .show();
    }

    private void about() {
        new AlertDialog.Builder(this)
                .setTitle("বাক SHOILI · System Hardening, Orchestration, Inventory & Lifecycle Integration")
                .setMessage("Android app " + BuildInfo.VERSION + "\nServer: " + server
                        + "\nPortal version: " + Tls.prefs(this).getString("portal_version", "?")
                        + "\n\nDeveloped by github.com/engr-shahriar · linkedin.com/in/engrshahriar")
                .setPositiveButton("OK", null)
                .show();
    }

    private void askNotificationPermission() {
        if (android.os.Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 8);  // battery question follows
        } else {
            firstBatteryQuestion();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        if (requestCode == 8) firstBatteryQuestion();
    }

    /** Once after sign-in: without this Android stops the background check while the app is closed. */
    private void firstBatteryQuestion() {
        if (Tls.prefs(this).getBoolean("battery_asked", false) || "off".equals(Push.mode(this)) || Push.batteryFree(this)) return;
        Tls.prefs(this).edit().putBoolean("battery_asked", true).apply();
        new AlertDialog.Builder(this)
                .setTitle("Notifications while the app is closed")
                .setMessage("To show reminders and alerts when Baak SHOILI is closed, Android must let the app run in the "
                        + "background. On the next screen choose Allow.\n\nSome phones (Xiaomi, Samsung, Oppo, Vivo, Huawei) "
                        + "also need Autostart or Battery: No restrictions for Baak SHOILI in the phone settings.")
                .setPositiveButton("Continue", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        askBatteryExemption();
                    }
                })
                .setNegativeButton("Not now", null)
                .show();
    }

    // ------------------------------------------------------------------ centre pop-up (app 1.5.0)
    /** Once, after the battery question: Android shows a background app's window only with "Display over other apps". */
    private void firstPopupQuestion() {
        if (!Push.registered(this) || !Tls.prefs(this).getBoolean("battery_asked", false)
                || Tls.prefs(this).getBoolean("popup_asked", false) || "off".equals(Popup.mode(this))
                || Popup.overlayAllowed(this)) return;
        Tls.prefs(this).edit().putBoolean("popup_asked", true).apply();
        new AlertDialog.Builder(this)
                .setTitle("Pop-up in the middle of the screen")
                .setMessage("Reminders and alerts can pop up in the middle of the screen, also while you use other apps. "
                        + "Android needs \"Display over other apps\" for that: on the next screen switch it on for Baak SHOILI.\n\n"
                        + "Xiaomi / Redmi phones also need \"Display pop-up windows while running in the background\" under "
                        + "App settings -> Other permissions." + RESTRICTED_HINT)
                .setPositiveButton("Continue", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        askOverlay();
                    }
                })
                .setNeutralButton("App info", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        openAppSettings();
                    }
                })
                .setNegativeButton("Not now", null)
                .show();
    }

    // Android 13+ blocks "Display over other apps" for apps installed from a file ("App was denied access")
    // until the user allows restricted settings on the app's info page.
    static final String RESTRICTED_HINT = android.os.Build.VERSION.SDK_INT >= 33
            ? "\n\nIf Android says \"App was denied access\" (restricted setting): tap Close, open App info "
              + "(button below or Settings -> Apps -> Baak SHOILI), tap the ⋮ menu at the top right -> "
              + "\"Allow restricted settings\", confirm, then come back here and switch it on again."
            : "";

    private void askOverlay() {
        try {
            startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + getPackageName())));
        } catch (Exception e) {
            openAppSettings();
        }
    }

    private void overlayHelp() {
        if (Popup.overlayAllowed(this)) {
            askOverlay();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Display over other apps")
                .setMessage("On the next screen switch on \"Display over other apps\" for Baak SHOILI." + RESTRICTED_HINT)
                .setPositiveButton("Continue", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        askOverlay();
                    }
                })
                .setNeutralButton("App info", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        openAppSettings();
                    }
                })
                .setNegativeButton("Not now", null)
                .show();
    }

    private void popupSettings() {
        final String[] modes = {"all", "alert", "off"};
        String[] labels = {"Every notification and reminder", "Only critical alerts and approvals", "Off (normal notifications only)"};
        int cur = java.util.Arrays.asList(modes).indexOf(Popup.mode(this));
        new AlertDialog.Builder(this)
                .setTitle("Pop-up in the middle of the screen")
                .setSingleChoiceItems(labels, cur, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        Popup.setMode(MainActivity.this, modes[which]);
                        d.dismiss();
                        if (!"off".equals(modes[which]) && !Popup.overlayAllowed(MainActivity.this)) overlayHelp();
                    }
                })
                .setNeutralButton(Popup.overlayAllowed(this) ? "Over other apps: allowed" : "Allow over other apps",
                        new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        overlayHelp();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void updateDialog() {
        new AlertDialog.Builder(this).setTitle("App update")
                .setMessage(Updater.status(this))
                .setPositiveButton("Check now", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        Updater.checkAsync(MainActivity.this, true);
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void openAppSettings() {
        try {
            startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + getPackageName())));
        } catch (Exception ignored) { }
    }

    private void showPushStatus() {
        new AlertDialog.Builder(this).setTitle("Notifications")
                .setMessage(Push.status(this)
                        + "\n\nThe bell's notifications of the signed-in user appear here, also while the app is closed. "
                        + "If they only come when you open the app: allow Battery settings, and on Xiaomi / Samsung / Oppo / "
                        + "Vivo / Huawei phones also Autostart or No restrictions under App settings. Remove a phone under Account on the portal.")
                .setPositiveButton("OK", null)
                .setNeutralButton("Battery settings", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        if (Push.batteryFree(MainActivity.this)) {
                            try {
                                startActivity(new Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                            } catch (Exception e) {
                                openAppSettings();
                            }
                        } else {
                            askBatteryExemption();
                        }
                    }
                })
                .setNegativeButton("App settings", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        openAppSettings();
                    }
                })
                .show();
    }

    private void pushSettings() {
        final String[] modes = {"instant", "15min", "off"};
        String[] labels = {"Instant: checks every 30 s (shows a small silent notification)",
                "Every 15 minutes: saves battery", "Off"};
        int cur = java.util.Arrays.asList(modes).indexOf(Push.mode(this));
        new AlertDialog.Builder(this)
                .setTitle("Notifications on this phone")
                .setSingleChoiceItems(labels, cur, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        Push.setMode(MainActivity.this, modes[which]);
                        d.dismiss();
                        if (!"off".equals(modes[which])) {
                            askNotificationPermission();
                            if ("instant".equals(modes[which])) askBatteryExemption();
                        }
                    }
                })
                .setNeutralButton("Status", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        showPushStatus();
                    }
                })
                .setPositiveButton("Pop-up…", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        popupSettings();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    /** Instant mode works best when Android does not put the app to sleep. */
    private void askBatteryExemption() {
        android.os.PowerManager pm = (android.os.PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm.isIgnoringBatteryOptimizations(getPackageName())) return;
        try {
            Intent i = new Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + getPackageName()));
            startActivity(i);
        } catch (Exception ignored) { }
    }

    private void clearData() {
        Push.forget(this);
        CookieManager.getInstance().removeAllCookies(null);
        CookieManager.getInstance().flush();
        web.clearCache(true);
        web.clearHistory();
        web.loadUrl(server + "/logout");
    }

    private void openSetup() {
        startActivity(new Intent(this, SetupActivity.class));
    }

    // ------------------------------------------------------------------ error screen
    private void showError(String why) {
        hideError();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setPadding(dp(28), dp(28), dp(28), dp(28));
        box.setBackgroundColor(Color.parseColor("#070b18"));
        box.setClickable(true);
        TextView t = new TextView(this);
        t.setText("Cannot reach the Baak SHOILI portal\n\n" + server + "\n" + why);
        t.setTextColor(Color.parseColor("#e7ecf6"));
        t.setTextSize(15);
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        Button retry = new Button(this);
        retry.setText("Try again");
        retry.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hideError();
                String u = web.getUrl();
                web.loadUrl(u != null && u.startsWith("http") ? u : server + "/");
            }
        });
        box.addView(retry);
        Button change = new Button(this);
        change.setText("Change server");
        change.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openSetup();
            }
        });
        box.addView(change);
        errorView = box;
        root.addView(box, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void hideError() {
        if (errorView != null) {
            root.removeView(errorView);
            errorView = null;
        }
    }

    // ------------------------------------------------------------------ uploads, full screen, progress
    private class Chrome extends WebChromeClient {
        @Override
        public void onProgressChanged(WebView view, int p) {
            bar.setProgress(p);
            bar.setVisibility(p < 100 ? View.VISIBLE : View.GONE);
        }

        @Override
        public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> cb, FileChooserParams params) {
            if (fileCallback != null) fileCallback.onReceiveValue(null);
            fileCallback = cb;
            Intent i = new Intent(Intent.ACTION_GET_CONTENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            try {
                startActivityForResult(Intent.createChooser(i, "Choose file"), FILE_CHOOSER);
            } catch (ActivityNotFoundException e) {
                fileCallback = null;
                cb.onReceiveValue(null);
                return false;
            }
            return true;
        }

        @Override
        public void onShowCustomView(View view, CustomViewCallback callback) {
            if (customView != null) {
                callback.onCustomViewHidden();
                return;
            }
            customView = view;
            customCallback = callback;
            root.addView(view, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
        }

        @Override
        public void onHideCustomView() {
            if (customView == null) return;
            root.removeView(customView);
            customView = null;
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
            if (customCallback != null) customCallback.onCustomViewHidden();
            customCallback = null;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != FILE_CHOOSER || fileCallback == null) {
            super.onActivityResult(requestCode, resultCode, data);
            return;
        }
        Uri[] result = null;
        if (resultCode == RESULT_OK && data != null) {
            if (data.getClipData() != null) {
                ClipData c = data.getClipData();
                result = new Uri[c.getItemCount()];
                for (int i = 0; i < c.getItemCount(); i++) result[i] = c.getItemAt(i).getUri();
            } else if (data.getData() != null) {
                result = new Uri[]{data.getData()};
            }
        }
        fileCallback.onReceiveValue(result);
        fileCallback = null;
    }

    // ------------------------------------------------------------------ lifecycle
    @Override
    protected void onResume() {
        super.onResume();
        visible = true;
        if (web == null) return;
        web.onResume();
        String now = Tls.server(this);
        if (!now.equals(server) && now.length() > 0) {  // changed on the setup screen
            server = now;
            Push.forget(this);  // notifications came from the old server
            web.loadUrl(server + "/");
        }
        if (Popup.queue(this).length() > 0) {  // pop-ups that Android did not let us show in the background
            try {
                startActivity(Popup.intent(this));
            } catch (Exception ignored) { }
        } else {
            firstPopupQuestion();
        }
    }

    @Override
    protected void onPause() {
        visible = false;
        if (web != null) {
            web.onPause();
            CookieManager.getInstance().flush();
        }
        super.onPause();
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        if (web != null) web.saveState(out);
    }

    @Override
    protected void onDestroy() {
        if (web != null) {
            root.removeView(web);
            web.destroy();
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (customView != null) {
            chrome.onHideCustomView();
            web.evaluateJavascript("document.fullscreenElement && document.exitFullscreen()", null);
            return;
        }
        if (errorView != null) {
            hideError();
            return;
        }
        if (web != null && web.canGoBack()) {
            web.goBack();
            return;
        }
        if (System.currentTimeMillis() - backAt < 2000) {
            super.onBackPressed();
            return;
        }
        backAt = System.currentTimeMillis();
        Toast.makeText(this, "Press back again to leave Baak SHOILI", Toast.LENGTH_SHORT).show();
    }
}
