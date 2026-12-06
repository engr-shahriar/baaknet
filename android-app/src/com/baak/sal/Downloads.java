package com.baak.sal;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.ActivityNotFoundException;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.util.Base64;
import android.webkit.CookieManager;
import android.webkit.URLUtil;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.util.HashMap;
import java.util.Map;

/** Saves files into the phone's Downloads/Baak SHOILI folder (MediaStore on Android 10+, the folder itself before). */
final class Downloads {
    static final String FOLDER = "Baak SHOILI";
    private final Activity act;
    private final Map<String, Sink> open = new HashMap<>();
    private int seq = 0;

    Downloads(Activity act) {
        this.act = act;
    }

    /** One file being written. */
    final class Sink {
        final String name, mime;
        Uri uri;
        File file;
        OutputStream out;
        long size;

        Sink(String name, String mime) throws Exception {
            this.name = safe(name);
            String m = mime == null ? "" : mime.split(";")[0].trim().toLowerCase(java.util.Locale.ROOT);
            this.mime = m.length() == 0 ? "application/octet-stream" : m;
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues v = new ContentValues();
                v.put("_display_name", this.name);
                v.put("mime_type", this.mime);
                v.put("relative_path", Environment.DIRECTORY_DOWNLOADS + "/" + FOLDER);
                v.put("is_pending", 1);
                uri = act.getContentResolver().insert(Uri.parse("content://media/external/downloads"), v);
                if (uri == null) throw new Exception("Android refused to create the file");
                out = act.getContentResolver().openOutputStream(uri);
            } else {
                File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), FOLDER);
                if (!dir.isDirectory() && !dir.mkdirs()) throw new Exception("cannot create " + dir);
                file = new File(dir, this.name);
                String base = this.name, ext = "";
                int dot = base.lastIndexOf('.');
                if (dot > 0) {
                    ext = base.substring(dot);
                    base = base.substring(0, dot);
                }
                for (int i = 1; file.exists(); i++) file = new File(dir, base + " (" + i + ")" + ext);
                out = new FileOutputStream(file);
            }
        }

        void write(byte[] b, int off, int len) throws Exception {
            out.write(b, off, len);
            size += len;
        }

        void finish() throws Exception {
            out.close();
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues v = new ContentValues();
                v.put("is_pending", 0);
                act.getContentResolver().update(uri, v, null, null);
            } else {
                DownloadManager dm = (DownloadManager) act.getSystemService(Context.DOWNLOAD_SERVICE);
                @SuppressWarnings("deprecation")
                long id = dm.addCompletedDownload(file.getName(), "Baak SHOILI", true, mime, file.getAbsolutePath(), size, true);
                uri = dm.getUriForDownloadedFile(id);
            }
        }

        void abort() {
            try {
                out.close();
            } catch (Exception ignored) { }
            try {
                if (uri != null && Build.VERSION.SDK_INT >= 29) act.getContentResolver().delete(uri, null, null);
                if (file != null) file.delete();
            } catch (Exception ignored) { }
        }

        String shownName() {
            return file != null ? file.getName() : name;
        }
    }

    static String safe(String name) {
        String n = name == null ? "" : name.replaceAll("[\\\\/:*?\"<>|\\x00-\\x1f]", "_").trim();
        return n.length() == 0 ? "download" : n;
    }

    /** Android 7-9: storage permission is needed once. */
    boolean canWrite() {
        if (Build.VERSION.SDK_INT >= 29) return true;
        if (act.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED) return true;
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                act.requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE}, 7);
                Toast.makeText(act, "Allow storage, then download again", Toast.LENGTH_LONG).show();
            }
        });
        return false;
    }

    // ---- pieces from the page (JS bridge: files made in the page, answers to POST forms)
    synchronized String begin(String name, String mime) {
        if (!canWrite()) return "";
        try {
            String id = "d" + (++seq);
            open.put(id, new Sink(name, mime));
            return id;
        } catch (Exception e) {
            toast("Download failed: " + e.getMessage());
            return "";
        }
    }

    synchronized void chunk(String id, String b64) {
        Sink s = open.get(id);
        if (s == null) return;
        try {
            byte[] b = Base64.decode(b64, Base64.DEFAULT);
            s.write(b, 0, b.length);
        } catch (Exception e) {
            open.remove(id);
            s.abort();
            toast("Download failed: " + e.getMessage());
        }
    }

    synchronized void end(String id) {
        Sink s = open.remove(id);
        if (s == null) return;
        try {
            s.finish();
            saved(s);
        } catch (Exception e) {
            s.abort();
            toast("Download failed: " + e.getMessage());
        }
    }

    synchronized void fail(String id, String msg) {
        Sink s = open.remove(id);
        if (s != null) s.abort();
        toast("Download failed: " + msg);
    }

    // ---- plain download links (GET): fetched here with the WebView's login cookie
    void fromUrl(final String url, final String userAgent, final String contentDisposition, final String mime) {
        if (!canWrite()) return;
        toast("Downloading…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                Sink s = null;
                try {
                    HttpURLConnection c = Tls.open(act, url);
                    String cookie = CookieManager.getInstance().getCookie(url);
                    if (cookie != null) c.setRequestProperty("Cookie", cookie);
                    c.setRequestProperty("User-Agent", userAgent);
                    int code = c.getResponseCode();
                    if (code >= 400) throw new Exception("HTTP " + code);
                    String cd = c.getHeaderField("Content-Disposition");
                    String type = c.getContentType();
                    String name = URLUtil.guessFileName(url, cd != null ? cd : contentDisposition, type != null ? type : mime);
                    if (cd != null) {  // guessFileName keeps the quotes of filename="..." on some versions
                        java.util.regex.Matcher m = java.util.regex.Pattern.compile("filename=\"?([^\";]+)\"?").matcher(cd);
                        if (m.find()) name = m.group(1);
                    }
                    s = new Sink(name, type != null ? type.split(";")[0].trim() : mime);
                    InputStream in = c.getInputStream();
                    byte[] b = new byte[65536];
                    int n;
                    while ((n = in.read(b)) > 0) s.write(b, 0, n);
                    in.close();
                    s.finish();
                    saved(s);
                } catch (Exception e) {
                    if (s != null) s.abort();
                    toast("Download failed: " + e.getMessage());
                }
            }
        }).start();
    }

    void toast(final String msg) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(act, msg, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void saved(final Sink s) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (act.isFinishing()) return;
                new AlertDialog.Builder(act)
                        .setTitle("Downloaded")
                        .setMessage(s.shownName() + "\n\nSaved in Downloads/" + FOLDER + " (" + human(s.size) + ").")
                        .setPositiveButton("Open", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                openFile(s, Intent.ACTION_VIEW);
                            }
                        })
                        .setNeutralButton("Share", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                openFile(s, Intent.ACTION_SEND);
                            }
                        })
                        .setNegativeButton("Close", null)
                        .show();
            }
        });
    }

    private void openFile(Sink s, String action) {
        if (s.uri == null) return;
        Intent i = new Intent(action);
        if (Intent.ACTION_SEND.equals(action)) {
            i.setType(s.mime);
            i.putExtra(Intent.EXTRA_STREAM, s.uri);
        } else {
            i.setDataAndType(s.uri, s.mime);
        }
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            act.startActivity(Intent.createChooser(i, s.shownName()));
        } catch (ActivityNotFoundException e) {
            toast("No app on this phone opens " + s.mime);
        }
    }

    static String human(long b) {
        if (b < 1024) return b + " B";
        if (b < 1048576) return String.format(java.util.Locale.ROOT, "%.1f KB", b / 1024.0);
        return String.format(java.util.Locale.ROOT, "%.1f MB", b / 1048576.0);
    }
}
