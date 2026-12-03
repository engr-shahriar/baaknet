package com.baak.sal;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.os.Bundle;

import java.io.ByteArrayInputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Locale;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Settings and certificate trust.
 * A portal with a self-signed certificate is trusted the SSH way: the user checks the SHA-256 fingerprint once,
 * the app keeps it ("pin") for that host:port and from then on accepts exactly that certificate.
 */
final class Tls {
    private Tls() { }

    static final String PREFS = "baaksal";

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static String server(Context c) {
        return prefs(c).getString("server", "");
    }

    static String hostPort(Uri u) {
        int port = u.getPort();
        if (port < 0) port = "http".equalsIgnoreCase(u.getScheme()) ? 80 : 443;
        return (u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT)) + ":" + port;
    }

    static String pin(Context c, String hostPort) {
        return prefs(c).getString("pin:" + hostPort, "");
    }

    static void savePin(Context c, String hostPort, String sha256) {
        prefs(c).edit().putString("pin:" + hostPort, sha256).apply();
    }

    static String sha256(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format(Locale.ROOT, "%02X", d[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** The certificate of a WebView SSL error (SslCertificate hides it before Android 10; saveState has it). */
    static X509Certificate fromWebView(SslCertificate sc) {
        if (sc == null) return null;
        try {
            Bundle b = SslCertificate.saveState(sc);
            byte[] der = b == null ? null : b.getByteArray("x509-certificate");
            if (der == null) return null;
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception e) {
            return null;
        }
    }

    static String fingerprint(X509Certificate cert) {
        try {
            return sha256(cert.getEncoded());
        } catch (Exception e) {
            return "";
        }
    }

    static String describe(X509Certificate cert) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
        return "Issued to: " + cert.getSubjectX500Principal().getName()
                + "\nIssued by: " + cert.getIssuerX500Principal().getName()
                + "\nValid: " + f.format(cert.getNotBefore()) + " to " + f.format(cert.getNotAfter())
                + "\n\nSHA-256 fingerprint:\n" + fingerprint(cert);
    }

    /** Thrown by the trust manager when the server certificate is neither publicly trusted nor pinned. */
    static final class Untrusted extends CertificateException {
        final X509Certificate cert;

        Untrusted(X509Certificate cert, Throwable cause) {
            super("certificate not trusted", cause);
            this.cert = cert;
        }
    }

    /** System trust first, else the pinned fingerprint of this host:port. */
    static final class PinTrust implements X509TrustManager {
        private final X509TrustManager system;
        private final String pinned;

        PinTrust(String pinned) throws Exception {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            X509TrustManager sys = null;
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager) sys = (X509TrustManager) tm;
            }
            this.system = sys;
            this.pinned = pinned == null ? "" : pinned;
        }

        boolean pinnedMatch(X509Certificate[] chain) {
            return chain != null && chain.length > 0 && pinned.length() > 0 && pinned.equals(fingerprint(chain[0]));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (pinnedMatch(chain)) return;
            try {
                system.checkServerTrusted(chain, authType);
            } catch (CertificateException e) {
                throw new Untrusted(chain != null && chain.length > 0 ? chain[0] : null, e);
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            system.checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return system.getAcceptedIssuers();
        }
    }

    /** Opens a connection that trusts the system CAs or the pinned certificate of that address. */
    static HttpURLConnection open(Context c, String url) throws Exception {
        URL u = new URL(url);
        HttpURLConnection conn = (HttpURLConnection) u.openConnection();
        if (conn instanceof HttpsURLConnection) {
            final String pinned = pin(c, hostPort(Uri.parse(url)));
            final PinTrust trust = new PinTrust(pinned);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{trust}, null);
            HttpsURLConnection https = (HttpsURLConnection) conn;
            https.setSSLSocketFactory(ctx.getSocketFactory());
            final HostnameVerifier normal = HttpsURLConnection.getDefaultHostnameVerifier();
            https.setHostnameVerifier(new HostnameVerifier() {
                @Override
                public boolean verify(String hostname, SSLSession session) {
                    if (normal.verify(hostname, session)) return true;
                    // a pinned self-signed certificate is often made for another name (or an IP address)
                    try {
                        return pinned.length() > 0
                                && pinned.equals(fingerprint((X509Certificate) session.getPeerCertificates()[0]));
                    } catch (Exception e) {
                        return false;
                    }
                }
            });
        }
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(60000);
        return conn;
    }

    /** Finds an Untrusted in the cause chain of a failed connection. */
    static Untrusted untrusted(Throwable t) {
        for (int i = 0; t != null && i < 10; i++, t = t.getCause()) {
            if (t instanceof Untrusted) return (Untrusted) t;
        }
        return null;
    }
}
