// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil.e2e;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.util.Log;
import android.view.WindowManager;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.json.JSONObject;

/**
 * An ordinary app that uses the network again and again, and tells the computer what happened.
 *
 * Vigil's locks switch `adb` off, so the reports go over the network as well. It is in Java, because Kotlin's library
 * is only in the app under test.
 */
public final class ProbeActivity extends Activity {
    private static final String TAG = "VigilProbe";
    private static final int TIMEOUT_MS = 5_000;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Thread thread = new Thread(this::probe, "probe");
        thread.setDaemon(true);
        thread.start();
    }

    private void probe() {
        String host = getIntent().getStringExtra("host");
        String allowed = getIntent().getStringExtra("allowed");
        String denied = getIntent().getStringExtra("denied");
        int reports = getIntent().getIntExtra("reports", 0);
        int greetings = getIntent().getIntExtra("greetings", 0);
        int echo = getIntent().getIntExtra("echo", 0);
        for (int round = 1; ; round++) {
            try {
                JSONObject report = new JSONObject()
                        .put("round", round)
                        .put("vpn", isOnVpn())
                        .put("allowed", lookUp(allowed))
                        .put("denied", lookUp(denied))
                        .put("udp", echoes(host, echo, "round " + round))
                        .put("game", game());
                greet(host, greetings, "r" + round + "." + allowed);
                greet(host, greetings, "r" + round + "." + denied);
                send(host, reports, report);
                Log.i(TAG, "round " + round + " was reported");
            } catch (Exception problem) {
                // Expected while Vigil blocks everything because it has no policy yet.
                Log.w(TAG, "round " + round + " was not reported: " + problem);
            }
            try {
                Thread.sleep(1_000);
            } catch (InterruptedException end) {
                return;
            }
        }
    }

    private boolean isOnVpn() {
        ConnectivityManager networks = getSystemService(ConnectivityManager.class);
        NetworkCapabilities active = networks.getNetworkCapabilities(networks.getActiveNetwork());
        return active != null && active.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    /** Whether Android lets anybody open the other app: "open", "suspended" or "absent". */
    private String game() {
        try {
            return getPackageManager().isPackageSuspended("org.example.game") ? "suspended" : "open";
        } catch (PackageManager.NameNotFoundException none) {
            return "absent";
        }
    }

    /** What the answer was: "resolved", "refused" for an answer without a usable address, or "failed" for none. */
    private String lookUp(String name) {
        CompletableFuture<String> result = new CompletableFuture<>();
        // Never from Android's cache, which would still have a name that was blocked a moment ago.
        DnsResolver.getInstance().query(
                null, name, DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP | DnsResolver.FLAG_NO_CACHE_STORE,
                Runnable::run, null,
                new DnsResolver.Callback<List<InetAddress>>() {
                    @Override
                    public void onAnswer(List<InetAddress> addresses, int code) {
                        boolean usable = addresses.stream().anyMatch(it -> !it.isAnyLocalAddress());
                        result.complete(usable ? "resolved" : "refused");
                    }

                    @Override
                    public void onError(DnsResolver.DnsException problem) {
                        result.complete("failed");
                    }
                });
        try {
            return result.get(15, TimeUnit.SECONDS);
        } catch (Exception problem) {
            return "failed";
        }
    }

    private static boolean echoes(String host, int port, String text) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(TIMEOUT_MS);
            byte[] sent = text.getBytes(StandardCharsets.UTF_8);
            socket.send(new DatagramPacket(sent, sent.length, InetAddress.getByName(host), port));
            DatagramPacket answer = new DatagramPacket(new byte[100], 100);
            socket.receive(answer);
            return text.equals(new String(answer.getData(), 0, answer.getLength(), StandardCharsets.UTF_8));
        } catch (Exception problem) {
            return false;
        }
    }

    /** Begin a TLS connection for a site. The computer notes the name if the greeting arrives, and hangs up. */
    private static void greet(String host, int port, String site) {
        try (Socket plain = new Socket()) {
            plain.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
            plain.setSoTimeout(TIMEOUT_MS);
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try (SSLSocket tls = (SSLSocket) factory.createSocket(plain, site, port, true)) {
                tls.startHandshake();
            }
        } catch (Exception expected) {
            // Either way there is no handshake. What arrived is for the computer to say.
        }
    }

    private static void send(String host, int port, JSONObject report) throws Exception {
        HttpURLConnection connection =
                (HttpURLConnection) new URL("http://" + host + ":" + port + "/").openConnection();
        try {
            connection.setConnectTimeout(TIMEOUT_MS);
            connection.setReadTimeout(TIMEOUT_MS);
            connection.setRequestProperty("Connection", "close");
            connection.setDoOutput(true);
            connection.getOutputStream().write(report.toString().getBytes(StandardCharsets.UTF_8));
            if (connection.getResponseCode() != 204) throw new IllegalStateException("not taken");
        } finally {
            connection.disconnect();
        }
    }
}
