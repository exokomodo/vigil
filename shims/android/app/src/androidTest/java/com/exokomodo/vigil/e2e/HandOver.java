// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil.e2e;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.service.notification.StatusBarNotification;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Gives the Vigil app the settings from a QR code the way Android's setup does at its end, which `adb` cannot. Later, when
 * the computer says so, it fills in the app's pages for a request to the ally and for an offline code, and tells the computer
 * what they, the start screen before them and the app's notifications say.
 *
 * It runs in the process of the Vigil app, and never finishes, because Android would end that process with it. It uses the
 * views of the page only, and none of the app's own code.
 */
public final class HandOver extends Instrumentation {
    private static final String TAG = "VigilHandOver";
    private static final int TIMEOUT_MS = 5_000;
    private Bundle settings;

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        settings = arguments;
        start();
    }

    @Override
    public void onStart() {
        PersistableBundle extras = new PersistableBundle();
        for (String name : settings.keySet()) {
            if (name.startsWith("vigil_")) extras.putString(name, settings.getString(name));
        }
        // Android's setup cannot finish before this page has answered, so this waits for it as well. Without that,
        // Android could put the start screen on top first, and then does not create this page until that one is closed.
        ActivityMonitor setup = addMonitor("com.exokomodo.vigil.VigilProvisioningActivity", null, false);
        getTargetContext().startActivity(
                new Intent(DevicePolicyManager.ACTION_ADMIN_POLICY_COMPLIANCE)
                        .setClassName(getTargetContext(), "com.exokomodo.vigil.VigilProvisioningActivity")
                        .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        setup.waitForActivity();
        removeMonitor(setup);
        lookAtTheStartScreen();
        String address = "";
        while (address.isEmpty()) {
            pause();
            address = exchange("GET /ask", "");
        }
        ask(address);
    }

    /** Until the computer has seen what it waits for, so that it never reads an old screen. Then the test app is in front again. */
    private void lookAtTheStartScreen() {
        Activity page = open("VigilUsageAccessActivity");
        while (exchange("GET /looked", "").isEmpty()) {
            tellWhatStandsIn(page.findViewById(android.R.id.content));
            pause();
        }
        runOnMainSync(page::finish);
        exchange("POST /screen", "");
    }

    private void ask(String address) {
        Activity page = open("VigilAskActivity");
        send(page, address);
        while (exchange("GET /code", "").isEmpty()) {
            tellWhatStandsIn(find(page, "list"));
            pause();
        }
        // The answer to this one comes when the page is not in front any more.
        send(page, address);
        useCodes();
    }

    private void send(Activity page, String address) {
        runOnMainSync(() -> {
            ((EditText) find(page, "address")).setText(address);
            ((EditText) find(page, "reason")).setText("The test needs it");
            find(page, "send").performClick();
        });
    }

    /** Type each code that the computer has. The first thing that it says only opens the page. */
    private void useCodes() {
        Activity page = open("VigilOfflineCodeActivity");
        String last = "";
        while (true) {
            String code = exchange("GET /code", "");
            if (code.contains("-") && !code.equals(last)) {
                last = code;
                runOnMainSync(() -> {
                    ((EditText) find(page, "code")).setText(code);
                    find(page, "use").performClick();
                });
            }
            tellWhatStandsIn(page.findViewById(android.R.id.content));
            pause();
        }
    }

    private void tellWhatStandsIn(View part) {
        StringBuilder shown = new StringBuilder();
        runOnMainSync(() -> read(part, shown));
        NotificationManager notifications = getTargetContext().getSystemService(NotificationManager.class);
        for (StatusBarNotification notice : notifications.getActiveNotifications()) {
            shown.append("Notification: ").append(notice.getNotification().extras.getString(Notification.EXTRA_TITLE)).append('\n');
        }
        exchange("POST /screen", shown.toString());
    }

    private Activity open(String page) {
        return startActivitySync(
                new Intent()
                        .setClassName(getTargetContext(), "com.exokomodo.vigil." + page)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    private View find(Activity page, String name) {
        return page.findViewById(page.getResources().getIdentifier(name, "id", page.getPackageName()));
    }

    /** What can be seen, so nothing of a part that is hidden. */
    private static void read(View view, StringBuilder into) {
        if (view.getVisibility() != View.VISIBLE) return;
        if (view instanceof TextView) {
            // Without what only says where a line may break, and nobody can see.
            into.append(((TextView) view).getText().toString().replace("\u200B", "")).append('\n');
        }
        if (!(view instanceof ViewGroup)) return;
        ViewGroup group = (ViewGroup) view;
        for (int place = 0; place < group.getChildCount(); place++) read(group.getChildAt(place), into);
    }

    /** The body of the answer. The app allows no plain HTTP, and this must not change that, so it is written by hand. */
    private String exchange(String request, String body) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(settings.getString("host"), Integer.parseInt(settings.getString("reports"))),
                    TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);
            byte[] content = body.getBytes(StandardCharsets.UTF_8);
            String head = request + " HTTP/1.0\r\nContent-Length: " + content.length + "\r\n\r\n";
            socket.getOutputStream().write(head.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().write(content);
            StringBuilder answer = new StringBuilder();
            InputStream in = socket.getInputStream();
            for (int next = in.read(); next >= 0; next = in.read()) answer.append((char) next);
            int end = answer.indexOf("\r\n\r\n");
            return end < 0 ? "" : answer.substring(end + 4).trim();
        } catch (Exception problem) {
            Log.w(TAG, "no exchange with the computer: " + problem);
            return "";
        }
    }

    private static void pause() {
        try {
            Thread.sleep(1_000);
        } catch (InterruptedException ignored) {
            // Nobody interrupts it.
        }
    }
}
