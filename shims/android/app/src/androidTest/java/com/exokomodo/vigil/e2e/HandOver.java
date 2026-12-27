// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil.e2e;

import android.app.Instrumentation;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.PersistableBundle;

/**
 * Gives the Vigil app the settings from a QR code the way Android's setup does at its end, which `adb` cannot.
 *
 * It runs in the process of the Vigil app, and never finishes, because Android would end that process with it. After
 * the hand-over it does nothing.
 */
public final class HandOver extends Instrumentation {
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
        getTargetContext().startActivity(
                new Intent(DevicePolicyManager.ACTION_ADMIN_POLICY_COMPLIANCE)
                        .setClassName(getTargetContext(), "com.exokomodo.vigil.VigilProvisioningActivity")
                        .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }
}
