// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.os.Bundle

/**
 * Answers the two questions that Android's setup asks the app from a QR code. It shows nothing.
 *
 * Android 12 and later do not finish the setup without both answers.
 */
class VigilProvisioningActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        when (intent.action) {
            DevicePolicyManager.ACTION_GET_PROVISIONING_MODE -> setResult(
                RESULT_OK,
                Intent().putExtra(
                    DevicePolicyManager.EXTRA_PROVISIONING_MODE,
                    DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE,
                ),
            )
            // A phone without usable settings can never enroll, so the setup must not look finished.
            DevicePolicyManager.ACTION_ADMIN_POLICY_COMPLIANCE ->
                setResult(if (VigilProvisioning.complete(this, intent)) RESULT_OK else RESULT_CANCELED)
        }
        finish()
    }
}
