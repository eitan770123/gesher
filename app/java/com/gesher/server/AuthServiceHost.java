/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

import android.app.AppOpsManager;
import android.app.trust.ITrustManager;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.os.Binder;
import android.os.RemoteException;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * {@link AuthService.Host} in the system server (ADR 0091): permissions and app ops from
 * the package and activity managers, the foreground from Windows' foreground process (as
 * the clipboard's), the device credential from {@code trust} (as AOSP's PreAuthInfo), and
 * BiometricService's handler as one daemon thread.
 */
final class AuthServiceHost implements AuthService.Host {
    private final ActivityManagerService mAm;
    private final ActivityTaskManagerService mAtm;
    private final PackageManagerService mPm;
    private final ITrustManager mTrust;
    private final ExecutorService mThread = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "auth");
        thread.setDaemon(true);
        return thread;
    });

    AuthServiceHost(ActivityManagerService am, ActivityTaskManagerService atm,
            PackageManagerService pm, ITrustManager trust) {
        mAm = am;
        mAtm = atm;
        mPm = pm;
        mTrust = trust;
    }

    @Override
    public boolean hasPermission(String permission, int pid, int uid) {
        return mAm.checkPermission(permission, pid, uid) == PackageManager.PERMISSION_GRANTED;
    }

    @Override
    public boolean noteUseBiometric(int uid, String packageName) {
        if (packageName == null) return false;
        // An internal system-server note for the caller's identity, as the clipboard's.
        long token = Binder.clearCallingIdentity();
        try {
            return mPm.appOps().noteOperation(AppOpsManager.OP_USE_BIOMETRIC, uid, packageName,
                    null, false, null, false).getOpMode() == AppOpsManager.MODE_ALLOWED;
        } catch (SecurityException e) {
            return false;  // the package is not the caller's
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    @Override
    public boolean isForeground(int uid, int pid) {
        // Unknown foreground (no devsvc natives) is not the caller's, as for the clipboard.
        return mAtm.ownsForegroundProcess(uid, WindowsHost.foregroundProcess());
    }

    @Override
    public boolean isDeviceSecure(int userId) {
        try {
            return mTrust.isDeviceSecure(userId, 0 /* default device */);
        } catch (RemoteException e) {
            return false;
        }
    }

    private Boolean mTpmAvailable;  // cached: TPM presence does not change at runtime

    @Override
    public synchronized boolean isTpmAvailable() {
        if (mTpmAvailable != null) return mTpmAvailable;
        boolean available = false;
        try {
            WindowsKeyWrap wrap = WindowsKeyWrap.create();
            if (wrap != null) available = wrap.status(new int[1]) == WindowsKeyWrap.READY;
        } catch (RuntimeException e) {
            SystemServer.log("auth: TPM status not available: " + e);
        }
        mTpmAvailable = available;
        // Diagnostic (2026-12-06): the TPM answer decides the fingerprint
        // strength (STRONG/WEAK) and is cached for the process lifetime — log
        // it the one time it is computed.
        SystemServer.log("auth: TPM available: " + available);
        return available;
    }

    @Override
    public CharSequence string(String name) {
        Resources res = Resources.getSystem();
        switch (name) {
            case "screen_lock_app_setting_name":
                return res.getString(com.android.internal.R.string.screen_lock_app_setting_name);
            case "screen_lock_dialog_default_subtitle":
                return res.getString(
                        com.android.internal.R.string.screen_lock_dialog_default_subtitle);
            case "config_biometric_prompt_ui_package":
                return res.getString(
                        com.android.internal.R.string.config_biometric_prompt_ui_package);
            // BiometricManager.Strings for the fingerprint reader (ADR 0098).
            case "fingerprint_app_setting_name":
                return res.getString(com.android.internal.R.string.fingerprint_app_setting_name);
            case "fingerprint_or_screen_lock_app_setting_name":
                return res.getString(
                        com.android.internal.R.string.fingerprint_or_screen_lock_app_setting_name);
            case "fingerprint_dialog_default_subtitle":
                return res.getString(
                        com.android.internal.R.string.fingerprint_dialog_default_subtitle);
            case "fingerprint_or_screen_lock_dialog_default_subtitle":
                return res.getString(com.android.internal.R.string
                        .fingerprint_or_screen_lock_dialog_default_subtitle);
            // The legacy FingerprintManager prompt's button (FingerprintService).
            case "cancel":
                return res.getString(com.android.internal.R.string.cancel);
            default:
                throw new IllegalArgumentException("auth string " + name);
        }
    }

    @Override
    public void post(Runnable work) {
        mThread.execute(work);
    }
}
