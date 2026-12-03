/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ComponentName;
import android.content.Intent;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Server-owned {@code ACTION_CONFIRM_DEVICE_CREDENTIAL} (ADR 0091 phase 2, remainder).
 *
 * <p>Once the device is secure, {@code KeyguardManager.createConfirmDeviceCredentialIntent}
 * returns an intent for the Settings package — and Gesher has no Settings APK to resolve
 * it to, so starting it was an uncaught {@code ActivityNotFoundException} in the calling
 * app. The server answers it itself, as it does the account chooser: a Windows Hello
 * confirmation is {@code RESULT_OK}, anything else is {@code RESULT_CANCELED}. The
 * prompt is the same verification {@code AuthService} uses for the device credential, so
 * the two cannot disagree about what "confirmed" means; it binds no key and is never a
 * biometric result.
 *
 * <p>Like the account chooser, this is not an Android activity and has no manifest: the
 * ActivityTaskManager intercepts the intent before resolution and the result is delivered
 * to the caller's activity through its own result path.
 */
final class ConfirmDeviceCredential {
    /** The package KeyguardManager addresses (AOSP: getSettingsPackageForIntent's fallback). */
    static final String SETTINGS_PACKAGE = "com.android.settings";

    /** Whether the caller is still there to hear the answer. */
    interface Lifetime {
        boolean active();
    }

    /** Runs the confirmation; calls the completion exactly once, on any thread. */
    interface Dialog {
        WindowsHelloBackend.Verification confirm(Request request,
                WindowsHelloBackend.Completion completion);
    }

    /** The answer, once. */
    interface Result {
        void finish(int resultCode);
    }

    /** The prompt's owner and text, from the intent's extras. */
    static final class Request {
        final int uid;
        final int pid;
        final String packageName;
        final String message;

        Request(int uid, int pid, String packageName, String message) {
            this.uid = uid;
            this.pid = pid;
            this.packageName = packageName;
            this.message = message;
        }
    }

    /** The intents KeyguardManager produces: the action, for the Settings package, with no component. */
    static boolean handles(Intent intent) {
        if (intent == null || intent.getComponent() != null) return false;
        String action = intent.getAction();
        if (!KeyguardManager.ACTION_CONFIRM_DEVICE_CREDENTIAL.equals(action)
                && !KeyguardManager.ACTION_CONFIRM_DEVICE_CREDENTIAL_WITH_USER.equals(action)) {
            return false;
        }
        return SETTINGS_PACKAGE.equals(intent.getPackage());
    }

    /** The user the intent is for (the WITH_USER form), or the caller when it says none. */
    static int userIdOf(Intent intent, int callingUser) {
        if (intent == null) return callingUser;
        try {
            return intent.getIntExtra(Intent.EXTRA_USER_ID, callingUser);
        } catch (RuntimeException e) {
            return callingUser;
        }
    }

    /** The prompt's owner and text: the intent's title and description, joined as AuthService does. */
    static Request requestOf(Intent intent, int uid, int pid, String packageName) {
        String title = null;
        String description = null;
        try {
            title = intent.getStringExtra(KeyguardManager.EXTRA_TITLE);
            description = intent.getStringExtra(KeyguardManager.EXTRA_DESCRIPTION);
        } catch (RuntimeException e) {
            // An extra of another type: the prompt shows without its text.
        }
        StringBuilder message = new StringBuilder();
        for (CharSequence part : new CharSequence[] {title, description}) {
            if (part == null || part.length() == 0) continue;
            if (message.length() > 0) message.append('\n');
            message.append(part);
        }
        return new Request(uid, pid, packageName, message.toString());
    }

    /** The production dialog: the shared Windows Hello backend, verifying directly. */
    static Dialog dialog(WindowsHelloBackend backend) {
        return (request, completion) -> backend.verify(
                new WindowsHelloBackend.Request(request.uid, request.pid, request.packageName,
                        request.message),
                completion);
    }

    private final Request mRequest;
    private final Lifetime mLifetime;
    private final Dialog mDialog;
    private final Result mResult;
    private final AtomicBoolean mFinished = new AtomicBoolean();

    ConfirmDeviceCredential(Request request, Lifetime lifetime, Dialog dialog, Result result) {
        mRequest = request;
        mLifetime = lifetime;
        mDialog = dialog;
        mResult = result;
    }

    void start() {
        Thread worker = new Thread(this::run, "confirm-device-credential");
        worker.setDaemon(true);
        worker.start();
    }

    void run() {
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicInteger outcome = new AtomicInteger(Activity.RESULT_CANCELED);
        final WindowsHelloBackend.Verification[] held = new WindowsHelloBackend.Verification[1];
        try {
            held[0] = mDialog.confirm(mRequest, value -> {
                outcome.set(value == WindowsHelloBackend.VERIFIED
                        ? Activity.RESULT_OK : Activity.RESULT_CANCELED);
                done.countDown();
            });
        } catch (RuntimeException | LinkageError e) {
            // The prompt never started: fail closed, without its error in the logs.
            SystemServer.log("confirm credential unavailable: " + e.getClass().getSimpleName());
            done.countDown();
        }
        while (true) {
            try {
                if (done.await(100, TimeUnit.MILLISECONDS)) break;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (!mLifetime.active()) {
                WindowsHelloBackend.Verification verification = held[0];
                if (verification != null) verification.cancel();
                break;
            }
        }
        finish(outcome.get());
    }

    private void finish(int resultCode) {
        if (mFinished.compareAndSet(false, true)) mResult.finish(resultCode);
    }
}
