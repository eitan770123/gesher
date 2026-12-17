/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

/**
 * {@link WindowsFingerprintBackend} over the Windows Biometric Framework (ADR 0098;
 * compat/devices/winbio_jni.cc and winbio_win.cc). The prompt is the system server's own
 * window, owned by the requesting app's foreground window, so the framework gives its
 * fingerprint samples to this process; every result is WinBioVerify's own.
 *
 * <p>No JNI callbacks: each verification has a daemon thread that blocks in
 * {@code nativeNext} for the next event (a finger that did not match, or the result).
 */
final class WindowsFingerprint implements WindowsFingerprintBackend {
    /** nativeNext's event for a finger that did not match; results are 0..6 or FAILED. */
    private static final int EVENT_FAILED_ATTEMPT = 100;
    /** nativeStart's out[1]: why no prompt was shown. */
    private static final int REASON_NOT_FOREGROUND = 1;
    /** Availability answers are cached this long (enumeration talks to the biometric service). */
    private static final long AVAILABILITY_CACHE_MS = 5000;
    // Package discovery and the two auth services run in one system server.
    // Share only reader availability. Every verification opens its own session.
    private static final WindowsFingerprint READER = new WindowsFingerprint();

    private final Object mLock = new Object();
    private long mAvailabilityAt;
    private int mAvailability = FAILED;
    private int mNextId;

    private WindowsFingerprint() {
    }

    /** The backend, or null when the natives are not in this runtime (host tests, old builds). */
    static WindowsFingerprint create() {
        try {
            // A private server must use its authority-bound desktop identity.
            if (ProtectedRuntime.enabled() && !nativeBindDesktop()) {
                SystemServer.log("fingerprint unavailable: no verified desktop binding");
                return null;
            }
            // Probe through the same cache used by PackageManager's immediate
            // feature check, after validating the desktop on every entry.
            READER.availability();
            return READER;
        } catch (UnsatisfiedLinkError unavailable) {
            // The next log check can tell whether the sensor exists at all: without this,
            // a missing reader and missing natives look identical (both answer NO_HARDWARE).
            SystemServer.log("fingerprint unavailable: " + unavailable.getMessage());
            return null;
        }
    }

    @Override
    public int availability() {
        long now = System.nanoTime() / 1_000_000;
        synchronized (mLock) {
            if (mAvailabilityAt != 0 && now - mAvailabilityAt < AVAILABILITY_CACHE_MS) {
                return mAvailability;
            }
        }
        int[] hr = new int[1];
        int value = nativeAvailability(hr);
        if (value < AVAILABLE || value > NOT_ENROLLED) value = FAILED;
        synchronized (mLock) {
            mAvailability = value;
            mAvailabilityAt = value == FAILED ? 0 : (now == 0 ? 1 : now);
        }
        return value;
    }

    @Override
    public Verification verify(Request request, Listener listener) {
        int id;
        synchronized (mLock) {
            id = ++mNextId;
        }
        int[] out = new int[2];
        long handle = nativeStart(request.pid, request.title, request.subtitle,
                request.description, request.negativeText, request.credentialAllowed, out);
        if (handle == 0) {
            // The interface forbids reporting before verify returns.
            int result = out[1] == REASON_NOT_FOREGROUND ? NOT_FOREGROUND : FAILED;
            Thread t = new Thread(() -> listener.onResult(result), "auth-fingerprint-" + id);
            t.setDaemon(true);
            t.start();
            return () -> { };
        }
        Session session = new Session(handle);
        Thread t = new Thread(() -> session.run(listener), "auth-fingerprint-" + id);
        t.setDaemon(true);
        t.start();
        return session;
    }

    /** One native prompt: events read until its result, released once, cancel safe until then. */
    private static final class Session implements Verification {
        private final long mHandle;
        private boolean mReleased;

        Session(long handle) {
            mHandle = handle;
        }

        void run(Listener listener) {
            int event;
            while ((event = nativeNext(mHandle)) == EVENT_FAILED_ATTEMPT) {
                listener.onFailedAttempt();
            }
            synchronized (this) {
                // Wait for any nativeCancel already using the handle, then make later
                // cancellation a no-op before release can delete the native state.
                mReleased = true;
            }
            // WinBioCloseSession may block. A late cancel must not hold up the service
            // thread waiting for a prompt that has already produced its terminal event.
            nativeRelease(mHandle);
            listener.onResult(event < VERIFIED || event > NOT_FOREGROUND ? FAILED : event);
        }

        @Override
        public void cancel() {
            synchronized (this) {
                if (!mReleased) nativeCancel(mHandle);
            }
        }
    }

    private static native boolean nativeBindDesktop();
    private static native int nativeAvailability(int[] hr);

    private static native long nativeStart(int pid, String title, String subtitle,
            String description, String negativeText, boolean credentialAllowed, int[] out);

    /** Blocks for the next event: EVENT_FAILED_ATTEMPT, then exactly one result. */
    private static native int nativeNext(long handle);

    private static native void nativeCancel(long handle);

    private static native void nativeRelease(long handle);
}
