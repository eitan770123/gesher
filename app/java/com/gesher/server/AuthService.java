/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

import android.Manifest;
import android.hardware.biometrics.BiometricAuthenticator;
import android.hardware.biometrics.BiometricConstants;
import android.hardware.biometrics.BiometricEnrollmentStatusInternal;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricManager.Authenticators;
import android.hardware.biometrics.AuthenticationStateListener;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.biometrics.IAuthService;
import android.hardware.biometrics.IBiometricEnabledOnKeyguardCallback;
import android.hardware.biometrics.IBiometricServiceReceiver;
import android.hardware.biometrics.IIdentityCheckStateListener;
import android.hardware.biometrics.IInvalidationCallback;
import android.hardware.biometrics.ITestSession;
import android.hardware.biometrics.ITestSessionCallback;
import android.hardware.biometrics.IdentityCheckStatus;
import android.hardware.biometrics.PromptInfo;
import android.hardware.biometrics.SensorPropertiesInternal;
import android.os.Binder;
import android.os.IBinder;
import android.os.RemoteException;
import android.os.SystemClock;
import android.os.UserHandle;

import java.util.ArrayList;
import java.util.List;

/**
 * {@code auth}: IAuthService, what BiometricManager and BiometricPrompt talk to (ADR 0091).
 *
 * <p>AOSP's SystemServer starts AuthService and BiometricService on every device, sensors
 * or not, so this service is always registered. Windows Hello's verifier does not say
 * whether a biometric or the PIN was used and binds no key, so it is never a biometric
 * sensor. The one biometric sensor is the PC's fingerprint reader through the Windows
 * Biometric Framework ({@link WindowsFingerprintBackend}, ADR 0098): a fingerprint match
 * of the signed-in Windows user. Its strength follows the TPM (ADR 0099 phase 2):
 * Class 2 (BIOMETRIC_WEAK) without one, Class 3 (BIOMETRIC_STRONG) when the machine
 * has one, because only then can a match release a hardware-bound key. The answers are
 * those of AOSP's PreAuthInfo: with no reader (or no backend), biometrics are
 * {@code BIOMETRIC_ERROR_NO_HARDWARE}; a request that needs STRONG finds the WEAK sensor
 * insufficient. The device credential is available exactly when {@code trust} says the
 * device is secure ({@link Host#isDeviceSecure}, as PreAuthInfo's
 * {@code credentialAvailable}), and is then confirmed through {@link WindowsHelloBackend}.
 * With no backend (the natives are not there) a confirmation ends with
 * {@code BIOMETRIC_ERROR_HW_UNAVAILABLE}; nothing succeeds without a real verification.
 *
 * <p>Every confirmation records an auth token (who, when, what kind), and
 * {@link #getLastAuthenticationTime} answers it: that is the channel the keystore uses
 * to release a key that requires authentication (ADR 0099 phase 2). A key-bound request
 * ({@code operationId != 0}) runs like any other (amended 2026-12-07): apps build the
 * CryptoObject and ask once, so requiring an earlier authentication refused them all.
 *
 * <p>Like BiometricService, one session at a time: a new prompt that can start cancels
 * the current one (BIOMETRIC_ERROR_CANCELED to its client), {@link #cancelAuthentication}
 * ends the current one with BIOMETRIC_ERROR_CANCELED, the client's death ends it without a
 * callback, and each request gets exactly one terminal callback. Work after the binder
 * call runs on {@link Host#post}, as BiometricService's handler.
 *
 * <p>Every IAuthService method is overridden, so none falls through to StandIn's default
 * answer without AOSP's permission check: AuthService enforces it, then answers as
 * BiometricService does with no sensor registered.
 */
public final class AuthService extends IAuthService.Default {
    /** What the service asks of the rest of the system server. */
    public interface Host {
        /** Whether pid/uid holds {@code permission} (the system server holds all). */
        boolean hasPermission(String permission, int pid, int uid);

        /** AppOpsManager.OP_USE_BIOMETRIC noted for uid and package: allowed or not. */
        boolean noteUseBiometric(int uid, String packageName);

        /** Whether the caller owns the foreground window (BiometricService's isForeground). */
        boolean isForeground(int uid, int pid);

        /** ITrustManager.isDeviceSecure: the device has a credential the user can confirm. */
        boolean isDeviceSecure(int userId);

        /**
         * Whether this machine has a TPM whose Platform Crypto Provider opens and reports
         * hardware backing (WindowsKeyWrap.status() == READY, ADR 0099 phase 2). The
         * fingerprint sensor is STRONG only then: only a TPM can hold the key a match
         * releases. TPM presence does not change at runtime, so the answer may be cached.
         */
        boolean isTpmAvailable();

        /** A framework string, by its com.android.internal.R.string name. */
        CharSequence string(String name);

        /** Runs {@code work} later, in order, on the service's thread. */
        void post(Runnable work);
    }

    static final String USE_BIOMETRIC_INTERNAL = "android.permission.USE_BIOMETRIC_INTERNAL";
    static final String TEST_BIOMETRIC = "android.permission.TEST_BIOMETRIC";
    static final String SET_BIOMETRIC_DIALOG_ADVANCED =
            "android.permission.SET_BIOMETRIC_DIALOG_ADVANCED";

    // PreAuthInfo's AuthenticatorStatus values that Gesher's sensors can produce.
    private static final int AUTHENTICATOR_OK = 1;
    private static final int BIOMETRIC_NO_HARDWARE = 2;
    private static final int BIOMETRIC_INSUFFICIENT_STRENGTH = 4;
    private static final int BIOMETRIC_HARDWARE_NOT_DETECTED = 6;
    private static final int BIOMETRIC_NOT_ENROLLED = 7;
    private static final int CREDENTIAL_NOT_ENROLLED = 9;
    private static final int MANDATORY_BIOMETRIC_UNAVAILABLE_ERROR = 13;

    /**
     * The fingerprint reader's strength (ADR 0098, ADR 0099): Class 2 (BIOMETRIC_WEAK) on a
     * machine without a TPM, Class 3 (BIOMETRIC_STRONG) when the machine has one. The sensor
     * is STRONG only when a match can release a hardware-bound key: the keystore wraps its
     * keys under the TPM-held master key, and the provider now enforces a key's authentication
     * at operation init (AndroidKeyStore via AuthGate) — a time-based auth-bound key is
     * released only with a fresh authentication within its validity window. A per-operation
     * (single-prompt CryptoObject) key cannot be gated by a software keystore once released,
     * so that flow is best-effort and keyInfo reports such keys as software, not
     * hardware-enforced. Without a TPM there is no hardware-bound key, so the sensor stays
     * Class 2 and a request that needs STRONG finds it insufficient.
     */
    private int fingerprintStrength() {
        return mHost.isTpmAvailable() ? Authenticators.BIOMETRIC_STRONG
                : Authenticators.BIOMETRIC_WEAK;
    }
    /** AOSP's fingerprint timed lockout (LockoutFrameworkImpl): 30 s after it is hit. */
    static final long LOCKOUT_MS = 30_000;
    /** Failed matches that trigger the timed lockout (AOSP's fingerprint threshold). */
    static final int MAX_FAILED_ATTEMPTS = 5;

    private final Host mHost;
    private final WindowsHelloBackend mBackend;  // null: no Windows Hello natives
    private final WindowsFingerprintBackend mFingerprint;  // null: no WinBio natives
    private final Object mLock = new Object();
    private long mNextRequestId = 1;  // guarded by mLock
    private Session mSession;         // guarded by mLock: the prompt being shown
    private long mLockoutUntil;       // guarded by mLock: now(), 0 = none
    private int mReaderFailedAttempts;  // guarded by mLock: across requests and both APIs
    /** One recorded authentication: who confirmed, when, and what it satisfies. */
    private static final class AuthToken {
        final long id;
        final int userId;
        final String packageName;
        /** The authenticators this confirmation satisfies (a strength, or DEVICE_CREDENTIAL). */
        final int authenticators;
        final long time;  // now(), SystemClock.elapsedRealtime(), ms

        AuthToken(long id, int userId, String packageName, int authenticators, long time) {
            this.id = id;
            this.userId = userId;
            this.packageName = packageName;
            this.authenticators = authenticators;
            this.time = time;
        }
    }

    private long mNextTokenId = 1;  // guarded by mLock
    /** The latest confirmation of each kind (null = never). Guarded by mLock. */
    private AuthToken mLastFingerprintToken;
    private AuthToken mLastCredentialToken;

    public AuthService(Host host, WindowsHelloBackend backend) {
        this(host, backend, null);
    }

    public AuthService(Host host, WindowsHelloBackend backend,
            WindowsFingerprintBackend fingerprint) {
        mHost = java.util.Objects.requireNonNull(host);
        mBackend = backend;
        mFingerprint = fingerprint;
    }

    // --- binder calls ---------------------------------------------------------------------

    /** BiometricService.createTestSession: no sensor has {@code sensorId}, so null. */
    @Override
    public ITestSession createTestSession(int sensorId, ITestSessionCallback callback,
            String opPackageName) {
        enforce(TEST_BIOMETRIC);
        return null;
    }

    /**
     * BiometricService applies the status to its Identity Check settings for a test. Gesher
     * has no Identity Check setting to apply it to, so the call is refused rather than
     * accepted with no effect.
     */
    @Override
    public void setIdentityCheckTestStatus(IdentityCheckStatus identityCheckStatus) {
        enforce(TEST_BIOMETRIC);
        throw new UnsupportedOperationException("Identity Check is not supported");
    }

    /** BiometricService.getSensorProperties with no sensor: an empty list. */
    @Override
    public List<SensorPropertiesInternal> getSensorProperties(String opPackageName) {
        enforce(TEST_BIOMETRIC);
        return new ArrayList<>();
    }

    /** config_biometric_prompt_ui_package, as AOSP's AuthService reads it. */
    @Override
    public String getUiPackage() {
        enforce(TEST_BIOMETRIC);
        CharSequence name = mHost.string("config_biometric_prompt_ui_package");
        return name == null ? null : name.toString();
    }

    @Override
    public long authenticate(IBinder token, long operationId, int userId,
            IBiometricServiceReceiver receiver, String opPackageName, PromptInfo promptInfo) {
        final int uid = Binder.getCallingUid();
        final int pid = Binder.getCallingPid();
        checkUser(userId);
        // AuthService.authenticate: these end the request with CANCELED, not an exception.
        if (!mHost.noteUseBiometric(uid, opPackageName)) return fastFail(receiver);
        if (token == null || receiver == null || opPackageName == null || promptInfo == null) {
            return fastFail(receiver);
        }
        if (!mHost.isForeground(uid, pid)) return fastFail(receiver);
        if (promptInfo.requiresTestOrInternalPermission()
                && !mHost.hasPermission(TEST_BIOMETRIC, pid, uid)) {
            enforce(USE_BIOMETRIC_INTERNAL);
        }
        if (promptInfo.requiresInternalPermission()) enforce(USE_BIOMETRIC_INTERNAL);
        if (promptInfo.requiresAdvancedPermission()) enforce(SET_BIOMETRIC_DIALOG_ADVANCED);
        // BiometricService.authenticate.
        validate(promptInfo.getAuthenticators());
        // Utils.combineAuthenticatorBundles, on a copy of the value: the PromptInfo is the
        // app's own object when the app runs in the system server's process.
        int authenticators = promptInfo.getAuthenticators();
        if (authenticators == 0) {
            authenticators = promptInfo.isDeviceCredentialAllowed()
                    ? Authenticators.DEVICE_CREDENTIAL | Authenticators.BIOMETRIC_WEAK
                    : Authenticators.BIOMETRIC_WEAK;
        }
        final long requestId;
        synchronized (mLock) {
            requestId = mNextRequestId++;
        }
        final Session session = new Session(requestId, token, receiver, operationId, userId,
                authenticators, new WindowsHelloBackend.Request(uid, pid, opPackageName,
                        message(promptInfo)),
                new WindowsFingerprintBackend.Request(uid, pid, opPackageName,
                        text(promptInfo.getTitle()), text(promptInfo.getSubtitle()),
                        text(promptInfo.getDescription()),
                        text(promptInfo.getNegativeButtonText()),
                        (authenticators & Authenticators.DEVICE_CREDENTIAL) != 0));
        mHost.post(() -> start(session));
        return requestId;
    }

    @Override
    public void cancelAuthentication(IBinder token, String opPackageName, long requestId) {
        checkPermission();
        if (token == null || opPackageName == null) return;
        mHost.post(() -> cancel(token, requestId));
    }

    @Override
    public int canAuthenticate(String opPackageName, int userId, int authenticators) {
        checkUser(userId);
        validate(authenticators);
        int result = toBiometricManager(toBiometricConstant(status(authenticators, userId)[1]));
        // Diagnostic (2026-12-06): apps like Bit hide the fingerprint option when
        // this answers an error, with no trace of why — log the question and the
        // answer. Package names and authenticator masks are not secrets.
        SystemServer.log("auth: canAuthenticate " + opPackageName + " authenticators="
                + authenticators + " -> " + result);
        return result;
    }

    @Override
    public long getLastAuthenticationTime(int userId, int authenticators) {
        checkUser(userId);
        // The time of the last confirmation that satisfies these authenticators, or no
        // authentication: the confirmation itself is real (a fingerprint match, a Windows
        // Hello confirmation), and this answers only when it happened. This is the channel
        // the keystore uses to release a key that requires authentication (ADR 0099
        // phase 2): a fingerprint token satisfies a request only when the strength it
        // was recorded with covers it — a WEAK match never answers a STRONG request.
        long last = lastAuthenticationTime(userId, authenticators);
        return last == 0 ? BiometricManager.BIOMETRIC_NO_AUTHENTICATION : last;
    }

    /** The latest recorded confirmation satisfying {@code authenticators}, or 0. */
    private long lastAuthenticationTime(int userId, int authenticators) {
        int biometric = authenticators & Authenticators.BIOMETRIC_MIN_STRENGTH;
        boolean credential = (authenticators & Authenticators.DEVICE_CREDENTIAL) != 0;
        long last = 0;
        synchronized (mLock) {
            if (biometric != 0 && mLastFingerprintToken != null
                    && mLastFingerprintToken.userId == userId
                    && (mLastFingerprintToken.authenticators & ~biometric) == 0) {
                last = Math.max(last, mLastFingerprintToken.time);
            }
            if (credential && mLastCredentialToken != null
                    && mLastCredentialToken.userId == userId) {
                last = Math.max(last, mLastCredentialToken.time);
            }
        }
        return last;
    }

    /**
     * A match through FingerprintManager (FingerprintService): the same reader, so the same
     * record of the last authentication as a prompt's match.
     */
    void noteFingerprintVerified(int userId, String packageName) {
        synchronized (mLock) {
            mLockoutUntil = 0;
            mLastFingerprintToken = new AuthToken(mNextTokenId++, userId, packageName,
                    fingerprintStrength(), now());
        }
    }

    @Override
    public boolean hasEnrolledBiometrics(int userId, String opPackageName) {
        enforce(USE_BIOMETRIC_INTERNAL);
        return fingerprintAvailability() == WindowsFingerprintBackend.AVAILABLE;
    }

    @Override
    public List<BiometricEnrollmentStatusInternal> getEnrollmentStatusList(int userId,
            String opPackageName) {
        enforce(SET_BIOMETRIC_DIALOG_ADVANCED);
        if (userId != UserHandle.getCallingUserId()) enforce(USE_BIOMETRIC_INTERNAL);
        return new ArrayList<>();  // no fingerprint or face service
    }

    /**
     * BiometricService keeps the callback and reports the biometric-on-keyguard setting of
     * each user. Gesher has no such setting and no sensor, so there is nothing to report.
     */
    @Override
    public void registerEnabledOnKeyguardCallback(IBiometricEnabledOnKeyguardCallback callback) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    /** AOSP forwards these to the fingerprint and face services; there are none. */
    @Override
    public void registerAuthenticationStateListener(AuthenticationStateListener listener) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    @Override
    public void unregisterAuthenticationStateListener(AuthenticationStateListener listener) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    /** Identity Check never changes state here (it is never active), so none is reported. */
    @Override
    public void registerIdentityCheckStateListener(IIdentityCheckStateListener listener) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    @Override
    public void unregisterIdentityCheckStateListener(IIdentityCheckStateListener listener) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    /** InvalidationTracker with no sensor to invalidate: onCompleted at once. */
    @Override
    public void invalidateAuthenticatorIds(int userId, int fromSensorId,
            IInvalidationCallback callback) {
        enforce(USE_BIOMETRIC_INTERNAL);
        try {
            callback.onCompleted();
        } catch (RemoteException e) {
            SystemServer.log("auth: invalidation callback not delivered: " + e);
        }
    }

    /** No sensor is locked out, and none can request a reset. */
    @Override
    public void resetLockoutTimeBound(IBinder token, String opPackageName, int fromSensorId,
            int userId, byte[] hardwareAuthToken) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    @Override
    public void resetLockout(int userId, byte[] hardwareAuthToken) {
        enforce(USE_BIOMETRIC_INTERNAL);
    }

    @Override
    public long[] getAuthenticatorIds(int userId) {
        // Unchecked for the caller's own user, as AOSP's (the in-app keystore calls it).
        if (userId != UserHandle.getCallingUserId()) enforce(USE_BIOMETRIC_INTERNAL);
        return new long[0];  // no sensors
    }

    @Override
    public CharSequence getButtonLabel(int userId, String opPackageName, int authenticators) {
        return strings(userId, authenticators, "fingerprint_app_setting_name",
                "fingerprint_or_screen_lock_app_setting_name", "screen_lock_app_setting_name");
    }

    @Override
    public CharSequence getPromptMessage(int userId, String opPackageName, int authenticators) {
        return strings(userId, authenticators, "fingerprint_dialog_default_subtitle",
                "fingerprint_or_screen_lock_dialog_default_subtitle",
                "screen_lock_dialog_default_subtitle");
    }

    @Override
    public CharSequence getSettingName(int userId, String opPackageName, int authenticators) {
        return strings(userId, authenticators, "fingerprint_app_setting_name",
                "fingerprint_or_screen_lock_app_setting_name", "screen_lock_app_setting_name");
    }

    // --- sessions, on the service's thread ------------------------------------------------

    /** One BiometricPrompt request: its client, and the verification once it runs. */
    private final class Session implements IBinder.DeathRecipient {
        final long id;
        final IBinder token;
        final IBiometricServiceReceiver receiver;
        final long operationId;
        final int userId;
        final int authenticators;
        final WindowsHelloBackend.Request request;
        final WindowsFingerprintBackend.Request fingerprintRequest;
        /** The reader's or Windows Hello's verification; its cancel closes the prompt. */
        WindowsHelloBackend.Verification verification;  // guarded by mLock
        /** Whether the current verification is the fingerprint reader's. */
        boolean fingerprint;  // guarded by mLock
        boolean linked;

        Session(long id, IBinder token, IBiometricServiceReceiver receiver, long operationId,
                int userId, int authenticators, WindowsHelloBackend.Request request,
                WindowsFingerprintBackend.Request fingerprintRequest) {
            this.id = id;
            this.token = token;
            this.receiver = receiver;
            this.operationId = operationId;
            this.userId = userId;
            this.authenticators = authenticators;
            this.request = request;
            this.fingerprintRequest = fingerprintRequest;
        }

        int modality() {
            synchronized (mLock) {
                return fingerprint ? BiometricAuthenticator.TYPE_FINGERPRINT
                        : BiometricAuthenticator.TYPE_CREDENTIAL;
            }
        }

        @Override
        public void binderDied() {
            mHost.post(() -> died(this));
        }

        void unlink() {
            if (!linked) return;
            linked = false;
            receiver.asBinder().unlinkToDeath(this, 0);
        }
    }

    /** BiometricService.handleAuthenticate. */
    private void start(Session session) {
        int[] status = status(session.authenticators, session.userId);
        if (status[1] != AUTHENTICATOR_OK) {
            // getPreAuthenticateStatus: the current prompt, if any, keeps running.
            // Diagnostic (2026-12-06): log the refusal, so a prompt that never
            // appears leaves a trace of why.
            SystemServer.log("auth: start refused: pre-auth status " + status[1]
                    + " (operationId=" + session.operationId + ")");
            error(session, status[0], toBiometricConstant(status[1]));
            return;
        }
        // A key-bound request (a CryptoObject) runs like any other (ADR 0099, amended
        // 2026-12-07): apps build the Cipher and ask once, with no earlier prompt to have
        // left a token, so requiring one refused every such request (banking apps).
        Session previous;
        synchronized (mLock) {
            previous = mSession;
            mSession = null;
        }
        if (previous != null) end(previous, BiometricConstants.BIOMETRIC_ERROR_CANCELED);
        boolean credential = (status[0] & BiometricAuthenticator.TYPE_CREDENTIAL) != 0;
        if ((status[0] & BiometricAuthenticator.TYPE_FINGERPRINT) != 0) {
            int unusable = lockedOut() ? BiometricConstants.BIOMETRIC_ERROR_LOCKOUT
                    : BiometricConstants.BIOMETRIC_SUCCESS;
            if (unusable == BiometricConstants.BIOMETRIC_SUCCESS) {
                SystemServer.log("auth: start fingerprint prompt (operationId="
                        + session.operationId + ")");
                startFingerprint(session, credential);
                return;
            }
            if (!credential) {
                SystemServer.log("auth: start refused: fingerprint locked out (operationId="
                        + session.operationId + ")");
                error(session, BiometricAuthenticator.TYPE_FINGERPRINT, unusable);
                return;
            }
            // BiometricService falls back to the credential when the sensor cannot be used.
        }
        int unavailable = unavailable(session);
        if (unavailable != BiometricConstants.BIOMETRIC_SUCCESS) {
            SystemServer.log("auth: start refused: credential unavailable " + unavailable
                    + " (operationId=" + session.operationId + ")");
            error(session, BiometricAuthenticator.TYPE_CREDENTIAL, unavailable);
            return;
        }
        if (!link(session)) return;
        synchronized (mLock) {
            mSession = session;
            SystemServer.log("auth: start credential prompt (operationId="
                    + session.operationId + ")");
            verifyCredential(session);
        }
    }

    private boolean link(Session session) {
        try {
            session.receiver.asBinder().linkToDeath(session, 0);
            session.linked = true;
            return true;
        } catch (RemoteException dead) {
            return false;  // the client is gone: nobody to answer
        }
    }

    /** Windows Hello's device-credential confirmation for the current session (mLock held). */
    private void verifyCredential(Session session) {
        session.fingerprint = false;
        try {
            session.verification = mBackend.verify(session.request,
                    result -> mHost.post(() -> verified(session, result)));
        } catch (RuntimeException e) {
            SystemServer.log("auth: Windows Hello verification did not start: " + e);
            mHost.post(() -> verified(session, WindowsHelloBackend.FAILED));
        }
    }

    /**
     * The fingerprint prompt (ADR 0098), offering the device credential when it is eligible.
     * As on a phone, the prompt is the system's, not the app's.
     */
    private void startFingerprint(Session session, boolean credentialEligible) {
        if (!link(session)) return;
        WindowsFingerprintBackend.Request q = session.fingerprintRequest;
        WindowsFingerprintBackend.Request request = new WindowsFingerprintBackend.Request(q.uid,
                q.pid, q.packageName, q.title, q.subtitle, q.description, q.negativeText,
                credentialEligible && q.credentialAllowed);
        synchronized (mLock) {
            mSession = session;
            session.fingerprint = true;
            try {
                WindowsFingerprintBackend.Verification verification = mFingerprint.verify(request,
                        new WindowsFingerprintBackend.Listener() {
                            @Override
                            public void onFailedAttempt() {
                                mHost.post(() -> failedAttempt(session));
                            }

                            @Override
                            public void onResult(int result) {
                                mHost.post(() -> fingerprintResult(session, result));
                            }
                        });
                session.verification = verification::cancel;
            } catch (RuntimeException e) {
                SystemServer.log("auth: fingerprint verification did not start: " + e);
                mHost.post(() -> fingerprintResult(session, WindowsFingerprintBackend.FAILED));
            }
        }
    }

    /** A finger that did not match: BiometricPrompt's onAuthenticationFailed, prompt stays. */
    private void failedAttempt(Session session) {
        synchronized (mLock) {
            if (mSession != session || !session.fingerprint) return;
        }
        recordReaderFailedAttempt();
        try {
            session.receiver.onAuthenticationFailed();
        } catch (RemoteException e) {
            SystemServer.log("auth: client gone before a failed attempt: " + e);
        }
    }

    private void fingerprintResult(Session session, int result) {
        boolean toCredential = result == WindowsFingerprintBackend.USE_CREDENTIAL
                && session.fingerprintRequest.credentialAllowed;
        synchronized (mLock) {
            if (mSession != session || !session.fingerprint) return;  // ended or switched
            if (result == WindowsFingerprintBackend.VERIFIED) {
                mLockoutUntil = 0;
                mReaderFailedAttempts = 0;
                mLastFingerprintToken = new AuthToken(mNextTokenId++, session.userId,
                        session.fingerprintRequest.packageName, fingerprintStrength(), now());
            }
            if (result == WindowsFingerprintBackend.LOCKOUT) {
                lockOutLocked();
            }
            if (toCredential) {
                session.fingerprint = false;
                session.verification = null;
            } else {
                mSession = null;
            }
        }
        if (toCredential) {
            // The prompt's "use PIN": the device credential, through Windows Hello.
            int unavailable = unavailable(session);
            if (unavailable == BiometricConstants.BIOMETRIC_SUCCESS) {
                synchronized (mLock) {
                    if (mSession == session) {
                        verifyCredential(session);
                        return;
                    }
                }
                return;  // canceled or replaced meanwhile; that path answered the client
            }
            synchronized (mLock) {
                if (mSession != session) return;
                mSession = null;
            }
            session.unlink();
            error(session, BiometricAuthenticator.TYPE_CREDENTIAL, unavailable);
            return;
        }
        session.unlink();
        try {
            switch (result) {
                case WindowsFingerprintBackend.VERIFIED:
                    session.receiver.onAuthenticationSucceeded(
                            BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC);
                    return;
                case WindowsFingerprintBackend.NEGATIVE:
                    // BiometricService: the client's negative button listener runs.
                    session.receiver.onDialogDismissed(BiometricPrompt.DISMISSED_REASON_NEGATIVE);
                    return;
                default:
                    error(session, BiometricAuthenticator.TYPE_FINGERPRINT,
                            toFingerprintError(result));
            }
        } catch (RemoteException e) {
            SystemServer.log("auth: client gone before its fingerprint result: " + e);
        }
    }

    private boolean lockedOut() {
        synchronized (mLock) {
            return lockedOutLocked();
        }
    }

    private boolean lockedOutLocked() {
        return mLockoutUntil != 0 && now() - mLockoutUntil < 0;
    }

    private void lockOutLocked() {
        long until = now() + LOCKOUT_MS;
        mLockoutUntil = until == 0 ? 1 : until;
        mReaderFailedAttempts = 0;
    }

    // --- shared reader lockout: the same timed lockout and attempt count across
    // BiometricPrompt (this service) and the legacy FingerprintManager (FingerprintService),
    // so a lockout on one API holds on the other and repeated single-attempt requests
    // accumulate instead of resetting a per-session native counter (ADR 0095/0098).

    /** Whether the fingerprint reader is in timed lockout right now. */
    boolean readerLockedOut() {
        return lockedOut();
    }

    /** A failed match on either API; locks the reader out once the threshold is reached. */
    void recordReaderFailedAttempt() {
        synchronized (mLock) {
            if (lockedOutLocked()) {
                return;
            }
            if (++mReaderFailedAttempts >= MAX_FAILED_ATTEMPTS) {
                lockOutLocked();
            }
        }
    }

    /** A successful match on either API; clears the shared attempt count and lockout. */
    void recordReaderVerified() {
        synchronized (mLock) {
            mReaderFailedAttempts = 0;
            mLockoutUntil = 0;
        }
    }

    /** The reader reported a lockout within one session; start the shared timed lockout. */
    void recordReaderLockout() {
        synchronized (mLock) {
            lockOutLocked();
        }
    }

    /**
     * The clock auth times are recorded on (ADR 0099 phase 2): elapsedRealtime, the
     * system-wide monotonic clock AOSP's getLastAuthenticationTime returns — not nanoTime,
     * whose origin is per-JVM and meaningless across processes. The keystore runs in the
     * app's process and compares against this same clock.
     */
    private static long now() {
        return SystemClock.elapsedRealtime();
    }

    /**
     * Why a credential confirmation cannot be offered, or BIOMETRIC_SUCCESS.
     */
    private int unavailable(Session session) {
        if (mBackend == null) return BiometricConstants.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        switch (mBackend.availability()) {
            case WindowsHelloBackend.AVAILABLE:
                return BiometricConstants.BIOMETRIC_SUCCESS;
            case WindowsHelloBackend.NOT_CONFIGURED_FOR_USER:
                return BiometricConstants.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL;
            default:
                return BiometricConstants.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        }
    }

    private void verified(Session session, int result) {
        synchronized (mLock) {
            // Canceled, replaced, its client died, or the prompt is the fingerprint's.
            if (mSession != session || session.fingerprint) return;
            mSession = null;
        }
        session.unlink();
        if (result == WindowsHelloBackend.VERIFIED) {
            synchronized (mLock) {
                mLastCredentialToken = new AuthToken(mNextTokenId++, session.userId,
                        session.request.packageName, Authenticators.DEVICE_CREDENTIAL, now());
            }
            try {
                session.receiver.onAuthenticationSucceeded(
                        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL);
            } catch (RemoteException e) {
                SystemServer.log("auth: client gone before its success: " + e);
            }
            return;
        }
        error(session, BiometricAuthenticator.TYPE_CREDENTIAL, toError(result));
    }

    /** BiometricService.handleCancelAuthentication: only the current request. */
    private void cancel(IBinder token, long requestId) {
        Session session;
        synchronized (mLock) {
            session = mSession;
            if (session == null || session.id != requestId || session.token != token) return;
            mSession = null;
        }
        end(session, BiometricConstants.BIOMETRIC_ERROR_CANCELED);
    }

    private void died(Session session) {
        WindowsHelloBackend.Verification verification;
        synchronized (mLock) {
            if (mSession != session) return;
            mSession = null;
            verification = session.verification;
        }
        session.linked = false;
        if (verification != null) verification.cancel();
    }

    /** Ends a session that was current: closes Windows' prompt, then tells the client. */
    private void end(Session session, int error) {
        WindowsHelloBackend.Verification verification;
        synchronized (mLock) {
            verification = session.verification;
        }
        if (verification != null) verification.cancel();
        session.unlink();
        error(session, session.modality(), error);
    }

    private static void error(Session session, int modality, int error) {
        try {
            session.receiver.onError(modality, error, 0 /* vendorCode */);
        } catch (RemoteException e) {
            SystemServer.log("auth: client gone before its error " + error + ": " + e);
        }
    }

    // --- AOSP's rules ---------------------------------------------------------------------

    /** Windows' result → BiometricConstants (ADR 0091's table). */
    static int toError(int result) {
        switch (result) {
            case WindowsHelloBackend.CANCELED:
                // An app's own cancel was answered already; this is the user's.
                return BiometricConstants.BIOMETRIC_ERROR_USER_CANCELED;
            case WindowsHelloBackend.RETRIES_EXHAUSTED:
                return BiometricConstants.BIOMETRIC_ERROR_LOCKOUT;
            case WindowsHelloBackend.NOT_CONFIGURED_FOR_USER:
                return BiometricConstants.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL;
            default:  // DeviceNotPresent, DisabledByPolicy, DeviceBusy, FAILED
                return BiometricConstants.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        }
    }

    /** Windows' fingerprint result → BiometricConstants (ADR 0098), apart from success/negative. */
    static int toFingerprintError(int result) {
        switch (result) {
            case WindowsFingerprintBackend.USER_CANCELED:
            case WindowsFingerprintBackend.NOT_FOREGROUND:  // SystemUI's owner-not-foreground
            case WindowsFingerprintBackend.USE_CREDENTIAL:  // not offered: treated as a close
                return BiometricConstants.BIOMETRIC_ERROR_USER_CANCELED;
            case WindowsFingerprintBackend.LOCKOUT:
                return BiometricConstants.BIOMETRIC_ERROR_LOCKOUT;
            case WindowsFingerprintBackend.CANCELED:
                return BiometricConstants.BIOMETRIC_ERROR_CANCELED;
            default:  // FAILED
                return BiometricConstants.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        }
    }

    private int fingerprintAvailability() {
        return mFingerprint == null ? WindowsFingerprintBackend.NO_HARDWARE
                : mFingerprint.availability();
    }

    /**
     * PreAuthInfo.getStatusForBiometricAuthenticator for the fingerprint reader: strength
     * first, then whether the reader works, then enrollment. Lockout is not a pre-auth
     * status here: a locked-out reader still counts as available, as on Android, and the
     * prompt reports BIOMETRIC_ERROR_LOCKOUT.
     */
    private int fingerprintStatus(int authenticators) {
        int availability = fingerprintAvailability();
        int strength = fingerprintStrength();
        int result;
        if (availability == WindowsFingerprintBackend.NO_HARDWARE) {
            result = BIOMETRIC_NO_HARDWARE;
        } else if ((strength & ~(authenticators & Authenticators.BIOMETRIC_MIN_STRENGTH)) != 0) {
            result = BIOMETRIC_INSUFFICIENT_STRENGTH;
        } else if (availability == WindowsFingerprintBackend.NOT_ENROLLED) {
            result = BIOMETRIC_NOT_ENROLLED;
        } else if (availability != WindowsFingerprintBackend.AVAILABLE) {
            result = BIOMETRIC_HARDWARE_NOT_DETECTED;
        } else {
            result = AUTHENTICATOR_OK;
        }
        // Diagnostic (2026-12-06): the strength and the reader state decide
        // whether an app offers fingerprint at all — log them with the answer.
        SystemServer.log("auth: fingerprint status authenticators=" + authenticators
                + " strength=" + strength + " availability=" + availability + " -> " + result);
        return result;
    }

    /**
     * PreAuthInfo.getInternalStatus: {modality bits, status}. PreAuthInfo asks
     * ITrustManager.isDeviceSecure for credentialAvailable; the only sensor is the
     * fingerprint reader.
     */
    private int[] status(int authenticators, int userId) {
        boolean biometric = (authenticators & Authenticators.BIOMETRIC_WEAK) != 0;
        boolean credential = (authenticators & Authenticators.DEVICE_CREDENTIAL) != 0;
        int sensor = biometric ? fingerprintStatus(authenticators) : BIOMETRIC_NO_HARDWARE;
        if (credential) {
            int modality = 0;
            if (sensor == AUTHENTICATOR_OK) modality |= BiometricAuthenticator.TYPE_FINGERPRINT;
            if (mHost.isDeviceSecure(userId)) modality |= BiometricAuthenticator.TYPE_CREDENTIAL;
            return modality != 0 ? new int[] {modality, AUTHENTICATOR_OK}
                    : new int[] {BiometricAuthenticator.TYPE_CREDENTIAL, CREDENTIAL_NOT_ENROLLED};
        }
        if (!biometric && authenticators == Authenticators.IDENTITY_CHECK) {
            // Identity Check is never active: Gesher has no setting or Strong biometric for it.
            return new int[] {BiometricAuthenticator.TYPE_NONE,
                    MANDATORY_BIOMETRIC_UNAVAILABLE_ERROR};
        }
        if (sensor == BIOMETRIC_NO_HARDWARE) {
            return new int[] {BiometricAuthenticator.TYPE_NONE, BIOMETRIC_NO_HARDWARE};
        }
        return new int[] {BiometricAuthenticator.TYPE_FINGERPRINT, sensor};
    }

    /** Utils.authenticatorStatusToBiometricConstant. */
    private static int toBiometricConstant(int status) {
        switch (status) {
            case AUTHENTICATOR_OK:
                return BiometricConstants.BIOMETRIC_SUCCESS;
            case BIOMETRIC_NO_HARDWARE:
            case BIOMETRIC_INSUFFICIENT_STRENGTH:
                return BiometricConstants.BIOMETRIC_ERROR_HW_NOT_PRESENT;
            case BIOMETRIC_NOT_ENROLLED:
                return BiometricConstants.BIOMETRIC_ERROR_NO_BIOMETRICS;
            case CREDENTIAL_NOT_ENROLLED:
                return BiometricConstants.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL;
            case MANDATORY_BIOMETRIC_UNAVAILABLE_ERROR:
                return BiometricConstants.BIOMETRIC_ERROR_IDENTITY_CHECK_NOT_ACTIVE;
            default:
                return BiometricConstants.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        }
    }

    /** Utils.biometricConstantsToBiometricManager, for the constants above. */
    private static int toBiometricManager(int constant) {
        switch (constant) {
            case BiometricConstants.BIOMETRIC_SUCCESS:
                return BiometricManager.BIOMETRIC_SUCCESS;
            case BiometricConstants.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL:
            case BiometricConstants.BIOMETRIC_ERROR_NO_BIOMETRICS:
                return BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED;
            case BiometricConstants.BIOMETRIC_ERROR_HW_NOT_PRESENT:
                return BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE;
            case BiometricConstants.BIOMETRIC_ERROR_IDENTITY_CHECK_NOT_ACTIVE:
                return BiometricManager.BIOMETRIC_ERROR_IDENTITY_CHECK_NOT_ACTIVE;
            default:
                return BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        }
    }

    /** Utils.isValidAuthenticatorConfig; invalid is BiometricService's SecurityException. */
    private void validate(int authenticators) {
        if (authenticators == 0) return;
        int allowed = Authenticators.DEVICE_CREDENTIAL | Authenticators.BIOMETRIC_MIN_STRENGTH
                | Authenticators.IDENTITY_CHECK;
        boolean valid;
        if ((authenticators & ~allowed) != 0) {
            valid = false;
        } else {
            int biometric = authenticators & Authenticators.BIOMETRIC_MIN_STRENGTH;
            if (biometric == Authenticators.EMPTY_SET
                    && (authenticators & Authenticators.DEVICE_CREDENTIAL) != 0) {
                valid = true;
            } else if (biometric == Authenticators.BIOMETRIC_STRONG
                    || biometric == Authenticators.BIOMETRIC_WEAK) {
                valid = true;
            } else if ((authenticators & Authenticators.IDENTITY_CHECK) != 0) {
                enforce(SET_BIOMETRIC_DIALOG_ADVANCED);
                valid = true;
            } else {
                valid = false;
            }
        }
        if (!valid) throw new SecurityException("Invalid authenticator configuration");
    }

    /**
     * BiometricManager.Strings: the fingerprint's string when the reader is strong enough
     * for the request (enrolled or not, as AOSP's), else the credential's, or null.
     */
    private CharSequence strings(int userId, int authenticators, String fingerprint,
            String fingerprintOrLock, String lock) {
        checkUser(userId);
        validate(authenticators);
        boolean credential = (authenticators & Authenticators.DEVICE_CREDENTIAL) != 0;
        if ((authenticators & Authenticators.BIOMETRIC_WEAK) != 0) {
            int sensor = fingerprintStatus(authenticators);
            if (sensor == AUTHENTICATOR_OK || sensor == BIOMETRIC_NOT_ENROLLED) {
                return mHost.string(credential ? fingerprintOrLock : fingerprint);
            }
        }
        return credential ? mHost.string(lock) : null;
    }

    private static String text(CharSequence value) {
        return value == null ? null : value.toString();
    }

    /** What Windows' prompt says: the app's title, subtitle and description. */
    private static String message(PromptInfo info) {
        StringBuilder text = new StringBuilder();
        for (CharSequence part : new CharSequence[] {
                info.getTitle(), info.getSubtitle(), info.getDescription()}) {
            if (part == null || part.length() == 0) continue;
            if (text.length() > 0) text.append('\n');
            text.append(part);
        }
        return text.toString();
    }

    private long fastFail(IBiometricServiceReceiver receiver) {
        if (receiver != null) {
            try {
                receiver.onError(BiometricAuthenticator.TYPE_NONE,
                        BiometricConstants.BIOMETRIC_ERROR_CANCELED, 0);
            } catch (RemoteException e) {
                SystemServer.log("auth: fast fail not delivered: " + e);
            }
        }
        return -1;
    }

    /** AuthService.checkPermission: USE_FINGERPRINT, or else USE_BIOMETRIC. */
    private void checkPermission() {
        if (!mHost.hasPermission(Manifest.permission.USE_FINGERPRINT, Binder.getCallingPid(),
                Binder.getCallingUid())) {
            if (!mHost.hasPermission(Manifest.permission.USE_BIOMETRIC, Binder.getCallingPid(),
                    Binder.getCallingUid())) {
                throw new SecurityException("Must have USE_BIOMETRIC permission");
            }
        }
    }

    /** Another user's request needs USE_BIOMETRIC_INTERNAL, the caller's own the public one. */
    private void checkUser(int userId) {
        if (userId != UserHandle.getCallingUserId()) {
            enforce(USE_BIOMETRIC_INTERNAL);
        } else {
            checkPermission();
        }
    }

    private void enforce(String permission) {
        if (!mHost.hasPermission(permission, Binder.getCallingPid(), Binder.getCallingUid())) {
            throw new SecurityException("Must have " + permission + " permission");
        }
    }
}
