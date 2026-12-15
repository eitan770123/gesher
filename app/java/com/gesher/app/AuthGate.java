/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.app;

import java.security.UnrecoverableKeyException;
import java.util.HashMap;
import java.util.Map;

/**
 * The keystore's side of the auth token (ADR 0099 phase 2): whether a key that requires
 * user authentication may be released.
 *
 * <p>Release-time correction (2026-12-06): this gate is no longer consulted by
 * {@code AndroidKeyStore}'s {@code engineGetKey}/{@code engineGetEntry}. Real Android
 * (AOSP's AndroidKeyStoreSpi) returns the key at {@code getKey} and enforces
 * authentication at Cipher/Signature/Mac init; the release-time check broke real
 * apps (Discount reads its saved password without a prior prompt, so no fresh
 * token exists). {@code AuthGate} is kept, unchanged in logic, for phase 3
 * use-time enforcement, and its logic is covered by direct contract tests
 * ({@code KeystoreAuthContracts.gateLogic}). Until phase 3, authentication is
 * enforced at CryptoObject time by {@code AuthService.start}'s
 * fresh-operation-token check.
 *
 * <p>On a device, keystore2 holds the operation and Gatekeeper holds the token; the
 * keystore service checks both before the operation runs. Gesher has neither, and the
 * provider runs in the app's own process, so — when phase 3 wires it in — the check
 * happens here, at the use of the key: the provider asks the system server's
 * {@code auth} service — the existing {@code IAuthService.getLastAuthenticationTime}
 * (no new binder method; AOSP's AIDL is generated, and the timestamp is all the
 * provider needs) — whether the user authenticated with the required authenticators,
 * and whether that authentication is still fresh for the key's validity window.
 *
 * <p>Two gates, both must hold (this is what makes a STRONG claim honest):
 * <ol>
 * <li>The store is TPM-wrapped ({@link AndroidKeyStore#isHardwareBacked}): the key
 * material is encrypted under a master key only the TPM can unwrap. A GKS1 store (no
 * TPM) never releases an auth-bound key, however fresh the authentication is.</li>
 * <li>A fresh token exists: the last authentication of the required kind happened
 * within the key's validity window ({@code setUserAuthenticationValidityDurationSeconds}).
 * A per-use key (validity -1 or 0) needs a token newer than the one that authorized
 * the last release of the same alias — each release consumes its token.</li>
 * </ol>
 * Both clocks are {@code SystemClock.elapsedRealtime()}, the system-wide monotonic
 * clock the auth service records on; a token from the future (a clock that went
 * backwards) never authorizes. Any failure to reach the auth service fails closed:
 * the key is not released.
 *
 * <p>What this is not: operation binding. A software provider cannot gate the <i>use</i>
 * of a key — once {@code getKey} returns it, any Cipher can use it — so the supported
 * flow is authenticate first (a plain BiometricPrompt), then fetch the key and use it.
 * A CryptoObject prompt is approved only with a token that already exists (AuthService,
 * {@code operationId}); the single-prompt CryptoObject flow of a phone cannot work
 * securely here. True operation binding needs phase 3 (KeyMint/keystore2).
 */
final class AuthGate {
    /** BiometricManager.BIOMETRIC_NO_AUTHENTICATION: no authentication of this kind. */
    static final long NO_AUTHENTICATION = -1;

    /** The system server's auth service, as the provider asks it. */
    interface Service {
        long lastAuthenticationTime(int userId, int authenticators);
    }

    /** Monotonic clock source, overridable in host-JVM tests without Android natives. */
    interface Clock {
        long now();
    }

    private static volatile Service sTestService;
    private static volatile Boolean sTestHardwareBacked;
    private static volatile Clock sTestClock;
    /** The auth time that authorized the last per-use release of each alias. */
    private static final Map<String, Long> sUsedTokens = new HashMap<>();

    private AuthGate() {
    }

    /** Tests only: the auth service to ask instead of the system server's. */
    static void setServiceForTest(Service service) {
        sTestService = service;
    }

    /** Tests only: whether the store counts as TPM-wrapped. */
    static void setHardwareBackedForTest(Boolean backed) {
        sTestHardwareBacked = backed;
    }

    /** Tests only: the monotonic clock to read instead of SystemClock.elapsedRealtime(). */
    static void setClockForTest(Clock clock) {
        sTestClock = clock;
    }

    /** Tests only: forgets the injected service, clock, hardware answer and used tokens. */
    static void resetForTest() {
        sTestService = null;
        sTestHardwareBacked = null;
        sTestClock = null;
        synchronized (sUsedTokens) {
            sUsedTokens.clear();
        }
    }

    private static long now() {
        Clock clock = sTestClock;
        return clock != null ? clock.now() : android.os.SystemClock.elapsedRealtime();
    }

    static int currentUser() {
        return android.os.UserHandle.myUserId();
    }

    /** Whether this store's keys are TPM-wrapped (phase 1). */
    static boolean isHardwareBacked() {
        Boolean test = sTestHardwareBacked;
        if (test != null) return test;
        return AndroidKeyStore.isHardwareBacked();
    }

    /** The last authentication of this kind, or {@link #NO_AUTHENTICATION}. */
    static long lastAuthenticationTime(int userId, int authenticators) {
        Service service = sTestService;
        if (service != null) {
            try {
                return service.lastAuthenticationTime(userId, authenticators);
            } catch (RuntimeException e) {
                AndroidKeyStore.log("the test auth service failed: " + e);
                return NO_AUTHENTICATION;
            }
        }
        try {
            android.os.IBinder binder = android.os.ServiceManager.getService(
                    android.content.Context.AUTH_SERVICE);
            if (binder == null) return NO_AUTHENTICATION;
            android.hardware.biometrics.IAuthService auth =
                    android.hardware.biometrics.IAuthService.Stub.asInterface(binder);
            return auth.getLastAuthenticationTime(userId, authenticators);
        } catch (Exception e) {
            // RemoteException, a SecurityException (no USE_BIOMETRIC), a dead service:
            // none of them is an authentication. Fail closed.
            AndroidKeyStore.log("cannot ask the auth service: " + e);
            return NO_AUTHENTICATION;
        }
    }

    /**
     * Whether an authentication at {@code last} still authorizes a release for a key
     * usable for {@code validitySeconds} after it. A per-use key (validity at most 0)
     * consumes its token: the next release needs a newer authentication.
     */
    static boolean authorizes(long last, int validitySeconds, String alias) {
        if (last == NO_AUTHENTICATION) return false;
        long now = now();
        if (last > now) return false;  // a clock that went backwards: never trust it
        if (validitySeconds > 0) {
            return now - last <= (long) validitySeconds * 1000;
        }
        synchronized (sUsedTokens) {
            Long used = sUsedTokens.get(alias);
            if (used != null && last <= used) return false;
            sUsedTokens.put(alias, last);
            return true;
        }
    }

    /**
     * Whether a key that needs {@code authenticators} may be released now. Both gates
     * (above) must hold; a per-use release consumes its token.
     */
    static boolean authorizesRelease(int authenticators, int validitySeconds, String alias) {
        if (!isHardwareBacked()) return false;
        long last = lastAuthenticationTime(currentUser(), authenticators);
        return authorizes(last, validitySeconds, alias);
    }

    /**
     * Releases a key that needs authentication, or throws: the key is not handed out
     * without a TPM-wrapped store and a fresh token.
     */
    static void requireRelease(int authenticators, int validitySeconds, String alias)
            throws UnrecoverableKeyException {
        if (!authorizesRelease(authenticators, validitySeconds, alias)) {
            throw new UnrecoverableKeyException("user authentication required for " + alias
                    + ": no fresh authentication, or the store is not TPM-wrapped");
        }
    }
}
