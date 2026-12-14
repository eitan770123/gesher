/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

/**
 * The device credential (ADR 0091, phase 2): whether the device is secure is
 * whether the signed-in Windows user can confirm a credential through Windows
 * Hello (UserConsentVerifier availability). The fingerprint reader is not a
 * credential, and a Windows password alone is not one either: phase 2 ties
 * "secure" to a credential Gesher can actually verify (ADR 0091, open
 * question 3), so the confirm-credential flow never promises what it cannot
 * do. With no backend (host tests, old builds) the device is not secure, as
 * before. A configured credential stays secure while the verifier is only
 * momentarily busy (DEVICE_BUSY): "secure" reflects whether a credential is
 * enrolled, not whether a prompt can run this instant, so it does not flip
 * during an in-progress verification. A missing, unconfigured or
 * policy-disabled credential is not secure (fail-closed).
 *
 * <p>Every surface that answers "is the device secure" reads this one method,
 * so they cannot disagree: TrustService's {@code isDeviceSecure} (what
 * KeyguardManager and AuthService's {@code credentialAvailable} see),
 * WindowManagerService's {@code isKeyguardSecure}, and the
 * {@code FEATURE_SECURE_LOCK_SCREEN} declaration.
 */
final class DeviceCredential {
    private DeviceCredential() {
    }

    /** Whether {@code backend} has a credential enrolled for the signed-in user. */
    static boolean isSecure(WindowsHelloBackend backend) {
        if (backend == null) {
            return false;
        }
        int availability = backend.availability();
        // DEVICE_BUSY means a credential is enrolled but the verifier is busy right now
        // (e.g. a verification is in progress): still secure, so the answer does not flip
        // mid-operation. Only a missing, unconfigured or policy-disabled credential is not.
        return availability == WindowsHelloBackend.AVAILABLE
                || availability == WindowsHelloBackend.DEVICE_BUSY;
    }
}
