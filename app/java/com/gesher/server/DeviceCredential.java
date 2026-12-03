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
 * before; a busy or policy-disabled verifier is not secure either, fail-closed
 * and only until Windows answers Available again.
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

    /** Whether {@code backend} can confirm a credential for the signed-in user. */
    static boolean isSecure(WindowsHelloBackend backend) {
        return backend != null && backend.availability() == WindowsHelloBackend.AVAILABLE;
    }
}
