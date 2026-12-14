/*
 * Copyright (C) 2026 The Gesher Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.gesher.server;

/**
 * The TPM wrapping key over NCrypt (ADR 0099; compat/devices/keywrap_jni.cc
 * and keywrap_win.cc). One persistent RSA-2048 key per app, in the Microsoft
 * Platform Crypto Provider: its private part never leaves the TPM.
 *
 * <p>Wrapping a master key uses the public part and is silent. The native
 * bridge requests {@code NCRYPT_UI_PROTECT_KEY_FLAG}, but permits providers
 * that reject that policy as unsupported. Unwrapping therefore does not
 * guarantee a consent prompt or Hello verification. Wrapping protects stored
 * bytes, not individual Android key operations. There is no software-provider
 * fallback: without a TPM, {@link #status} answers {@link #NO_PROVIDER}.
 * An existing encrypted store must remain intact when its key is unavailable.
 *
 * <p>Public (not package-private like {@code WindowsHello}) because the
 * AndroidKeyStore provider runs in app processes, in another package.
 * No JNI callbacks: wrap and unwrap return, once, with the bytes or null;
 * keyStatus returns one of the status codes above.
 */
public final class WindowsKeyWrap {
    /** The machine can wrap keys (a TPM key exists or can be created). */
    public static final int READY = 0;
    /** No TPM / the Platform Crypto Provider is unavailable. */
    public static final int NO_PROVIDER = 1;
    /** No wrapping key by this name is accessible under the current Windows identity. */
    public static final int NO_KEY = 2;
    /** The provider's key is not hardware-backed after all. */
    public static final int NOT_HARDWARE = 3;
    /** The user dismissed Windows' consent prompt. */
    public static final int CANCELED = 4;
    /** A Windows call failed; {@code hr[0]} says which. */
    public static final int ERROR = 5;

    private WindowsKeyWrap() {
    }

    /** The bridge, or null when the natives are not in this runtime (host tests, old builds). */
    public static WindowsKeyWrap create() {
        try {
            nativeStatus(new int[1]);
            return new WindowsKeyWrap();
        } catch (UnsatisfiedLinkError unavailable) {
            return null;
        }
    }

    /**
     * Whether this machine can wrap keys. Never creates a key and never
     * prompts: opening the provider is the whole question.
     */
    public int status(int[] hr) {
        return nativeStatus(hr);
    }

    /** Wraps {@code plain} (at most 190 bytes) with the app's TPM key, creating it if needed. */
    public byte[] wrap(String packageName, byte[] plain) {
        if (packageName == null || plain == null) return null;
        int[] hr = new int[1];
        return nativeWrap(packageName, plain, hr);
    }

    /** Unwraps with the app's TPM key; consent UI depends on provider support. */
    public byte[] unwrap(String packageName, byte[] wrapped) {
        if (packageName == null || wrapped == null) return null;
        int[] hr = new int[1];
        return nativeUnwrap(packageName, wrapped, hr);
    }

    /**
     * Whether the app's TPM wrapping key exists, without creating it and
     * without prompting: {@link #READY} when it exists and is hardware-backed,
     * {@link #NO_KEY} when the current Windows identity cannot find a key by
     * this name, {@link #NOT_HARDWARE}, {@link #NO_PROVIDER} or {@link #ERROR}
     * otherwise. A missing key does not establish that another identity's key
     * is lost. The keystore preserves its store, wrap and recovery files and
     * fails closed when unwrapping is unavailable, including {@code NO_KEY}.
     */
    public int keyStatus(String packageName) {
        if (packageName == null) return ERROR;
        int[] hr = new int[1];
        return nativeKeyStatus(packageName, hr);
    }

    private static native int nativeStatus(int[] hr);

    private static native byte[] nativeWrap(String packageName, byte[] plain, int[] hr);

    private static native byte[] nativeUnwrap(String packageName, byte[] wrapped, int[] hr);

    private static native int nativeKeyStatus(String packageName, int[] hr);
}
