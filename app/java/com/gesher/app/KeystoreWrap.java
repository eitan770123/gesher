package com.gesher.app;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * GKS2: the GKS1 payload encrypted with the TPM-wrapped master key (ADR 0099).
 * The format keeps the GKS1 entry encoding untouched: a GKS2 file decrypts to
 * exactly the bytes a GKS1 file holds after its magic, so the existing parser
 * runs on the decrypted payload with no change.
 *
 * <p>Layout of a GKS2 file: magic {@code "GKS2"} (4 bytes), a 12-byte random
 * nonce, then AES-256-GCM ciphertext with its 16-byte tag appended (one
 * {@code doFinal} output). A flipped bit anywhere fails authentication: the
 * cipher throws, it never returns wrong plaintext.
 *
 * <p>Layout of the wrapped master key file ({@link #WRAP_FILE}): magic
 * {@code "GKW1"} (4 bytes), the wrapped key's length (4 bytes), the wrapped
 * key (RSA-2048 OAEP-SHA256 output, 256 bytes).
 */
final class KeystoreWrap {
    static final int MAGIC_GKS2 = 0x474b5332;  // "GKS2"
    static final int MAGIC_GKS1 = 0x474b5331;  // "GKS1", AndroidKeyStore.MAGIC
    static final int MAGIC_GKW1 = 0x474b5731;  // "GKW1"
    static final String WRAP_FILE = ".gesher-keystore.wrap";
    static final int MASTER_KEY_BYTES = 32;    // AES-256
    static final int GCM_NONCE_BYTES = 12;
    static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;

    private KeystoreWrap() {
    }

    static boolean isGks2(int magic) {
        return magic == MAGIC_GKS2;
    }

    static boolean isGks1(int magic) {
        return magic == MAGIC_GKS1;
    }

    /** A fresh random master key. */
    static SecretKey newMasterKey() {
        byte[] raw = new byte[MASTER_KEY_BYTES];
        new SecureRandom().nextBytes(raw);
        return masterKeyFromBytes(raw);
    }

    static SecretKey masterKeyFromBytes(byte[] raw) {
        if (raw == null || raw.length != MASTER_KEY_BYTES) {
            throw new IllegalArgumentException("a master key is 32 bytes");
        }
        return new SecretKeySpec(raw, "AES");
    }

    /** The GKS1 body encrypted: magic + nonce + ciphertext with tag. */
    static byte[] encrypt(byte[] plain, SecretKey master) throws GeneralSecurityException {
        if (plain == null || master == null) throw new IllegalArgumentException("plain and key");
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, master, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        byte[] sealed = cipher.doFinal(plain);
        ByteArrayOutputStream out = new ByteArrayOutputStream(4 + GCM_NONCE_BYTES + sealed.length);
        out.write((MAGIC_GKS2 >>> 24) & 0xff);
        out.write((MAGIC_GKS2 >>> 16) & 0xff);
        out.write((MAGIC_GKS2 >>> 8) & 0xff);
        out.write(MAGIC_GKS2 & 0xff);
        out.write(nonce, 0, nonce.length);
        out.write(sealed, 0, sealed.length);
        return out.toByteArray();
    }

    /** The GKS1 body of a GKS2 file. Throws on a bad magic, a short file or a bad tag. */
    static byte[] decrypt(byte[] gks2, SecretKey master) throws GeneralSecurityException {
        if (gks2 == null || master == null) throw new IllegalArgumentException("file and key");
        if (gks2.length < 4 + GCM_NONCE_BYTES + GCM_TAG_BYTES) {
            throw new GeneralSecurityException("short GKS2 file");
        }
        int magic = ((gks2[0] & 0xff) << 24) | ((gks2[1] & 0xff) << 16)
                | ((gks2[2] & 0xff) << 8) | (gks2[3] & 0xff);
        if (magic != MAGIC_GKS2) throw new GeneralSecurityException("not a GKS2 file");
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        System.arraycopy(gks2, 4, nonce, 0, nonce.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, master, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        return cipher.doFinal(gks2, 4 + GCM_NONCE_BYTES,
                gks2.length - 4 - GCM_NONCE_BYTES);
    }

    /** The wrap file's bytes for a wrapped master key. */
    static byte[] encodeWrapFile(byte[] wrapped) throws IOException {
        if (wrapped == null) throw new IllegalArgumentException("wrapped key");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(8 + wrapped.length);
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(MAGIC_GKW1);
        out.writeInt(wrapped.length);
        out.write(wrapped);
        out.flush();
        return bytes.toByteArray();
    }

    /** The wrapped master key of a wrap file. Throws on a bad magic or a short file. */
    static byte[] decodeWrapFile(byte[] file) throws IOException {
        if (file == null || file.length < 8) throw new IOException("short wrap file");
        DataInputStream in = new DataInputStream(
                new java.io.ByteArrayInputStream(file));
        if (in.readInt() != MAGIC_GKW1) throw new IOException("not a Gesher wrap file");
        int length = in.readInt();
        if (length < 0 || length > file.length - 8) throw new IOException("bad wrapped length");
        byte[] wrapped = new byte[length];
        in.readFully(wrapped);
        return wrapped;
    }
}
