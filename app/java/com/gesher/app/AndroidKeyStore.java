package com.gesher.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.UnrecoverableEntryException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

/**
 * The "AndroidKeyStore" JCA provider, in the app's own process.
 *
 * <p>On a device the zygote installs android.security.keystore2.AndroidKeyStoreProvider
 * (ZygoteInit.warmUpJcaProviders), whose keys live in the keystore2 service and KeyMint,
 * and are used through the provider's own Cipher, Signature and Mac. Gesher has no zygote
 * and no keystore2 service, so KeyStore.getInstance("AndroidKeyStore") failed with
 * "AndroidKeyStore not found" (ForgeRock's SecretKeyEncryptor, androidx.security, Tink).
 *
 * <p>This provider keeps the same API over software keys: KeyStore "AndroidKeyStore",
 * KeyGenerator AES and HmacSHA* and KeyPairGenerator RSA and EC, initialized with a
 * KeyGenParameterSpec (or the older KeyPairGeneratorSpec). Keys are plain
 * javax.crypto/java.security keys (SecretKeySpec, Conscrypt's RSA and EC keys) inside,
 * handed to the app as {@link StoreKey}s: {@code AndroidKeyStoreOps} runs the Cipher,
 * Signature and Mac of the other providers on them, as keystore operations a
 * CryptoObject accepts. Key pairs get a self-signed
 * certificate from the spec's subject, serial and validity, as KeyMint gives them.
 *
 * <p>The keys of an app are in its data directory ({@value #FILE}). When the
 * machine has a TPM, the file is GKS2 (ADR 0099): the GKS1 payload encrypted
 * with a random AES-256 master key that only the TPM-held wrapping key can
 * unwrap — Windows asks for Hello on every unwrap, once per process. Without
 * a TPM the file stays GKS1, unencrypted, as before: the Windows user's
 * profile protects it, nothing binds it to the hardware or to the user's
 * authentication. The user-authentication requirement from the spec is
 * recorded on the entry (ADR 0099 phase 2), but {@code getKey} and
 * {@code getEntry} release the key without checking it — like AOSP's
 * AndroidKeyStoreSpi, which enforces authentication at Cipher/Signature/Mac
 * init (operation time), not at release time. Checking it at release broke
 * real apps (Discount reads its saved password without a prior prompt, so
 * no fresh token exists). A CryptoObject prompt authenticates the user
 * (AuthService, FingerprintService); enforcement at the key's use needs
 * phase 3 (KeyMint/keystore2).
 * Purposes, StrongBox and attestation are still not enforced. Before the
 * app's Application exists, keys are kept in memory and written to the
 * file once it does.
 */
public final class AndroidKeyStore extends Provider {
    private static final long serialVersionUID = 1L;

    static final String NAME = "AndroidKeyStore";
    static final String FILE = ".gesher-keystore";

    @SuppressWarnings("deprecation")  // Provider(String, double, String) is the only
    public AndroidKeyStore() {        // constructor Android's Provider offers.
        super(NAME, 1.0, "Gesher's AndroidKeyStore: software keys in the app's data directory");
        put("KeyStore." + NAME, Spi.class.getName());
        put("KeyGenerator.AES", Aes.class.getName());
        put("KeyGenerator.HmacSHA1", HmacSha1.class.getName());
        put("KeyGenerator.HmacSHA224", HmacSha224.class.getName());
        put("KeyGenerator.HmacSHA256", HmacSha256.class.getName());
        put("KeyGenerator.HmacSHA384", HmacSha384.class.getName());
        put("KeyGenerator.HmacSHA512", HmacSha512.class.getName());
        put("KeyPairGenerator.RSA", Rsa.class.getName());
        put("KeyPairGenerator.EC", Ec.class.getName());
    }

    /**
     * Appends this provider to the configured providers (security.provider.N), after
     * Android's, as AndroidKeyStoreProvider.install adds it last. Nothing is loaded until
     * JCA first looks for a provider. {@code configured} is the list Digests wrote, or
     * null when it left the configuration as it was.
     */
    static void configure(List<String> configured) {
        String className = AndroidKeyStore.class.getName();
        if (configured != null) {
            if (!configured.contains(OPS)) configured.add(0, OPS);
            if (!configured.contains(className)) configured.add(className);
            return;
        }
        List<String> names = new ArrayList<>();
        for (int i = 1; ; i++) {
            String name = Security.getProperty("security.provider." + i);
            if (name == null) break;
            if (!name.trim().isEmpty()) names.add(name);
        }
        boolean ops = false;
        boolean store = false;
        for (String name : names) {
            String first = name.trim().split("\\s+")[0];
            ops |= first.equals(OPS);
            store |= first.equals(className);
        }
        if (ops && store) return;
        if (!ops) names.add(0, OPS);
        if (!store) names.add(className);
        for (int i = 0; i < names.size(); i++) {
            Security.setProperty("security.provider." + (i + 1), names.get(i));
        }
    }

    /**
     * The provider of the Cipher, Signature and Mac that work on this provider's keys
     * (AndroidKeyStoreOps), first in the list as AOSP's AndroidKeyStoreBCWorkaround is.
     */
    private static final String OPS = "com.gesher.app.AndroidKeyStoreOps";

    // --- the keys an app holds -------------------------------------------

    /**
     * A key this provider handed to the app. On a device a keystore key is an
     * AndroidKeyStoreKey that only keystore2's own Cipher, Signature and Mac accept, and
     * those are KeyStoreCryptoOperations: BiometricPrompt.CryptoObject and
     * FingerprintManager.CryptoObject ask them for the operation handle
     * (AndroidKeyStoreProvider.getKeyStoreOperationHandle) and throw
     * IllegalArgumentException for any other Cipher, Signature or Mac. So the keys
     * handed out are of these classes: AndroidKeyStoreOps takes them (and only them)
     * and runs the other providers' Cipher, Signature and Mac on {@link #plain}. The
     * keys still give their encoding, so a provider used by name works with them too.
     */
    interface StoreKey {
        Key plain();
    }

    static final class StoreSecretKey extends SecretKeySpec implements StoreKey {
        private static final long serialVersionUID = 1L;

        StoreSecretKey(SecretKey key) {
            super(key.getEncoded(), key.getAlgorithm());
        }

        @Override
        public Key plain() {
            return new SecretKeySpec(getEncoded(), getAlgorithm());
        }
    }

    static class StorePrivateKey implements PrivateKey, StoreKey {
        private static final long serialVersionUID = 1L;
        final PrivateKey key;

        StorePrivateKey(PrivateKey key) {
            this.key = key;
        }

        @Override
        public Key plain() {
            return key;
        }

        @Override
        public String getAlgorithm() {
            return key.getAlgorithm();
        }

        @Override
        public String getFormat() {
            return key.getFormat();
        }

        @Override
        public byte[] getEncoded() {
            return key.getEncoded();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof StorePrivateKey && key.equals(((StorePrivateKey) o).key);
        }

        @Override
        public int hashCode() {
            return key.hashCode();
        }
    }

    static final class StoreRsaPrivateKey extends StorePrivateKey
            implements java.security.interfaces.RSAKey {
        private static final long serialVersionUID = 1L;

        StoreRsaPrivateKey(PrivateKey key) {
            super(key);
        }

        @Override
        public BigInteger getModulus() {
            return ((java.security.interfaces.RSAKey) key).getModulus();
        }
    }

    static final class StoreEcPrivateKey extends StorePrivateKey
            implements java.security.interfaces.ECKey {
        private static final long serialVersionUID = 1L;

        StoreEcPrivateKey(PrivateKey key) {
            super(key);
        }

        @Override
        public java.security.spec.ECParameterSpec getParams() {
            return ((java.security.interfaces.ECKey) key).getParams();
        }
    }

    /** The key as the app gets it: a {@link StoreKey}. */
    static Key handOut(Key key) {
        if (key == null || key instanceof StoreKey) return key;
        if (key instanceof SecretKey) return new StoreSecretKey((SecretKey) key);
        if (key instanceof java.security.interfaces.RSAKey) {
            return new StoreRsaPrivateKey((PrivateKey) key);
        }
        if (key instanceof java.security.interfaces.ECKey) {
            return new StoreEcPrivateKey((PrivateKey) key);
        }
        return key instanceof PrivateKey ? new StorePrivateKey((PrivateKey) key) : key;
    }

    /** The key the other providers work with (what the store keeps). */
    static Key plain(Key key) {
        return key instanceof StoreKey ? ((StoreKey) key).plain() : key;
    }

    // --- the keys --------------------------------------------------------

    private static final int SECRET = 1;
    private static final int PRIVATE = 2;
    private static final int TRUSTED = 3;
    private static final int MAGIC = 0x474b5331;  // "GKS1"

    /** One alias: a secret key, a private key and its chain, or a trusted certificate. */
    private static final class Entry {
        final int kind;
        final Key key;               // SECRET, PRIVATE
        final Certificate[] chain;   // PRIVATE: the key's chain; TRUSTED: the certificate
        final Date created;
        /** Whether the key needs user authentication to be used (ADR 0099 phase 2).
         * Recorded for phase 3 (use-time enforcement); {@code getKey}/{@code getEntry}
         * release the key without checking it, like AOSP. */
        final boolean authRequired;
        /** Seconds an authentication stays fresh for this key; at most 0: every use. */
        final int authValiditySeconds;
        /** The authenticators the key accepts (BiometricManager.Authenticators). */
        final int authAuthenticators;

        Entry(int kind, Key key, Certificate[] chain, Date created) {
            this(kind, key, chain, created, null);
        }

        Entry(int kind, Key key, Certificate[] chain, Date created,
                AuthRequirement requirement) {
            this.kind = kind;
            this.key = plain(key);
            this.chain = chain;
            this.created = created;
            this.authRequired = requirement != null;
            this.authValiditySeconds = requirement != null ? requirement.validitySeconds : -1;
            this.authAuthenticators = requirement != null ? requirement.authenticators : 0;
        }

        /** This entry with its auth requirement (read from the file's auth table). */
        Entry withAuth(boolean required, int validitySeconds, int authenticators) {
            return new Entry(kind, key, chain, created,
                    required ? new AuthRequirement(authenticators, validitySeconds) : null);
        }
    }

    /** The user-authentication requirement of a key, from its spec or protection. */
    private static final class AuthRequirement {
        final int authenticators;
        final int validitySeconds;

        AuthRequirement(int authenticators, int validitySeconds) {
            this.authenticators = authenticators;
            this.validitySeconds = validitySeconds;
        }
    }

    /**
     * The auth requirement of a KeyGenParameterSpec or KeyProtection, or null when the
     * key needs no authentication. Only the old API-23 getters are read
     * ({@code isUserAuthenticationRequired} and
     * {@code getUserAuthenticationValidityDurationSeconds}): the API-30
     * {@code UserAuthenticationParameters} type and {@code getUserAuthenticationParameters()}
     * are not on this framework's compile class path, so the authenticator type an
     * app asked for with {@code setUserAuthenticationParameters(...)} cannot be seen
     * here. Every auth-bound key therefore accepts a Strong biometric or the device
     * credential, usable for the spec's validity window (per-use when -1). That is a
     * deliberate, documented weakening for a spec that asked for BIOMETRIC_STRONG
     * only (ADR 0099): the provider cannot express the distinction with the old
     * getters, and refusing such keys outright would break the phase-2 feature.
     */
    private static AuthRequirement requirement(boolean required, int validitySeconds) {
        if (!required) return null;
        int authenticators = android.hardware.biometrics.BiometricManager.Authenticators
                .BIOMETRIC_STRONG
                | android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL;
        return new AuthRequirement(authenticators, validitySeconds);
    }

    /** Whether this process's store is TPM-wrapped (AuthGate's hardware gate). */
    static boolean isHardwareBacked() {
        return Store.isHardwareBacked();
    }

    /**
     * The process's keys, shared by every KeyStore, KeyGenerator and KeyPairGenerator of
     * this provider (on a device, keystore2's keys of the app's uid). Read again when
     * another process of the app changed the file.
     */
    private static final class Store {
        private static Map<String, Entry> sEntries = new LinkedHashMap<>();
        private static File sFile;     // the file read, null before the app's data directory
        private static long sStamp;
        private static long sLength;
        // ADR 0099: the unwrapped master key, or null when this machine cannot wrap
        // keys. sMasterTried caches the answer for the process: a canceled Hello
        // prompt leaves the keys unavailable until the process restarts.
        private static SecretKey sMasterKey;
        private static boolean sMasterTried;
        // True once a GKS2 file was read or written: the file is never written back
        // unencrypted, even when the TPM key disappears.
        private static boolean sWrapped;
        // True when the last master-key computation found the TPM wrapping key
        // definitively gone (WindowsKeyWrap.keyStatus() == NO_KEY): the GKS2
        // file's payload can never be decrypted again. Set only by
        // masterKeyOrNull, cleared at the start of the next computation (and
        // by the orphaned-store reset).
        private static boolean sWrappingKeyMissing;

        private static File file() {
            try {
                android.app.Application app = android.app.ActivityThread.currentApplication();
                File dir = app != null ? app.getDataDir() : null;
                return dir != null ? new File(dir, FILE) : null;
            } catch (RuntimeException e) {
                return null;
            }
        }

        private static String packageName() {
            try {
                android.app.Application app = android.app.ActivityThread.currentApplication();
                return app != null ? app.getPackageName() : null;
            } catch (RuntimeException e) {
                return null;
            }
        }

        /**
         * The TPM-wrapped master key, or null when this machine cannot wrap keys.
         * The wrapped key lives in {@link KeystoreWrap#WRAP_FILE} next to the store;
         * when it is missing, a fresh master key is made and wrapped (which creates
         * the app's TPM key). Unwrapping shows Windows' consent prompt once.
         * When the wrap file exists but the TPM key itself is gone, the failure is
         * recorded in {@code sWrappingKeyMissing} so the store can be reset
         * instead of stranded (see {@link #read}).
         */
        private static SecretKey masterKey(File dir, String pkg) {
            if (sMasterTried) return sMasterKey;
            sMasterTried = true;
            sWrappingKeyMissing = false;
            try {
                return masterKeyOrNull(dir, pkg);
            } catch (RuntimeException e) {
                // Best effort by design: a TPM surprise must never break the store.
                log("cannot get the master key: " + e);
                return null;
            }
        }

        private static SecretKey masterKeyOrNull(File dir, String pkg) {
            if (dir == null || pkg == null) return null;
            com.gesher.server.WindowsKeyWrap wrap = com.gesher.server.WindowsKeyWrap.create();
            if (wrap == null) {
                log("no TPM wrapping key: the natives are not in this runtime");
                return null;
            }
            File wrapFile = new File(dir, KeystoreWrap.WRAP_FILE);
            byte[] wrapped = readWrapFile(wrapFile);
            if (wrapped == null && wrapFile.exists()) return null;  // unreadable wrap file
            if (wrapped == null) {
                SecretKey fresh = KeystoreWrap.newMasterKey();
                byte[] w = wrap.wrap(pkg, fresh.getEncoded());
                if (w == null) {
                    log("cannot wrap a new master key: the keys stay unencrypted");
                    return null;
                }
                if (!writeWrapFile(wrapFile, w)) return null;
                sMasterKey = fresh;
                return sMasterKey;
            }
            byte[] raw = wrap.unwrap(pkg, wrapped);
            if (raw == null || raw.length != KeystoreWrap.MASTER_KEY_BYTES) {
                log("cannot unwrap the master key: the stored keys are not used");
                if (raw == null
                        && wrap.keyStatus(pkg) == com.gesher.server.WindowsKeyWrap.NO_KEY) {
                    // The TPM key itself is gone (not a transient failure): the
                    // stored keys cannot be recovered. The caller resets the
                    // orphaned store instead of stranding it forever.
                    sWrappingKeyMissing = true;
                    log("the TPM wrapping key for " + pkg
                            + " is gone: the stored keys cannot be recovered");
                }
                return null;
            }
            sMasterKey = KeystoreWrap.masterKeyFromBytes(raw);
            return sMasterKey;
        }

        private static byte[] readWrapFile(File f) {
            if (!f.exists()) return null;
            try {
                byte[] bytes = java.nio.file.Files.readAllBytes(f.toPath());
                return KeystoreWrap.decodeWrapFile(bytes);
            } catch (IOException e) {
                log("cannot read " + f + ": " + e);
                return null;
            }
        }

        private static boolean writeWrapFile(File f, byte[] wrapped) {
            File tmp = new File(f.getPath() + ".tmp");
            try {
                java.nio.file.Files.write(tmp.toPath(), KeystoreWrap.encodeWrapFile(wrapped));
                try {
                    java.nio.file.Files.move(tmp.toPath(), f.toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException | RuntimeException e) {
                    if (!f.delete() && f.exists()) throw e;
                    if (!tmp.renameTo(f)) throw new IOException("cannot rename " + tmp);
                }
                return true;
            } catch (IOException e) {
                log("cannot write " + f + ": " + e);
                return false;
            }
        }

        /** Brings the keys in memory up to date with the file. */
        private static void sync() {
            File f = file();
            if (f == null) return;  // no app yet (or the system server): memory only
            if (sFile == null) {
                // The app's data directory is known now: the file's keys, then the ones made
                // before (they win).
                Map<String, Entry> merged = read(f);
                boolean pending = !sEntries.isEmpty();
                merged.putAll(sEntries);
                sEntries = merged;
                sFile = f;
                if (pending) write();
                else stamp();
            } else if (sFile.lastModified() != sStamp || sFile.length() != sLength) {
                sEntries = read(sFile);
                stamp();
            }
        }

        private static void stamp() {
            sStamp = sFile.lastModified();
            sLength = sFile.length();
        }

        /** Whether this store's keys are TPM-wrapped: the master key was unwrapped. */
        static synchronized boolean isHardwareBacked() {
            sync();
            return sMasterKey != null;
        }

        static synchronized Entry get(String alias) {
            sync();
            return sEntries.get(alias);
        }

        static synchronized List<String> aliases() {
            sync();
            return new ArrayList<>(sEntries.keySet());
        }

        static synchronized void put(String alias, Entry entry) throws KeyStoreException {
            sync();
            encode(entry);  // only what can be written
            sEntries.put(alias, entry);
            write();
        }

        static synchronized void remove(String alias) {
            sync();
            if (sEntries.remove(alias) != null) write();
        }

        private static Map<String, Entry> read(File f) {
            Map<String, Entry> out = new LinkedHashMap<>();
            if (!f.exists()) return out;
            try {
                byte[] body = readBody(f);
                if (body == null) {
                    // ADR 0099: a GKS2 file whose TPM wrapping key is gone holds
                    // keys that can never be decrypted again. Delete the orphaned
                    // wrap file and store file and load an empty store, so the
                    // next write creates a fresh GKS2 with a fresh master key
                    // instead of stranding the store forever. Any other unwrap
                    // failure keeps failing closed, with the file intact.
                    if (sWrappingKeyMissing) resetOrphanedStore(f);
                    return out;
                }
                DataInputStream in = new DataInputStream(new ByteArrayInputStream(body));
                int n = in.readInt();
                CertificateFactory x509 = null;
                for (int i = 0; i < n; i++) {
                    String alias = in.readUTF();
                    int kind = in.readByte();
                    Date created = new Date(in.readLong());
                    String algorithm = in.readUTF();
                    byte[] encoded = bytes(in);
                    Certificate[] chain = new Certificate[in.readInt()];
                    for (int c = 0; c < chain.length; c++) {
                        if (x509 == null) x509 = CertificateFactory.getInstance("X.509");
                        chain[c] = x509.generateCertificate(new ByteArrayInputStream(bytes(in)));
                    }
                    Key key = null;
                    if (kind == SECRET) {
                        key = new SecretKeySpec(encoded, algorithm);
                    } else if (kind == PRIVATE) {
                        key = KeyFactory.getInstance(algorithm)
                                .generatePrivate(new PKCS8EncodedKeySpec(encoded));
                    }
                    out.put(alias, new Entry(kind, key, chain, created));
                }
                // ADR 0099 phase 2: the auth table follows the entries (nothing for a file
                // without auth-bound keys, so old files read exactly as before). A corrupt
                // table drops the whole read: entries without their requirements would
                // lose the phase-3 enforcement data.
                try {
                    readAuthTable(in, out);
                } catch (IOException e) {
                    log("cannot read the auth table of " + f + ", its keys are not used: " + e);
                    return new LinkedHashMap<>();
                }
            } catch (IOException | java.security.GeneralSecurityException e) {
                // A file that cannot be read whole yields no keys at all: a partial
                // read could hold an auth-bound key before its auth table was read,
                // and using it without its recorded requirement would lose the
                // phase-3 enforcement data.
                log("cannot read " + f + ", its keys are not used: " + e);
                return new LinkedHashMap<>();
            }
            return out;
        }

        /**
         * The auth table: the entries that need user authentication. Nothing follows the
         * entries of a file without one, so a legacy file — and an old build reading a
         * new file — is unaffected. Layout: the count, then per entry the alias, 1, the
         * validity seconds and the authenticators mask.
         */
        private static void readAuthTable(DataInputStream in, Map<String, Entry> out)
                throws IOException {
            if (in.available() == 0) return;
            int count = in.readInt();
            for (int i = 0; i < count; i++) {
                String alias = in.readUTF();
                boolean required = in.readByte() != 0;
                int validitySeconds = in.readInt();
                int authenticators = in.readInt();
                Entry e = out.get(alias);
                if (e != null && required) {
                    out.put(alias, e.withAuth(true, validitySeconds, authenticators));
                }
            }
        }

        /**
         * The GKS1 body: a GKS1 file's own bytes, or a GKS2 file's payload
         * decrypted with the master key. Null when the file cannot be used
         * (the reason is logged): an unknown magic throws, a GKS2 file whose
         * master key cannot be unwrapped returns null.
         */
        private static byte[] readBody(File f) throws IOException {
            byte[] all = java.nio.file.Files.readAllBytes(f.toPath());
            if (all.length < 4) throw new IOException("short key store");
            int magic = ((all[0] & 0xff) << 24) | ((all[1] & 0xff) << 16)
                    | ((all[2] & 0xff) << 8) | (all[3] & 0xff);
            if (magic == MAGIC) {
                return java.util.Arrays.copyOfRange(all, 4, all.length);
            }
            if (magic == KeystoreWrap.MAGIC_GKS2) {
                sWrapped = true;
                SecretKey master = masterKey(f.getParentFile(), packageName());
                if (master == null) return null;
                try {
                    return KeystoreWrap.decrypt(all, master);
                } catch (java.security.GeneralSecurityException e) {
                    log("cannot decrypt " + f + ": " + e);
                    return null;
                }
            }
            throw new IOException("not a Gesher key store");
        }

        /**
         * Deletes an orphaned GKS2 store: its TPM wrapping key is gone, so the
         * keys it holds are already unreadable — deleting loses nothing that
         * could be recovered. The statics are reset so the next write creates
         * a fresh master key and a fresh GKS2 file instead of refusing with
         * "the TPM key is unavailable".
         */
        private static void resetOrphanedStore(File storeFile) {
            File dir = storeFile.getParentFile();
            File wrapFile = dir != null ? new File(dir, KeystoreWrap.WRAP_FILE) : null;
            log("the TPM wrapping key is gone: resetting the orphaned store "
                    + storeFile + " (its keys cannot be recovered)");
            if (wrapFile != null) deleteQuietly(wrapFile);
            deleteQuietly(storeFile);
            sWrapped = false;
            sMasterTried = false;
            sMasterKey = null;
            sWrappingKeyMissing = false;
        }

        /** Best effort: a file that cannot be deleted is logged, not fatal. */
        private static void deleteQuietly(File f) {
            try {
                if (java.nio.file.Files.deleteIfExists(f.toPath())) {
                    log("deleted orphaned " + f);
                }
            } catch (IOException | RuntimeException e) {
                log("cannot delete orphaned " + f + ": " + e);
            }
        }

        private static void write() {
            if (sFile == null) return;
            // The GKS1 body first (the entry encoding is unchanged), then the
            // file's bytes: GKS2 when the TPM key is there, GKS1 when this
            // machine cannot wrap keys. A GKS2 file is never written back
            // unencrypted when its master key is unavailable.
            byte[] file;
            try {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                DataOutputStream out = new DataOutputStream(bytes);
                out.writeInt(sEntries.size());
                for (Map.Entry<String, Entry> e : sEntries.entrySet()) {
                    Entry entry = e.getValue();
                    out.writeUTF(e.getKey());
                    out.writeByte(entry.kind);
                    out.writeLong(entry.created.getTime());
                    out.writeUTF(entry.key != null ? entry.key.getAlgorithm() : "");
                    byte[][] parts = encode(entry);
                    writeBytes(out, parts[0]);
                    out.writeInt(parts.length - 1);
                    for (int i = 1; i < parts.length; i++) writeBytes(out, parts[i]);
                }
                // ADR 0099 phase 2: the auth table follows the entries. Nothing is written
                // for a store without auth-bound keys, so its files stay byte-identical.
                int authCount = 0;
                for (Entry entry : sEntries.values()) if (entry.authRequired) authCount++;
                if (authCount > 0) {
                    out.writeInt(authCount);
                    for (Map.Entry<String, Entry> e : sEntries.entrySet()) {
                        Entry entry = e.getValue();
                        if (!entry.authRequired) continue;
                        out.writeUTF(e.getKey());
                        out.writeByte(1);
                        out.writeInt(entry.authValiditySeconds);
                        out.writeInt(entry.authAuthenticators);
                    }
                }
                out.flush();
                byte[] body = bytes.toByteArray();
                SecretKey master = masterKey(sFile.getParentFile(), packageName());
                if (master != null) {
                    file = KeystoreWrap.encrypt(body, master);
                    sWrapped = true;
                } else if (sWrapped || sWrappingKeyMissing) {
                    // sWrappingKeyMissing: the TPM key is gone but the orphaned
                    // files could not be reset (or the reset has not run yet).
                    // Refuse rather than writing the keys back unencrypted.
                    log("the TPM key is unavailable: the keys stay in memory");
                    return;
                } else {
                    ByteArrayOutputStream withMagic = new ByteArrayOutputStream(4 + body.length);
                    DataOutputStream magic = new DataOutputStream(withMagic);
                    magic.writeInt(MAGIC);
                    magic.write(body);
                    magic.flush();
                    file = withMagic.toByteArray();
                }
            } catch (IOException | java.security.GeneralSecurityException e) {
                log("cannot write " + sFile + ", the keys stay in memory: " + e);
                return;
            }
            File tmp = new File(sFile.getPath() + ".tmp");
            try {
                java.nio.file.Files.write(tmp.toPath(), file);
                try {
                    java.nio.file.Files.move(tmp.toPath(), sFile.toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException | RuntimeException e) {
                    if (!sFile.delete() && sFile.exists()) throw e;
                    if (!tmp.renameTo(sFile)) throw new IOException("cannot rename " + tmp);
                }
                stamp();
            } catch (IOException e) {
                log("cannot write " + sFile + ", the keys stay in memory: " + e);
            }
        }

        /** The key's encoding, then the chain's. */
        private static byte[][] encode(Entry entry) throws KeyStoreException {
            byte[][] parts = new byte[1 + (entry.chain != null ? entry.chain.length : 0)][];
            parts[0] = new byte[0];
            if (entry.key != null) {
                parts[0] = entry.key.getEncoded();
                if (parts[0] == null) {
                    throw new KeyStoreException("the key has no encoding: "
                            + entry.key.getClass().getName());
                }
            }
            for (int i = 1; i < parts.length; i++) {
                try {
                    parts[i] = entry.chain[i - 1].getEncoded();
                } catch (java.security.cert.CertificateEncodingException e) {
                    throw new KeyStoreException(e);
                }
            }
            return parts;
        }

        private static byte[] bytes(DataInputStream in) throws IOException {
            byte[] b = new byte[in.readInt()];
            in.readFully(b);
            return b;
        }

        private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
            out.writeInt(b.length);
            out.write(b);
        }
    }

    static void log(String message) {
        System.err.println("gesher-keystore: " + message);
    }

    // --- KeyStore --------------------------------------------------------

    /** KeyStore "AndroidKeyStore": load(null) only, the keys are the Store's. */
    public static final class Spi extends KeyStoreSpi {
        @Override
        public Key engineGetKey(String alias, char[] password)
                throws NoSuchAlgorithmException, UnrecoverableKeyException {
            Entry e = alias != null ? Store.get(alias) : null;
            if (e == null || e.key == null) return null;
            // ADR 0099, release-time correction (2026-12-06): like AOSP's
            // AndroidKeyStoreSpi, the key is returned without an authentication
            // check — real apps (Discount) read a saved key without a prior
            // prompt, and AOSP enforces authentication at Cipher/Signature/Mac
            // init instead. The requirement stays recorded on the entry for
            // phase 3. Certificates are public and were never gated.
            return handOut(e.key);
        }

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            Entry e = alias != null ? Store.get(alias) : null;
            return e != null && e.kind == PRIVATE && e.chain.length > 0 ? e.chain.clone() : null;
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            Entry e = alias != null ? Store.get(alias) : null;
            return e != null && e.chain != null && e.chain.length > 0 ? e.chain[0] : null;
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            Entry e = alias != null ? Store.get(alias) : null;
            return e != null ? new Date(e.created.getTime()) : null;
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password,
                Certificate[] chain) throws KeyStoreException {
            if (alias == null || key == null) throw new KeyStoreException("alias and key needed");
            if (key instanceof SecretKey) {
                Store.put(alias, new Entry(SECRET, key, new Certificate[0], new Date()));
            } else if (key instanceof PrivateKey) {
                if (chain == null || chain.length == 0) {
                    throw new KeyStoreException("a private key needs its certificate chain");
                }
                Store.put(alias, new Entry(PRIVATE, key, chain.clone(), new Date()));
            } else {
                throw new KeyStoreException("unsupported key: " + key.getClass().getName());
            }
        }

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain)
                throws KeyStoreException {
            throw new KeyStoreException("encrypted keys are not supported");
        }

        @Override
        public void engineSetCertificateEntry(String alias, Certificate cert)
                throws KeyStoreException {
            if (alias == null || cert == null) throw new KeyStoreException("alias and cert needed");
            Entry old = Store.get(alias);
            if (old != null && old.kind != TRUSTED) {
                throw new KeyStoreException(alias + " is a key entry");
            }
            Store.put(alias, new Entry(TRUSTED, null, new Certificate[] {cert}, new Date()));
        }

        @Override
        public void engineDeleteEntry(String alias) {
            if (alias != null) Store.remove(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(Store.aliases());
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return alias != null && Store.get(alias) != null;
        }

        @Override
        public int engineSize() {
            return Store.aliases().size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            Entry e = alias != null ? Store.get(alias) : null;
            return e != null && e.kind != TRUSTED;
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            Entry e = alias != null ? Store.get(alias) : null;
            return e != null && e.kind == TRUSTED;
        }

        @Override
        public String engineGetCertificateAlias(Certificate cert) {
            if (cert == null) return null;
            for (String alias : Store.aliases()) {
                Entry e = Store.get(alias);
                if (e != null && e.chain != null && e.chain.length > 0 && cert.equals(e.chain[0])) {
                    return alias;
                }
            }
            return null;
        }

        @Override
        public void engineStore(OutputStream stream, char[] password) {
            throw new UnsupportedOperationException("Can not serialize AndroidKeyStore to OutputStream");
        }

        @Override
        public void engineLoad(InputStream stream, char[] password) {
            if (stream != null) throw new IllegalArgumentException("InputStream not supported");
            if (password != null) throw new IllegalArgumentException("password not supported");
        }

        @Override
        public void engineLoad(KeyStore.LoadStoreParameter param) {
            // AndroidKeyStoreLoadStoreParameter (a namespace) or null: one key store here.
        }

        /** Entries without a password, as Android's (KeyProtection is a ProtectionParameter). */
        @Override
        public KeyStore.Entry engineGetEntry(String alias, KeyStore.ProtectionParameter param)
                throws KeyStoreException, NoSuchAlgorithmException, UnrecoverableEntryException {
            Entry e = alias != null ? Store.get(alias) : null;
            if (e == null) return null;
            // ADR 0099, release-time correction (2026-12-06): like AOSP, the entry
            // is returned without an authentication check; enforcement is at
            // CryptoObject time (AuthService.start) and, per use, in phase 3.
            switch (e.kind) {
                case SECRET:
                    return new KeyStore.SecretKeyEntry((SecretKey) handOut(e.key));
                case PRIVATE:
                    return new KeyStore.PrivateKeyEntry((PrivateKey) handOut(e.key), e.chain.clone());
                default:
                    return new KeyStore.TrustedCertificateEntry(e.chain[0]);
            }
        }

        /**
         * Imports a key or certificate. A KeyProtection that requires user authentication
         * is recorded on the entry (ADR 0099 phase 2); the key is released at
         * getKey/getEntry like AOSP, and the requirement is enforced at use time
         * (CryptoObject, phase 3).
         */
        @Override
        public void engineSetEntry(String alias, KeyStore.Entry entry,
                KeyStore.ProtectionParameter param) throws KeyStoreException {
            AuthRequirement requirement = null;
            if (param instanceof android.security.keystore.KeyProtection) {
                android.security.keystore.KeyProtection protection =
                        (android.security.keystore.KeyProtection) param;
                requirement = requirement(protection.isUserAuthenticationRequired(),
                        protection.getUserAuthenticationValidityDurationSeconds());
            }
            if (entry instanceof KeyStore.SecretKeyEntry) {
                Store.put(alias, new Entry(SECRET,
                        ((KeyStore.SecretKeyEntry) entry).getSecretKey(), new Certificate[0],
                        new Date(), requirement));
            } else if (entry instanceof KeyStore.PrivateKeyEntry) {
                KeyStore.PrivateKeyEntry p = (KeyStore.PrivateKeyEntry) entry;
                Store.put(alias, new Entry(PRIVATE, p.getPrivateKey(),
                        p.getCertificateChain().clone(), new Date(), requirement));
            } else if (entry instanceof KeyStore.TrustedCertificateEntry) {
                engineSetCertificateEntry(alias,
                        ((KeyStore.TrustedCertificateEntry) entry).getTrustedCertificate());
            } else {
                throw new KeyStoreException("unsupported entry: " + entry);
            }
        }

        @Override
        public boolean engineEntryInstanceOf(String alias,
                Class<? extends KeyStore.Entry> entryClass) {
            Entry e = alias != null ? Store.get(alias) : null;
            if (e == null) return false;
            switch (e.kind) {
                case SECRET: return entryClass == KeyStore.SecretKeyEntry.class;
                case PRIVATE: return entryClass == KeyStore.PrivateKeyEntry.class;
                default: return entryClass == KeyStore.TrustedCertificateEntry.class;
            }
        }
    }

    // --- KeyGenerator ----------------------------------------------------

    /** KeyGenerator: a random key of the spec's size, stored under the spec's alias. */
    abstract static class SecretKeyGenerator extends KeyGeneratorSpi {
        private final String algorithm;
        private final int defaultBits;
        private String alias;
        private int bits;
        private SecureRandom random;
        private AuthRequirement requirement;

        SecretKeyGenerator(String algorithm, int defaultBits) {
            this.algorithm = algorithm;
            this.defaultBits = defaultBits;
        }

        boolean validSize(int bits) {
            return bits >= 64 && bits % 8 == 0 && bits <= 1024;
        }

        @Override
        protected void engineInit(SecureRandom random) {
            throw new UnsupportedOperationException("Cannot initialize without a "
                    + "android.security.keystore.KeyGenParameterSpec parameter");
        }

        @Override
        protected void engineInit(int keySize, SecureRandom random) {
            throw new UnsupportedOperationException("Cannot initialize without a "
                    + "android.security.keystore.KeyGenParameterSpec parameter");
        }

        @Override
        protected void engineInit(AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidAlgorithmParameterException {
            if (!(params instanceof android.security.keystore.KeyGenParameterSpec)) {
                throw new InvalidAlgorithmParameterException("Cannot initialize without a "
                        + "android.security.keystore.KeyGenParameterSpec parameter");
            }
            android.security.keystore.KeyGenParameterSpec spec =
                    (android.security.keystore.KeyGenParameterSpec) params;
            int size = spec.getKeySize() > 0 ? spec.getKeySize() : defaultBits;
            if (!validSize(size)) {
                throw new InvalidAlgorithmParameterException("Unsupported key size: " + size);
            }
            alias = spec.getKeystoreAlias();
            bits = size;
            this.random = random != null ? random : new SecureRandom();
            // ADR 0099 phase 2: the spec's user-authentication requirement is recorded on
            // the entry for phase 3; getKey releases the key without checking it (AOSP).
            requirement = requirement(spec.isUserAuthenticationRequired(),
                    spec.getUserAuthenticationValidityDurationSeconds());
        }

        @Override
        protected SecretKey engineGenerateKey() {
            if (alias == null) throw new IllegalStateException("Not initialized");
            byte[] raw = new byte[bits / 8];
            random.nextBytes(raw);
            SecretKey key = new SecretKeySpec(raw, algorithm);
            try {
                Store.put(alias, new Entry(SECRET, key, new Certificate[0], new Date(),
                        requirement));
            } catch (KeyStoreException e) {
                throw new java.security.ProviderException("Failed to store " + alias, e);
            }
            return (SecretKey) handOut(key);
        }
    }

    public static final class Aes extends SecretKeyGenerator {
        public Aes() {
            super("AES", 128);
        }

        @Override
        boolean validSize(int bits) {
            return bits == 128 || bits == 192 || bits == 256;
        }
    }

    public static final class HmacSha1 extends SecretKeyGenerator {
        public HmacSha1() {
            super("HmacSHA1", 160);
        }
    }

    public static final class HmacSha224 extends SecretKeyGenerator {
        public HmacSha224() {
            super("HmacSHA224", 224);
        }
    }

    public static final class HmacSha256 extends SecretKeyGenerator {
        public HmacSha256() {
            super("HmacSHA256", 256);
        }
    }

    public static final class HmacSha384 extends SecretKeyGenerator {
        public HmacSha384() {
            super("HmacSHA384", 384);
        }
    }

    public static final class HmacSha512 extends SecretKeyGenerator {
        public HmacSha512() {
            super("HmacSHA512", 512);
        }
    }

    // --- KeyPairGenerator ------------------------------------------------

    /**
     * KeyPairGenerator: a pair from another provider (Conscrypt's), stored under the
     * spec's alias with a self-signed certificate.
     */
    abstract static class PairGenerator extends KeyPairGeneratorSpi {
        private final String algorithm;
        private String alias;
        private int bits;
        private AlgorithmParameterSpec keyParams;
        private X500Principal subject;
        private BigInteger serial;
        private Date notBefore;
        private Date notAfter;
        private SecureRandom random;
        private AuthRequirement requirement;

        PairGenerator(String algorithm) {
            this.algorithm = algorithm;
        }

        @Override
        public void initialize(int keysize, SecureRandom random) {
            throw new IllegalArgumentException("android.security.keystore.KeyGenParameterSpec"
                    + " or android.security.KeyPairGeneratorSpec required to initialize this"
                    + " KeyPairGenerator");
        }

        @Override
        @SuppressWarnings("deprecation")
        public void initialize(AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidAlgorithmParameterException {
            if (params instanceof android.security.keystore.KeyGenParameterSpec) {
                android.security.keystore.KeyGenParameterSpec spec =
                        (android.security.keystore.KeyGenParameterSpec) params;
                alias = spec.getKeystoreAlias();
                bits = spec.getKeySize();
                keyParams = spec.getAlgorithmParameterSpec();
                subject = spec.getCertificateSubject();
                serial = spec.getCertificateSerialNumber();
                notBefore = spec.getCertificateNotBefore();
                notAfter = spec.getCertificateNotAfter();
                // ADR 0099 phase 2: the spec's user-authentication requirement is recorded
                // on the entry for phase 3; getKey releases the key without checking it (AOSP).
                requirement = requirement(spec.isUserAuthenticationRequired(),
                        spec.getUserAuthenticationValidityDurationSeconds());
            } else if (params instanceof android.security.KeyPairGeneratorSpec) {
                android.security.KeyPairGeneratorSpec spec =
                        (android.security.KeyPairGeneratorSpec) params;
                if (spec.getKeyType() != null && !algorithm.equalsIgnoreCase(spec.getKeyType())) {
                    throw new InvalidAlgorithmParameterException("Key type " + spec.getKeyType()
                            + " does not match " + algorithm);
                }
                alias = spec.getKeystoreAlias();
                bits = spec.getKeySize();
                keyParams = spec.getAlgorithmParameterSpec();
                subject = spec.getSubjectDN();
                serial = spec.getSerialNumber();
                notBefore = spec.getStartDate();
                notAfter = spec.getEndDate();
            } else {
                throw new InvalidAlgorithmParameterException(
                        "android.security.keystore.KeyGenParameterSpec or"
                        + " android.security.KeyPairGeneratorSpec required");
            }
            if (alias == null) throw new InvalidAlgorithmParameterException("no alias");
            if (subject == null) subject = new X500Principal("CN=fake");
            if (serial == null || serial.signum() <= 0) serial = BigInteger.ONE;
            if (notBefore == null) notBefore = new Date(0L);
            if (notAfter == null) notAfter = new Date(2461449600000L);  // 2048-01-01
            this.random = random != null ? random : new SecureRandom();
        }

        abstract AlgorithmParameterSpec keyGenParams(int bits, AlgorithmParameterSpec given)
                throws InvalidAlgorithmParameterException;

        abstract String signatureAlgorithm();

        abstract byte[] signatureAlgorithmId();

        @Override
        public KeyPair generateKeyPair() {
            if (alias == null) throw new IllegalStateException("Not initialized");
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm, other("KeyPairGenerator", algorithm));
                g.initialize(keyGenParams(bits, keyParams), random);
                KeyPair pair = g.generateKeyPair();
                Certificate cert = selfSigned(pair);
                Store.put(alias, new Entry(PRIVATE, pair.getPrivate(), new Certificate[] {cert},
                        new Date(), requirement));
                return new KeyPair(pair.getPublic(), (PrivateKey) handOut(pair.getPrivate()));
            } catch (java.security.GeneralSecurityException | IOException e) {
                throw new java.security.ProviderException("Failed to generate key pair " + alias, e);
            }
        }

        /** X.509 v3, issuer = subject, signed by the pair's own private key. */
        private Certificate selfSigned(KeyPair pair)
                throws java.security.GeneralSecurityException, IOException {
            byte[] algId = signatureAlgorithmId();
            byte[] name = subject.getEncoded();
            byte[] tbs = Der.seq(
                    Der.tlv(0xa0, Der.integer(BigInteger.valueOf(2))),  // [0] version v3
                    Der.integer(serial),
                    algId,
                    name,
                    Der.seq(Der.time(notBefore), Der.time(notAfter)),
                    name,
                    pair.getPublic().getEncoded());
            Signature s = Signature.getInstance(signatureAlgorithm());
            s.initSign(pair.getPrivate());
            s.update(tbs);
            byte[] sig = s.sign();
            byte[] bits = new byte[sig.length + 1];  // no unused bits
            System.arraycopy(sig, 0, bits, 1, sig.length);
            byte[] der = Der.seq(tbs, algId, Der.tlv(0x03, bits));
            return CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
        }
    }

    /** The first provider other than this one with the service. */
    static Provider other(String type, String algorithm) throws NoSuchAlgorithmException {
        Provider[] all = Security.getProviders(type + "." + algorithm);
        if (all != null) {
            for (Provider p : all) {
                if (!(p instanceof AndroidKeyStore)) return p;
            }
        }
        throw new NoSuchAlgorithmException(type + " " + algorithm + " not available");
    }

    public static final class Rsa extends PairGenerator {
        public Rsa() {
            super("RSA");
        }

        @Override
        AlgorithmParameterSpec keyGenParams(int bits, AlgorithmParameterSpec given)
                throws InvalidAlgorithmParameterException {
            BigInteger e = RSAKeyGenParameterSpec.F4;
            if (given instanceof RSAKeyGenParameterSpec) {
                RSAKeyGenParameterSpec r = (RSAKeyGenParameterSpec) given;
                if (bits <= 0) bits = r.getKeysize();
                e = r.getPublicExponent();
            } else if (given != null) {
                throw new InvalidAlgorithmParameterException("RSA: " + given.getClass().getName());
            }
            return new RSAKeyGenParameterSpec(bits > 0 ? bits : 2048, e);
        }

        @Override
        String signatureAlgorithm() {
            return "SHA256withRSA";
        }

        @Override
        byte[] signatureAlgorithmId() {
            // sha256WithRSAEncryption (1.2.840.113549.1.1.11), NULL parameters
            return Der.seq(Der.tlv(0x06, new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0x86,
                    (byte) 0xf7, 0x0d, 0x01, 0x01, 0x0b}), new byte[] {0x05, 0x00});
        }
    }

    public static final class Ec extends PairGenerator {
        public Ec() {
            super("EC");
        }

        @Override
        AlgorithmParameterSpec keyGenParams(int bits, AlgorithmParameterSpec given)
                throws InvalidAlgorithmParameterException {
            if (given instanceof ECGenParameterSpec) return given;
            if (given != null) {
                throw new InvalidAlgorithmParameterException("EC: " + given.getClass().getName());
            }
            switch (bits <= 0 ? 256 : bits) {
                case 224: return new ECGenParameterSpec("secp224r1");
                case 256: return new ECGenParameterSpec("secp256r1");
                case 384: return new ECGenParameterSpec("secp384r1");
                case 521: return new ECGenParameterSpec("secp521r1");
                default: throw new InvalidParameterException("Unsupported EC key size: " + bits);
            }
        }

        @Override
        String signatureAlgorithm() {
            return "SHA256withECDSA";
        }

        @Override
        byte[] signatureAlgorithmId() {
            // ecdsa-with-SHA256 (1.2.840.10045.4.3.2), no parameters
            return Der.seq(Der.tlv(0x06, new byte[] {0x2a, (byte) 0x86, 0x48, (byte) 0xce,
                    0x3d, 0x04, 0x03, 0x02}));
        }
    }

    /** Just enough DER for a certificate. */
    private static final class Der {
        static byte[] tlv(int tag, byte[] value) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(value.length + 6);
            out.write(tag);
            int n = value.length;
            if (n < 0x80) {
                out.write(n);
            } else {
                int bytes = n > 0xffffff ? 4 : n > 0xffff ? 3 : n > 0xff ? 2 : 1;
                out.write(0x80 | bytes);
                for (int i = bytes - 1; i >= 0; i--) out.write(n >>> (8 * i));
            }
            out.write(value, 0, n);
            return out.toByteArray();
        }

        static byte[] seq(byte[]... parts) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (byte[] p : parts) out.write(p, 0, p.length);
            return tlv(0x30, out.toByteArray());
        }

        static byte[] integer(BigInteger value) {
            return tlv(0x02, value.toByteArray());
        }

        /** UTCTime through 2049, GeneralizedTime after (RFC 5280 4.1.2.5). */
        static byte[] time(Date date) {
            Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"), Locale.US);
            c.setTime(date);
            int year = c.get(Calendar.YEAR);
            boolean utc = year >= 1950 && year < 2050;
            SimpleDateFormat f = new SimpleDateFormat(utc ? "yyMMddHHmmss'Z'"
                    : "yyyyMMddHHmmss'Z'", Locale.US);
            f.setTimeZone(TimeZone.getTimeZone("UTC"));
            return tlv(utc ? 0x17 : 0x18,
                    f.format(date).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }
    }
}
