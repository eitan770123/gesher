package com.gesher.app;

import android.security.keystore.KeyStoreCryptoOperation;
import java.nio.ByteBuffer;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.Mac;
import javax.crypto.MacSpi;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;

/**
 * The Cipher, Signature and Mac of {@link AndroidKeyStore}'s keys.
 *
 * <p>On a device keystore2 installs two providers: "AndroidKeyStore" last, and
 * "AndroidKeyStoreBCWorkaround" first, whose Cipher, Signature and Mac take keystore
 * keys only (SupportedKeyClasses) and are KeyStoreCryptoOperations. A CryptoObject
 * (BiometricPrompt, FingerprintManager) asks the Cipher, Signature or Mac it holds for
 * its operation handle through AndroidKeyStoreProvider.getKeyStoreOperationHandle, which
 * throws IllegalArgumentException when the current SPI is not a KeyStoreCryptoOperation.
 * Gesher's keys were plain keys used by Conscrypt's SPIs, so every authenticate() with a
 * CryptoObject threw in the app, before any service was called: Bank Discount's
 * fingerprint login failed with "the request failed".
 *
 * <p>This provider is that first one. It has a service for every Cipher transformation
 * and every Signature and Mac algorithm another provider has, and each supports
 * {@link AndroidKeyStore.StoreKey}s only, so JCA's delayed provider selection picks it
 * for the store's keys and skips it for all others. The SPIs run the other providers'
 * implementation on the plain key and give a handle for the operation. Nothing is
 * enforced at use time: that needs keystore2 and KeyMint (ADR 0099 phase 3).
 */
public final class AndroidKeyStoreOps extends Provider {
    private static final long serialVersionUID = 1L;

    /** Made at the first handle: no JCA use while the providers are being loaded. */
    private static final class Handles {
        static final SecureRandom RANDOM = new SecureRandom();
    }

    /** type + '.' + algorithm (upper case) -> the service, or NONE. */
    private final transient Map<String, Service> mServices = new ConcurrentHashMap<>();
    private final transient Service mNone;

    @SuppressWarnings("deprecation")  // Provider(String, double, String), as AndroidKeyStore.
    public AndroidKeyStoreOps() {
        super("AndroidKeyStoreBCWorkaround", 1.0,
                "Gesher's Cipher, Signature and Mac of AndroidKeyStore keys");
        mNone = new Service(this, "None", "None", Object.class.getName(), null, null);
    }

    @Override
    public Service getService(String type, String algorithm) {
        if (type == null || algorithm == null) return null;
        boolean cipher = type.equals("Cipher");
        if (!cipher && !type.equals("Signature") && !type.equals("Mac")) return null;
        String id = type + '.' + algorithm.toUpperCase(Locale.ROOT);
        Service s = mServices.get(id);
        if (s == null) {
            s = available(type, algorithm) ? new Op(this, type, algorithm) : mNone;
            mServices.put(id, s);
        }
        return s == mNone ? null : s;
    }

    /** Whether another provider has the Cipher transformation, Signature or Mac. */
    private static boolean available(String type, String algorithm) {
        for (Provider p : Security.getProviders()) {
            if (p instanceof AndroidKeyStoreOps) continue;
            if (!type.equals("Cipher")) {
                if (p.getService(type, algorithm) != null) return true;
                continue;
            }
            try {
                // A named provider: no delayed selection, so this provider is not asked.
                Cipher.getInstance(algorithm, p);
                return true;
            } catch (GeneralSecurityException | RuntimeException e) {
                // not this provider's
            }
        }
        return false;
    }

    /** A service for the store's keys only. */
    private static final class Op extends Service {
        Op(Provider provider, String type, String algorithm) {
            super(provider, type, algorithm, className(type), null, null);
        }

        private static String className(String type) {
            switch (type) {
                case "Cipher": return CipherOp.class.getName();
                case "Signature": return SignatureOp.class.getName();
                default: return MacOp.class.getName();
            }
        }

        @Override
        public Object newInstance(Object constructorParameter) {
            switch (getType()) {
                case "Cipher": return new CipherOp(getAlgorithm());
                case "Signature": return new SignatureOp(getAlgorithm());
                default: return new MacOp(getAlgorithm());
            }
        }

        @Override
        public boolean supportsParameter(Object parameter) {
            return parameter instanceof AndroidKeyStore.StoreKey;
        }
    }

    private static long newHandle() {
        long handle;
        do {
            handle = Handles.RANDOM.nextLong();
        } while (handle == 0);
        return handle;
    }

    private static InvalidKeyException invalidKey(String what, Exception cause) {
        if (cause instanceof InvalidKeyException) return (InvalidKeyException) cause;
        return new InvalidKeyException("No provider for " + what, cause);
    }

    // --- Cipher ----------------------------------------------------------

    /** The other providers' Cipher of the transformation, on the plain key. */
    public static final class CipherOp extends CipherSpi implements KeyStoreCryptoOperation {
        private final String mTransformation;
        private Cipher mCipher;
        private long mHandle;

        CipherOp(String transformation) {
            mTransformation = transformation;
        }

        @Override
        public long getOperationHandle() {
            return mHandle;
        }

        /** The Cipher in use; before init, the first other provider's. */
        private Cipher cipher() {
            if (mCipher == null) {
                for (Provider p : Security.getProviders()) {
                    if (p instanceof AndroidKeyStoreOps) continue;
                    try {
                        mCipher = Cipher.getInstance(mTransformation, p);
                        break;
                    } catch (GeneralSecurityException | RuntimeException e) {
                        // the next provider
                    }
                }
                if (mCipher == null) throw new ProviderException("No " + mTransformation);
            }
            return mCipher;
        }

        /** Initializes the first other provider's Cipher that takes the key. */
        private void init(int opmode, Key key, AlgorithmParameterSpec spec,
                AlgorithmParameters params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            Key plain = AndroidKeyStore.plain(key);
            Exception first = null;
            for (Provider p : Security.getProviders()) {
                if (p instanceof AndroidKeyStoreOps) continue;
                Cipher c;
                try {
                    c = Cipher.getInstance(mTransformation, p);
                } catch (GeneralSecurityException | RuntimeException e) {
                    continue;
                }
                try {
                    if (spec != null) {
                        if (random != null) c.init(opmode, plain, spec, random);
                        else c.init(opmode, plain, spec);
                    } else if (params != null) {
                        if (random != null) c.init(opmode, plain, params, random);
                        else c.init(opmode, plain, params);
                    } else if (random != null) {
                        c.init(opmode, plain, random);
                    } else {
                        c.init(opmode, plain);
                    }
                    mCipher = c;
                    mHandle = newHandle();
                    return;
                } catch (InvalidKeyException | InvalidAlgorithmParameterException
                        | RuntimeException e) {
                    if (first == null) first = e;
                }
            }
            if (first instanceof InvalidAlgorithmParameterException) {
                throw (InvalidAlgorithmParameterException) first;
            }
            if (first instanceof RuntimeException) throw (RuntimeException) first;
            throw invalidKey(mTransformation, first);
        }

        @Override
        protected void engineSetMode(String mode) throws NoSuchAlgorithmException {
            // The service is the whole transformation: nothing is left to set.
            throw new NoSuchAlgorithmException("Unsupported mode: " + mode);
        }

        @Override
        protected void engineSetPadding(String padding) throws NoSuchPaddingException {
            throw new NoSuchPaddingException("Unsupported padding: " + padding);
        }

        @Override
        protected int engineGetBlockSize() {
            return cipher().getBlockSize();
        }

        @Override
        protected int engineGetOutputSize(int inputLen) {
            return cipher().getOutputSize(inputLen);
        }

        @Override
        protected byte[] engineGetIV() {
            return cipher().getIV();
        }

        @Override
        protected AlgorithmParameters engineGetParameters() {
            return cipher().getParameters();
        }

        @Override
        protected int engineGetKeySize(Key key) throws InvalidKeyException {
            Key plain = AndroidKeyStore.plain(key);
            if (plain instanceof java.security.interfaces.RSAKey) {
                return ((java.security.interfaces.RSAKey) plain).getModulus().bitLength();
            }
            byte[] encoded = plain instanceof javax.crypto.SecretKey ? plain.getEncoded() : null;
            if (encoded == null) throw new InvalidKeyException("Unknown key size");
            return encoded.length * 8;
        }

        @Override
        protected void engineInit(int opmode, Key key, SecureRandom random)
                throws InvalidKeyException {
            try {
                init(opmode, key, null, null, random);
            } catch (InvalidAlgorithmParameterException e) {
                throw new InvalidKeyException(e);
            }
        }

        @Override
        protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params,
                SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            init(opmode, key, params, null, random);
        }

        @Override
        protected void engineInit(int opmode, Key key, AlgorithmParameters params,
                SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            init(opmode, key, null, params, random);
        }

        @Override
        protected byte[] engineUpdate(byte[] input, int inputOffset, int inputLen) {
            return cipher().update(input, inputOffset, inputLen);
        }

        @Override
        protected int engineUpdate(byte[] input, int inputOffset, int inputLen, byte[] output,
                int outputOffset) throws ShortBufferException {
            return cipher().update(input, inputOffset, inputLen, output, outputOffset);
        }

        @Override
        protected byte[] engineDoFinal(byte[] input, int inputOffset, int inputLen)
                throws IllegalBlockSizeException, BadPaddingException {
            if (input == null) return cipher().doFinal();
            return cipher().doFinal(input, inputOffset, inputLen);
        }

        @Override
        protected int engineDoFinal(byte[] input, int inputOffset, int inputLen, byte[] output,
                int outputOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            if (input == null) return cipher().doFinal(output, outputOffset);
            return cipher().doFinal(input, inputOffset, inputLen, output, outputOffset);
        }

        @Override
        protected void engineUpdateAAD(byte[] src, int offset, int len) {
            cipher().updateAAD(src, offset, len);
        }

        @Override
        protected void engineUpdateAAD(ByteBuffer src) {
            cipher().updateAAD(src);
        }

        @Override
        protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
            return cipher().wrap(AndroidKeyStore.plain(key));
        }

        @Override
        protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm,
                int wrappedKeyType) throws InvalidKeyException, NoSuchAlgorithmException {
            return cipher().unwrap(wrappedKey, wrappedKeyAlgorithm, wrappedKeyType);
        }
    }

    // --- Signature -------------------------------------------------------

    /** The other providers' Signature of the algorithm, on the plain key. */
    public static final class SignatureOp extends SignatureSpi
            implements KeyStoreCryptoOperation {
        private final String mAlgorithm;
        private Signature mSignature;
        private AlgorithmParameterSpec mParams;
        private long mHandle;

        SignatureOp(String algorithm) {
            mAlgorithm = algorithm;
        }

        @Override
        public long getOperationHandle() {
            return mHandle;
        }

        private Signature signature() {
            if (mSignature == null) {
                for (Provider p : Security.getProviders()) {
                    if (p instanceof AndroidKeyStoreOps) continue;
                    try {
                        mSignature = Signature.getInstance(mAlgorithm, p);
                        break;
                    } catch (GeneralSecurityException | RuntimeException e) {
                        // the next provider
                    }
                }
                if (mSignature == null) throw new ProviderException("No " + mAlgorithm);
            }
            return mSignature;
        }

        /** Initializes the first other provider's Signature that takes the key. */
        private void init(PrivateKey sign, PublicKey verify, SecureRandom random)
                throws InvalidKeyException {
            Exception first = null;
            for (Provider p : Security.getProviders()) {
                if (p instanceof AndroidKeyStoreOps) continue;
                Signature s;
                try {
                    s = Signature.getInstance(mAlgorithm, p);
                } catch (GeneralSecurityException | RuntimeException e) {
                    continue;
                }
                try {
                    // Parameters set before the key (RSA/PSS) go to the one that is used.
                    if (mParams != null) s.setParameter(mParams);
                    if (verify != null) {
                        s.initVerify(verify);
                    } else if (random != null) {
                        s.initSign((PrivateKey) AndroidKeyStore.plain(sign), random);
                    } else {
                        s.initSign((PrivateKey) AndroidKeyStore.plain(sign));
                    }
                    mSignature = s;
                    mHandle = newHandle();
                    return;
                } catch (InvalidKeyException | InvalidAlgorithmParameterException
                        | RuntimeException e) {
                    if (first == null) first = e;
                }
            }
            throw invalidKey(mAlgorithm, first);
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            init(null, publicKey, null);
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
            init(privateKey, null, null);
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey, SecureRandom random)
                throws InvalidKeyException {
            init(privateKey, null, random);
        }

        @Override
        protected void engineUpdate(byte b) throws SignatureException {
            signature().update(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
            signature().update(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            return signature().sign();
        }

        @Override
        protected boolean engineVerify(byte[] sigBytes) throws SignatureException {
            return signature().verify(sigBytes);
        }

        @Override
        protected void engineSetParameter(AlgorithmParameterSpec params)
                throws InvalidAlgorithmParameterException {
            signature().setParameter(params);
            mParams = params;
        }

        @Override
        protected AlgorithmParameters engineGetParameters() {
            return signature().getParameters();
        }

        @Override
        @Deprecated
        protected void engineSetParameter(String param, Object value) {
            throw new InvalidParameterException("Unsupported parameter: " + param);
        }

        @Override
        @Deprecated
        protected Object engineGetParameter(String param) {
            throw new InvalidParameterException("Unsupported parameter: " + param);
        }
    }

    // --- Mac -------------------------------------------------------------

    /** The other providers' Mac of the algorithm, on the plain key. */
    public static final class MacOp extends MacSpi implements KeyStoreCryptoOperation {
        private final String mAlgorithm;
        private Mac mMac;
        private long mHandle;

        MacOp(String algorithm) {
            mAlgorithm = algorithm;
        }

        @Override
        public long getOperationHandle() {
            return mHandle;
        }

        private Mac mac() {
            if (mMac == null) {
                for (Provider p : Security.getProviders()) {
                    if (p instanceof AndroidKeyStoreOps) continue;
                    try {
                        mMac = Mac.getInstance(mAlgorithm, p);
                        break;
                    } catch (GeneralSecurityException | RuntimeException e) {
                        // the next provider
                    }
                }
                if (mMac == null) throw new ProviderException("No " + mAlgorithm);
            }
            return mMac;
        }

        @Override
        protected int engineGetMacLength() {
            return mac().getMacLength();
        }

        @Override
        protected void engineInit(Key key, AlgorithmParameterSpec params)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            Key plain = AndroidKeyStore.plain(key);
            Exception first = null;
            for (Provider p : Security.getProviders()) {
                if (p instanceof AndroidKeyStoreOps) continue;
                Mac m;
                try {
                    m = Mac.getInstance(mAlgorithm, p);
                } catch (GeneralSecurityException | RuntimeException e) {
                    continue;
                }
                try {
                    m.init(plain, params);
                    mMac = m;
                    mHandle = newHandle();
                    return;
                } catch (InvalidKeyException | InvalidAlgorithmParameterException
                        | RuntimeException e) {
                    if (first == null) first = e;
                }
            }
            if (first instanceof InvalidAlgorithmParameterException) {
                throw (InvalidAlgorithmParameterException) first;
            }
            throw invalidKey(mAlgorithm, first);
        }

        @Override
        protected void engineUpdate(byte input) {
            mac().update(input);
        }

        @Override
        protected void engineUpdate(byte[] input, int offset, int len) {
            mac().update(input, offset, len);
        }

        @Override
        protected byte[] engineDoFinal() {
            return mac().doFinal();
        }

        @Override
        protected void engineReset() {
            if (mMac != null) mMac.reset();
        }
    }
}
