package com.liskovsoft.sharedutils.prefs;

import android.content.Context;
import android.os.Build.VERSION;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;

import com.liskovsoft.sharedutils.helpers.FileHelpers;
import com.liskovsoft.sharedutils.mylogger.Log;

import java.io.File;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts the account credentials before they're written to the disk (AES-256-GCM).<br/>
 * The data key is random and is stored wrapped by a key that never leaves the Android Keystore. The Keystore is asked only once
 * per process, because it's slow on many TVs.<br/>
 * There is no fallback to plain text: a credential that can't be encrypted isn't stored (the user signs in again).
 */
final class CredentialCipher {
    private static final String TAG = CredentialCipher.class.getSimpleName();
    static final String PREFIX = "enc:v1:";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int KEY_BYTES = 32;
    private static final Charset UTF_8 = Charset.forName("UTF-8");
    private final KeySource mKeySource;

    interface KeySource {
        /**
         * @param create make a new key when there is no usable one. All that was encrypted with the previous one is lost.
         */
        @NonNull
        SecretKey getKey(boolean create) throws GeneralSecurityException;
    }

    CredentialCipher(Context context) {
        this(new KeystoreKeySource(context));
    }

    CredentialCipher(KeySource keySource) {
        mKeySource = keySource;
    }

    static boolean isEncrypted(@Nullable String data) {
        return data != null && data.startsWith(PREFIX);
    }

    /**
     * @param name what the data is. The result can't be decrypted under another name.
     * @return null when it can't be encrypted
     */
    @Nullable
    synchronized String encrypt(@NonNull String name, @NonNull String data) {
        try {
            return PREFIX + Base64.encodeToString(seal(mKeySource.getKey(true), name, data.getBytes(UTF_8)), Base64.NO_WRAP);
        } catch (Exception e) { // some firmwares throw unchecked exceptions from the Keystore
            Log.e(TAG, "Can't encrypt %s: %s", name, e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * @return null when it can't be decrypted (e.g. the data came from another device)
     */
    @Nullable
    synchronized String decrypt(@NonNull String name, @NonNull String data) {
        try {
            byte[] sealed = Base64.decode(data.substring(PREFIX.length()), Base64.NO_WRAP);
            return new String(open(mKeySource.getKey(false), name, sealed), UTF_8);
        } catch (Exception e) {
            Log.e(TAG, "Can't decrypt %s: %s", name, e.getClass().getSimpleName());
            return null;
        }
    }

    private static byte[] seal(SecretKey key, String name, byte[] data) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key); // the provider makes a random iv (the Keystore doesn't accept one of the caller)
        cipher.updateAAD(name.getBytes(UTF_8));
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(data);

        if (iv == null || iv.length != IV_BYTES) {
            throw new GeneralSecurityException("Unexpected iv");
        }

        byte[] result = new byte[IV_BYTES + encrypted.length];
        System.arraycopy(iv, 0, result, 0, IV_BYTES);
        System.arraycopy(encrypted, 0, result, IV_BYTES, encrypted.length);
        return result;
    }

    private static byte[] open(SecretKey key, String name, byte[] sealed) throws GeneralSecurityException {
        if (sealed.length <= IV_BYTES) {
            throw new GeneralSecurityException("Too short");
        }

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES));
        cipher.updateAAD(name.getBytes(UTF_8));
        return cipher.doFinal(sealed, IV_BYTES, sealed.length - IV_BYTES);
    }

    private static final class KeystoreKeySource implements KeySource {
        private static final String KEYSTORE = "AndroidKeyStore";
        private static final String KEY_ALIAS = "account_credentials_v1";
        private static final String KEY_FILE = "account_credentials.key";
        private final Context mContext;
        private SecretKey mDataKey;

        private KeystoreKeySource(Context context) {
            mContext = context.getApplicationContext();
        }

        @NonNull
        @Override
        public SecretKey getKey(boolean create) throws GeneralSecurityException {
            if (mDataKey != null) {
                return mDataKey;
            }

            if (VERSION.SDK_INT < 23) {
                throw new GeneralSecurityException("The Keystore has no AES keys before Android 6");
            }

            // Not in the backups of the app nor of the system
            File keyFile = new File(mContext.getNoBackupFilesDir(), KEY_FILE);

            try {
                mDataKey = unwrap(keyFile);
            } catch (Exception e) {
                try {
                    mDataKey = unwrap(keyFile); // the Keystore service may be not ready right after the boot
                } catch (Exception e2) {
                    if (!create) {
                        throw new GeneralSecurityException("No usable key", e2);
                    }

                    mDataKey = createKey(keyFile);
                }
            }

            return mDataKey;
        }

        @RequiresApi(23)
        private SecretKey unwrap(File keyFile) throws Exception {
            String wrapped = FileHelpers.getFileContents(keyFile);
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
            keyStore.load(null);
            SecretKey wrapKey = (SecretKey) keyStore.getKey(KEY_ALIAS, null);

            if (wrapped == null || wrapKey == null) {
                throw new GeneralSecurityException("No key");
            }

            return new SecretKeySpec(open(wrapKey, KEY_FILE, Base64.decode(wrapped, Base64.NO_WRAP)), "AES");
        }

        @RequiresApi(23)
        private SecretKey createKey(File keyFile) throws GeneralSecurityException {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
            generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());

            byte[] key = new byte[KEY_BYTES];
            new SecureRandom().nextBytes(key);

            String wrapped = Base64.encodeToString(seal(generator.generateKey(), KEY_FILE, key), Base64.NO_WRAP);
            FileHelpers.stringToFile(wrapped, keyFile);

            if (!wrapped.equals(FileHelpers.getFileContents(keyFile))) {
                throw new GeneralSecurityException("Can't store the key");
            }

            return new SecretKeySpec(key, "AES");
        }
    }
}
