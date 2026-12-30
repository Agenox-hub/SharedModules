package com.liskovsoft.sharedutils.prefs;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.liskovsoft.sharedutils.helpers.FileHelpers;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.io.File;
import java.security.GeneralSecurityException;

import javax.crypto.spec.SecretKeySpec;

@RunWith(RobolectricTestRunner.class)
public class CredentialCipherTest {
    private static final String TOKEN = "1//refresh-token ñ";

    @Test
    public void dataIsRestored() {
        CredentialCipher cipher = cipher(1);
        String encrypted = cipher.encrypt("a", TOKEN);

        assertTrue(CredentialCipher.isEncrypted(encrypted));
        assertFalse(encrypted.contains("refresh"));
        assertEquals(TOKEN, cipher.decrypt("a", encrypted));
        assertNotEquals(encrypted, cipher.encrypt("a", TOKEN)); // iv isn't reused
    }

    @Test
    public void wrongKeyNameOrDataIsRejected() {
        String encrypted = cipher(1).encrypt("a", TOKEN);

        assertNull(cipher(2).decrypt("a", encrypted));
        assertNull(cipher(1).decrypt("b", encrypted));
        assertNull(cipher(1).decrypt("a", encrypted.substring(0, encrypted.length() - 8)));
        assertNull(cipher(1).decrypt("a", CredentialCipher.PREFIX));
        assertNull(cipher(1).decrypt("a", CredentialCipher.PREFIX + "%%%"));
    }

    @Test
    public void noKeyNoPlainText() {
        CredentialCipher cipher = new CredentialCipher(create -> {
            throw new GeneralSecurityException("No key");
        });

        assertNull(cipher.encrypt("a", TOKEN));
    }

    /**
     * There is no Android Keystore in the unit tests, the same as on a device where it's broken
     */
    @Test
    public void plainTextIsRemovedWhenKeystoreIsBroken() {
        Context context = RuntimeEnvironment.application;
        File file = new File(FileHelpers.getFilesDir(context), "global_prefs/oauth2_account_data");
        FileHelpers.stringToFile(TOKEN, file);

        GlobalPreferences prefs = GlobalPreferences.instance(context);

        assertEquals(TOKEN, prefs.getOAuth2AccountData()); // still works till the restart
        assertFalse(FileHelpers.getFileContents(file).contains("refresh"));

        prefs.setOAuth2AccountData(TOKEN);
        assertFalse(FileHelpers.getFileContents(file).contains("refresh"));
        assertNull(prefs.getOAuth2AccountData());
    }

    private static CredentialCipher cipher(int seed) {
        byte[] key = new byte[32];
        key[0] = (byte) seed;
        return new CredentialCipher(create -> new SecretKeySpec(key, "AES"));
    }
}
