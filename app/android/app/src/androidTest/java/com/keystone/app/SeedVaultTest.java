package com.keystone.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import android.content.Context;
import android.os.Build;
import android.security.keystore.StrongBoxUnavailableException;

import androidx.biometric.BiometricManager;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import java.io.File;
import java.io.FileOutputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * SeedVault against a real Android Keystore. Needs a device or an emulator:
 *   ./gradlew connectedDebugAndroidTest
 * The biometric prompt itself is not driven here; see app/README.md for the manual checks.
 * The keys and blobs are dummies. This test deletes the app's vault on the device it runs on.
 */
@RunWith(AndroidJUnit4.class)
public class SeedVaultTest {

    private static final String PUBKEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OTHER = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    private Context context;
    private File dir;
    private SeedVault vault;

    private static byte[] blob(int fill) {
        byte[] out = new byte[SeedVault.BLOB_LEN];
        Arrays.fill(out, (byte) fill);
        out[0] = 3;
        return out;
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    private static String code(Exception e) {
        return ((SeedVault.VaultException) e).code;
    }

    @Before
    public void setUp() throws Exception {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        dir = new File(context.getNoBackupFilesDir(), "seed-vault-test");
        assertTrue(dir.isDirectory() || dir.mkdirs());
        vault = new SeedVault(dir, false);
        vault.wipe();
    }

    @After
    public void tearDown() throws Exception {
        vault.wipe();
        dir.delete();
    }

    @Test
    public void passwordSlotWrapsAndUnwraps() throws Exception {
        assertEquals("NO_VAULT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));
        assertFalse(vault.exists());

        vault.storePasswordBlob(PUBKEY, blob(0x11));
        assertTrue(vault.exists());
        SeedVault.PasswordBlob back = vault.loadPasswordBlob();
        assertEquals(PUBKEY, back.pubkey);
        assertArrayEquals(blob(0x11), back.blob);

        // What is on disk is not the blob.
        VaultFile file = vault.read();
        assertEquals(VaultFile.PW_CT_LEN, file.pw.ct.length);
        assertFalse(VaultFile.hex(file.pw.ct).contains(VaultFile.hex(blob(0x11)).substring(2, 40)));
        assertNull(file.bio);
        assertTrue(keyStore().containsAlias(SeedVault.PW_ALIAS));

        // The same key again replaces the slot; another key is refused.
        vault.storePasswordBlob(PUBKEY, blob(0x22));
        assertArrayEquals(blob(0x22), vault.loadPasswordBlob().blob);
        assertThrows(Exception.class, () -> vault.storePasswordBlob(OTHER, blob(0x33)));
        assertEquals(PUBKEY, vault.loadPasswordBlob().pubkey);

        // A second instance over the same directory reads the same vault.
        assertArrayEquals(blob(0x22), new SeedVault(dir, false).loadPasswordBlob().blob);
    }

    @Test
    public void refusesABlobOrAKeyOfTheWrongShape() {
        assertThrows(Exception.class, () -> vault.storePasswordBlob(PUBKEY, new byte[76]));
        assertThrows(Exception.class, () -> vault.storePasswordBlob(PUBKEY.toUpperCase(), blob(1)));
        assertThrows(Exception.class, () -> vault.storePasswordBlob(PUBKEY, null));
        assertFalse(vault.exists());
    }

    @Test
    public void aFileChangedOnDiskIsRejected() throws Exception {
        vault.storePasswordBlob(PUBKEY, blob(0x11));
        VaultFile good = vault.read();

        // Another public key over the same slot: the additional data no longer matches.
        write(new VaultFile(OTHER, good.pw, null).toBytes());
        assertEquals("CORRUPT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));

        // One bit of the ciphertext.
        byte[] ct = good.pw.ct.clone();
        ct[5] ^= 1;
        write(new VaultFile(PUBKEY, new VaultFile.Slot(good.pw.iv, ct), null).toBytes());
        assertEquals("CORRUPT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));

        // One bit of the nonce.
        byte[] iv = good.pw.iv.clone();
        iv[0] ^= 1;
        write(new VaultFile(PUBKEY, new VaultFile.Slot(iv, good.pw.ct), null).toBytes());
        assertEquals("CORRUPT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));

        // Not a vault file at all.
        write("{\"format\":2}".getBytes());
        assertEquals("CORRUPT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));
        assertThrows(Exception.class, () -> vault.storePasswordBlob(PUBKEY, blob(0x11)));

        // The original still opens.
        write(good.toBytes());
        assertArrayEquals(blob(0x11), vault.loadPasswordBlob().blob);
    }

    @Test
    public void fallsBackWhenStrongBoxIsUnavailable() throws Exception {
        assumeTrue(Build.VERSION.SDK_INT >= 28);
        List<Boolean> asked = new ArrayList<>();
        SeedVault.KeyMaker maker = (alias, bio, strongBox) -> {
            asked.add(strongBox);
            if (strongBox) throw new StrongBoxUnavailableException("no StrongBox in this test");
            return SeedVault.KEYSTORE_MAKER.make(alias, bio, false);
        };
        SeedVault fallback = new SeedVault(dir, true, maker);
        fallback.storePasswordBlob(PUBKEY, blob(0x44));
        assertEquals(Arrays.asList(true, false), asked);
        assertArrayEquals(blob(0x44), fallback.loadPasswordBlob().blob);
        assertNotNull(fallback.securityLevel(SeedVault.PW_ALIAS));
    }

    @Test
    public void askingTheRealKeystoreForStrongBoxWorksEitherWay() throws Exception {
        // With StrongBox the key is made there; without, the request fails and the fallback is used.
        SeedVault real = new SeedVault(dir, true);
        real.storePasswordBlob(PUBKEY, blob(0x55));
        assertArrayEquals(blob(0x55), real.loadPasswordBlob().blob);
        String level = real.securityLevel(SeedVault.PW_ALIAS);
        assertTrue(level, Arrays.asList("STRONGBOX", "TEE", "SOFTWARE", "UNKNOWN").contains(level));
    }

    @Test
    public void wipeDeletesBothKeysAndTheFile() throws Exception {
        vault.storePasswordBlob(PUBKEY, blob(0x11));
        // A biometric key with no auth requirement stands in for the real one: only its name matters here.
        SeedVault.KEYSTORE_MAKER.make(SeedVault.BIO_ALIAS, false, false);
        assertTrue(keyStore().containsAlias(SeedVault.PW_ALIAS));
        assertTrue(keyStore().containsAlias(SeedVault.BIO_ALIAS));
        assertTrue(new File(dir, SeedVault.FILE_NAME).exists());

        vault.wipe();
        assertFalse(keyStore().containsAlias(SeedVault.PW_ALIAS));
        assertFalse(keyStore().containsAlias(SeedVault.BIO_ALIAS));
        String[] left = dir.list();
        assertNotNull(left);
        assertEquals(Arrays.toString(left), 0, left.length);
        assertFalse(vault.exists());
        assertEquals("NO_VAULT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));

        // Wiping nothing is not an error.
        vault.wipe();
    }

    @Test
    public void aVaultWrittenAfterAWipeUsesANewKey() throws Exception {
        vault.storePasswordBlob(PUBKEY, blob(0x11));
        byte[] old = vault.read().toBytes();
        vault.wipe();
        vault.storePasswordBlob(PUBKEY, blob(0x11));
        // The old file under the new key does not open.
        write(old);
        assertEquals("CORRUPT", code(assertThrows(SeedVault.VaultException.class, () -> vault.loadPasswordBlob())));
    }

    @Test
    public void biometricKeyGenerationFailsCleanlyWithNoEnrolment() throws Exception {
        assumeTrue("a biometric is enrolled on this device",
            BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                != BiometricManager.BIOMETRIC_SUCCESS);
        vault.storePasswordBlob(PUBKEY, blob(0x11));
        SeedVault.VaultException e = assertThrows(SeedVault.VaultException.class, () -> vault.beginEnrol());
        assertEquals("NOT_ENROLLED", e.code);
        assertFalse(keyStore().containsAlias(SeedVault.BIO_ALIAS));
        assertNull(vault.read().bio);
        // The password slot is untouched.
        assertArrayEquals(blob(0x11), vault.loadPasswordBlob().blob);
        // And unlocking by biometric says it is not set up.
        assertEquals("NOT_ENROLLED", code(assertThrows(SeedVault.VaultException.class, () -> vault.beginUnlock())));
    }

    @Test
    public void biometricNeedsAVault() {
        assertEquals("NO_VAULT", code(assertThrows(SeedVault.VaultException.class, () -> vault.beginEnrol())));
        assertEquals("NO_VAULT", code(assertThrows(SeedVault.VaultException.class, () -> vault.beginUnlock())));
    }

    private void write(byte[] bytes) throws Exception {
        try (FileOutputStream out = new FileOutputStream(new File(dir, SeedVault.FILE_NAME))) {
            out.write(bytes);
        }
    }
}
