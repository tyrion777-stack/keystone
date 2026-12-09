package com.keystone.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

/** The parts of SeedVault that need no device: names, additional data, and error codes. */
public class SeedVaultLogicTest {

    private static final String PUBKEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void namesAreTheAgreedOnes() {
        assertEquals("keystone.vault.bio.v1", SeedVault.BIO_ALIAS);
        assertEquals("keystone.vault.pw.v1", SeedVault.PW_ALIAS);
        assertEquals("vault.json", SeedVault.FILE_NAME);
    }

    @Test
    public void additionalDataBindsFormatSlotAndPublicKey() {
        assertArrayEquals(("keystone-vault-v1\u0000bio\u0000" + PUBKEY).getBytes(StandardCharsets.UTF_8), SeedVault.aad("bio", PUBKEY));
        assertArrayEquals(("keystone-vault-v1\u0000pw\u0000" + PUBKEY).getBytes(StandardCharsets.UTF_8), SeedVault.aad("pw", PUBKEY));
        assertFalse(Arrays.equals(SeedVault.aad("pw", PUBKEY), SeedVault.aad("bio", PUBKEY)));
        assertFalse(Arrays.equals(SeedVault.aad("pw", PUBKEY), SeedVault.aad("pw", PUBKEY.replace('0', '1'))));
        assertEquals(17 + 1 + 2 + 1 + 64, SeedVault.aad("pw", PUBKEY).length);
    }

    @Test
    public void additionalDataIsOnlyMadeForAKnownSlotAndAValidKey() {
        assertThrows(IllegalArgumentException.class, () -> SeedVault.aad("other", PUBKEY));
        assertThrows(IllegalArgumentException.class, () -> SeedVault.aad(null, PUBKEY));
        assertThrows(IllegalArgumentException.class, () -> SeedVault.aad("pw", PUBKEY.toUpperCase()));
        assertThrows(IllegalArgumentException.class, () -> SeedVault.aad("pw", PUBKEY.substring(1)));
        assertThrows(IllegalArgumentException.class, () -> SeedVault.aad("pw", null));
    }

    // The numbers are androidx.biometric.BiometricPrompt.ERROR_*.
    @Test
    public void biometricErrorsBecomeTypedCodes() {
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(10)); // ERROR_USER_CANCELED
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(13)); // ERROR_NEGATIVE_BUTTON
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(5));  // ERROR_CANCELED
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(3));  // ERROR_TIMEOUT
        assertEquals("LOCKOUT", SeedVault.biometricErrorCode(7));
        assertEquals("LOCKOUT_PERMANENT", SeedVault.biometricErrorCode(9));
        assertEquals("NOT_ENROLLED", SeedVault.biometricErrorCode(11)); // ERROR_NO_BIOMETRICS
        assertEquals("NO_HARDWARE", SeedVault.biometricErrorCode(12));  // ERROR_HW_NOT_PRESENT
        assertEquals("NO_HARDWARE", SeedVault.biometricErrorCode(1));   // ERROR_HW_UNAVAILABLE
        assertEquals("NO_HARDWARE", SeedVault.biometricErrorCode(15));  // ERROR_SECURITY_UPDATE_REQUIRED
        // Anything else did not unlock and changed nothing: the person can try again.
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(2));
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(4));
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(8));
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(14));
        assertEquals("CANCELLED", SeedVault.biometricErrorCode(999));
    }

    @Test
    public void theCodesAreTheEightTheAppKnows() {
        assertArrayEquals(
            new String[] { "CANCELLED", "LOCKOUT", "LOCKOUT_PERMANENT", "INVALIDATED", "NOT_ENROLLED", "NO_HARDWARE", "NO_VAULT", "CORRUPT" },
            SeedVault.CODES);
    }
}
