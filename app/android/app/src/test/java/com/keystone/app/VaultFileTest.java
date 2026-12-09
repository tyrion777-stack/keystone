package com.keystone.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

/** vault.json: what is written, and that nothing else is read. */
public class VaultFileTest {

    private static final String PUBKEY = repeat("ab", 32);

    private static String repeat(String s, int n) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < n; i++) out.append(s);
        return out.toString();
    }

    private static byte[] bytes(int n, int fill) {
        byte[] out = new byte[n];
        Arrays.fill(out, (byte) fill);
        return out;
    }

    private static VaultFile.Slot pw() {
        return new VaultFile.Slot(bytes(12, 1), bytes(VaultFile.PW_CT_LEN, 2));
    }

    private static VaultFile.Slot bio() {
        return new VaultFile.Slot(bytes(12, 3), bytes(VaultFile.BIO_CT_LEN, 4));
    }

    private static VaultFile parse(String json) throws Exception {
        return VaultFile.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    private static void refused(String json) {
        assertThrows(json, VaultFile.CorruptException.class, () -> parse(json));
    }

    private static String pwJson() {
        return "{\"iv\":\"" + repeat("01", 12) + "\",\"ct\":\"" + repeat("02", VaultFile.PW_CT_LEN) + "\"}";
    }

    private static String bioJson() {
        return "{\"iv\":\"" + repeat("03", 12) + "\",\"ct\":\"" + repeat("04", VaultFile.BIO_CT_LEN) + "\"}";
    }

    @Test
    public void sizesAreTheBlobAndTheSeedPlusTheGcmTag() {
        assertEquals(77 + 16, VaultFile.PW_CT_LEN);
        assertEquals(32 + 16, VaultFile.BIO_CT_LEN);
        assertEquals(12, VaultFile.IV_LEN);
    }

    @Test
    public void writesExactlyTheAgreedShape() {
        String noBio = new String(new VaultFile(PUBKEY, pw(), null).toBytes(), StandardCharsets.UTF_8);
        assertEquals("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + "}", noBio);
        String withBio = new String(new VaultFile(PUBKEY, pw(), bio()).toBytes(), StandardCharsets.UTF_8);
        assertEquals("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + ",\"bio\":" + bioJson() + "}", withBio);
        assertTrue(withBio.length() < VaultFile.MAX_BYTES);
    }

    @Test
    public void readsBackWhatItWrote() throws Exception {
        VaultFile a = VaultFile.parse(new VaultFile(PUBKEY, pw(), null).toBytes());
        assertEquals(PUBKEY, a.pubkey);
        assertArrayEquals(bytes(12, 1), a.pw.iv);
        assertArrayEquals(bytes(VaultFile.PW_CT_LEN, 2), a.pw.ct);
        assertNull(a.bio);

        VaultFile b = VaultFile.parse(new VaultFile(PUBKEY, pw(), bio()).toBytes());
        assertNotNull(b.bio);
        assertArrayEquals(bytes(12, 3), b.bio.iv);
        assertArrayEquals(bytes(VaultFile.BIO_CT_LEN, 4), b.bio.ct);
    }

    @Test
    public void addingAndRemovingTheBiometricSlotKeepsTheRest() throws Exception {
        VaultFile a = new VaultFile(PUBKEY, pw(), null);
        VaultFile b = a.withBio(bio());
        assertNotNull(b.bio);
        assertNull(a.bio);
        assertArrayEquals(a.pw.ct, b.pw.ct);
        assertEquals(PUBKEY, b.pubkey);
        assertNull(b.withBio(null).bio);
        assertArrayEquals(new VaultFile(PUBKEY, pw(), null).toBytes(), b.withBio(null).toBytes());
    }

    @Test
    public void refusesToBuildABadFile() {
        assertThrows(IllegalArgumentException.class, () -> new VaultFile("AB" + PUBKEY.substring(2), pw(), null));
        assertThrows(IllegalArgumentException.class, () -> new VaultFile(PUBKEY.substring(2), pw(), null));
        assertThrows(IllegalArgumentException.class, () -> new VaultFile(null, pw(), null));
        assertThrows(IllegalArgumentException.class, () -> new VaultFile(PUBKEY, null, null));
        assertThrows(IllegalArgumentException.class, () -> new VaultFile(PUBKEY, bio(), null));
        assertThrows(IllegalArgumentException.class, () -> new VaultFile(PUBKEY, pw(), pw()));
        assertThrows(IllegalArgumentException.class,
            () -> new VaultFile(PUBKEY, new VaultFile.Slot(bytes(11, 1), bytes(VaultFile.PW_CT_LEN, 2)), null));
    }

    @Test
    public void refusesAnythingThatIsNotAVaultFile() {
        String good = "{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + "}";
        refused("");
        refused("null");
        refused("[]");
        refused("{}");
        refused("not json");
        refused(good.substring(0, good.length() - 1));
        refused(good + "x");
        refused(good + good);
        // format
        refused(good.replace("\"format\":1", "\"format\":2"));
        refused(good.replace("\"format\":1", "\"format\":\"1\""));
        refused(good.replace("\"format\":1", "\"format\":1.5"));
        refused(good.replace("\"format\":1,", ""));
        // pubkey
        refused(good.replace(PUBKEY, PUBKEY.toUpperCase()));
        refused(good.replace(PUBKEY, PUBKEY.substring(2)));
        refused(good.replace("\"" + PUBKEY + "\"", "5"));
        // slots
        refused(good.replace(",\"pw\":" + pwJson(), ""));
        refused(good.replace(pwJson(), "\"x\""));
        refused(good.replace(pwJson(), bioJson()));
        refused(good.replace(repeat("01", 12), repeat("01", 11)));
        refused(good.replace(repeat("01", 12), repeat("0g", 12)));
        refused(good.replace(repeat("01", 12), repeat("0A", 12)));
        refused(good.replace("\"iv\":", "\"nonce\":"));
        refused(good.replace(pwJson(), pwJson().replace("}", ",\"more\":1}")));
        // fields that do not belong
        refused("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + ",\"seed\":\"" + repeat("00", 32) + "\"}");
        refused("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + ",\"extra\":1}");
        refused("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + ",\"bio\":" + pwJson() + "}");
        refused("{\"format\":1,\"pubkey\":\"" + PUBKEY + "\",\"pw\":" + pwJson() + ",\"bio\":null}");
    }

    @Test
    public void refusesAFileThatIsTooLargeOrNotUtf8() {
        byte[] large = new byte[VaultFile.MAX_BYTES + 1];
        Arrays.fill(large, (byte) ' ');
        assertThrows(VaultFile.CorruptException.class, () -> VaultFile.parse(large));
        assertThrows(VaultFile.CorruptException.class, () -> VaultFile.parse(new byte[] { (byte) 0xff, (byte) 0xfe }));
        assertThrows(VaultFile.CorruptException.class, () -> VaultFile.parse(null));
    }

    @Test
    public void hexIsLowercaseAndStrict() {
        assertEquals("00ff10", VaultFile.hex(new byte[] { 0, (byte) 0xff, 0x10 }));
        assertArrayEquals(new byte[] { 0, (byte) 0xff, 0x10 }, VaultFile.unhex("00ff10"));
        assertArrayEquals(new byte[0], VaultFile.unhex(""));
        assertNull(VaultFile.unhex(null));
        assertNull(VaultFile.unhex("0"));
        assertNull(VaultFile.unhex("0G"));
        assertNull(VaultFile.unhex("FF"));
        assertNull(VaultFile.unhex(" 00"));
        assertNull(VaultFile.unhex("+1"));
        assertTrue(VaultFile.isPubkey(PUBKEY));
        assertFalse(VaultFile.isPubkey(PUBKEY + "00"));
        assertFalse(VaultFile.isPubkey(PUBKEY.toUpperCase()));
        assertFalse(VaultFile.isPubkey(null));
    }
}
