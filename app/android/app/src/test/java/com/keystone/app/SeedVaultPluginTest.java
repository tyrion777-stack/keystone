package com.keystone.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.ByteArrayInputStream;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

/** What the plugin does with a picked file's bytes before the app sees them. */
public class SeedVaultPluginTest {

    private static String read(byte[] bytes) throws Exception {
        return SeedVaultPlugin.readCapped(new ByteArrayInputStream(bytes));
    }

    private static byte[] spaces(int n) {
        byte[] bytes = new byte[n];
        Arrays.fill(bytes, (byte) ' ');
        return bytes;
    }

    @Test
    public void readsTextUpToTheLimit() throws Exception {
        assertEquals("", read(new byte[0]));
        assertEquals("{\"v\":3}", read("{\"v\":3}".getBytes(StandardCharsets.UTF_8)));
        assertEquals(4096, SeedVaultPlugin.MAX_BACKUP_BYTES);
        assertEquals(4096, read(spaces(4096)).length());
    }

    @Test
    public void refusesAFileOverTheLimit() {
        assertThrows(SeedVaultPlugin.TooLargeException.class, () -> read(spaces(4097)));
        assertThrows(SeedVaultPlugin.TooLargeException.class, () -> read(spaces(1 << 20)));
    }

    @Test
    public void refusesBytesThatAreNotUtf8() {
        assertThrows(CharacterCodingException.class, () -> read(new byte[] { (byte) 0xff, (byte) 0xfe, 0x00 }));
        assertThrows(CharacterCodingException.class, () -> read(new byte[] { 'a', (byte) 0xc3 }));
    }
}
