package com.keystone.app;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

/**
 * vault.json, the one file the vault keeps:
 *
 *   {"format":1,"pubkey":"<64 hex>","pw":{"iv":"<24 hex>","ct":"<186 hex>"},"bio":{"iv":"<24 hex>","ct":"<96 hex>"}}
 *
 * pw.ct is the 77-byte v3 key blob (the key sealed with the app password) encrypted again by the
 * Keystore key keystone.vault.pw.v1. bio, when present, is the 32-byte key encrypted by
 * keystone.vault.bio.v1. Both are AES-256-GCM, so each ct is 16 bytes longer than what it holds.
 *
 * Nothing here is secret without the Keystore keys, and nothing here touches Android: this class
 * only writes that shape and refuses to read anything else. Binary values are lowercase hex.
 */
final class VaultFile {

    static final int FORMAT = 1;
    static final int MAX_BYTES = 4096;
    static final int IV_LEN = 12;
    static final int TAG_LEN = 16;
    static final int PW_CT_LEN = 77 + TAG_LEN;
    static final int BIO_CT_LEN = 32 + TAG_LEN;

    private static final Pattern PUBKEY = Pattern.compile("[0-9a-f]{64}");
    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    /** The file is there but is not a vault file this build wrote. */
    static final class CorruptException extends Exception {
        CorruptException(String message) {
            super(message);
        }
    }

    static final class Slot {
        final byte[] iv;
        final byte[] ct;

        Slot(byte[] iv, byte[] ct) {
            this.iv = iv;
            this.ct = ct;
        }
    }

    final String pubkey;
    final Slot pw;
    /** Null when biometric unlock is not set up. */
    final Slot bio;

    VaultFile(String pubkey, Slot pw, Slot bio) {
        if (!isPubkey(pubkey)) throw new IllegalArgumentException("Bad public key");
        if (!slotOk(pw, PW_CT_LEN)) throw new IllegalArgumentException("Bad password slot");
        if (bio != null && !slotOk(bio, BIO_CT_LEN)) throw new IllegalArgumentException("Bad biometric slot");
        this.pubkey = pubkey;
        this.pw = pw;
        this.bio = bio;
    }

    /** The same file with this biometric slot, or with none if it is null. */
    VaultFile withBio(Slot slot) {
        return new VaultFile(pubkey, pw, slot);
    }

    VaultFile withPw(Slot slot) {
        return new VaultFile(pubkey, slot, bio);
    }

    private static boolean slotOk(Slot slot, int ctLen) {
        return slot != null && slot.iv != null && slot.iv.length == IV_LEN && slot.ct != null && slot.ct.length == ctLen;
    }

    static boolean isPubkey(String s) {
        return s != null && PUBKEY.matcher(s).matches();
    }

    // Every value is hex or a number, so nothing needs escaping and the bytes are always the same.
    byte[] toBytes() {
        StringBuilder out = new StringBuilder(512);
        out.append("{\"format\":").append(FORMAT).append(",\"pubkey\":\"").append(pubkey).append("\",\"pw\":");
        appendSlot(out, pw);
        if (bio != null) {
            out.append(",\"bio\":");
            appendSlot(out, bio);
        }
        out.append('}');
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void appendSlot(StringBuilder out, Slot slot) {
        out.append("{\"iv\":\"").append(hex(slot.iv)).append("\",\"ct\":\"").append(hex(slot.ct)).append("\"}");
    }

    static VaultFile parse(byte[] bytes) throws CorruptException {
        if (bytes == null || bytes.length == 0 || bytes.length > MAX_BYTES) throw new CorruptException("Bad size");
        String text;
        try {
            text = StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
        } catch (CharacterCodingException e) {
            throw new CorruptException("Not text");
        }
        try {
            JSONTokener tokener = new JSONTokener(text);
            Object value = tokener.nextValue();
            if (!(value instanceof JSONObject)) throw new CorruptException("Not an object");
            if (tokener.nextClean() != 0) throw new CorruptException("Text after the object");
            JSONObject file = (JSONObject) value;

            boolean hasBio = file.has("bio");
            if (file.length() != (hasBio ? 4 : 3)) throw new CorruptException("Unknown fields");
            Object format = file.opt("format");
            if (!(format instanceof Integer) || (Integer) format != FORMAT) throw new CorruptException("Unknown format");
            Object pubkey = file.opt("pubkey");
            if (!(pubkey instanceof String) || !isPubkey((String) pubkey)) throw new CorruptException("Bad public key");
            Slot pw = slot(file.opt("pw"), PW_CT_LEN);
            Slot bio = hasBio ? slot(file.opt("bio"), BIO_CT_LEN) : null;
            return new VaultFile((String) pubkey, pw, bio);
        } catch (JSONException | IllegalArgumentException e) {
            throw new CorruptException("Not a vault file");
        }
    }

    private static Slot slot(Object value, int ctLen) throws CorruptException {
        if (!(value instanceof JSONObject)) throw new CorruptException("Bad slot");
        JSONObject slot = (JSONObject) value;
        if (slot.length() != 2) throw new CorruptException("Bad slot");
        Object iv = slot.opt("iv");
        Object ct = slot.opt("ct");
        if (!(iv instanceof String) || !(ct instanceof String)) throw new CorruptException("Bad slot");
        byte[] ivBytes = unhex((String) iv);
        byte[] ctBytes = unhex((String) ct);
        if (ivBytes == null || ivBytes.length != IV_LEN || ctBytes == null || ctBytes.length != ctLen) {
            throw new CorruptException("Bad slot");
        }
        return new Slot(ivBytes, ctBytes);
    }

    static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            out[2 * i] = DIGITS[(bytes[i] >> 4) & 0xf];
            out[2 * i + 1] = DIGITS[bytes[i] & 0xf];
        }
        return new String(out);
    }

    /** Lowercase hex to bytes, or null if it is anything else. */
    static byte[] unhex(String hex) {
        if (hex == null || hex.length() % 2 != 0) return null;
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = digit(hex.charAt(2 * i));
            int lo = digit(hex.charAt(2 * i + 1));
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static int digit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }
}
