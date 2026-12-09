package com.keystone.app;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStore;
import java.security.ProviderException;
import java.security.UnrecoverableKeyException;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The key vault: two Android Keystore keys and one file.
 *
 *   keystone.vault.pw.v1   AES-256-GCM, no authentication. Encrypts the v3 key blob, which is
 *                          already sealed with the app password (Argon2id). Its job is to tie
 *                          that blob to this phone: a copy of the file taken off the phone
 *                          cannot even be guessed at.
 *   keystone.vault.bio.v1  AES-256-GCM, a strong biometric for every single use, and destroyed
 *                          by the system when a fingerprint or face is added. Encrypts the
 *                          32-byte key itself.
 *
 * Both are made in StrongBox where the phone has one, otherwise in the TEE. The additional data
 * of every encryption is "keystone-vault-v1" 0x00 slot 0x00 pubkey, so a slot cannot be moved to
 * the other slot or to another identity's file.
 *
 * The file is noBackupFilesDir/vault.json (VaultFile), written through AtomicFile.
 *
 * This class has no Capacitor and no screen in it; SeedVaultPlugin shows the biometric prompt
 * between begin… and finish…. Nothing here logs.
 */
final class SeedVault {

    static final String BIO_ALIAS = "keystone.vault.bio.v1";
    static final String PW_ALIAS = "keystone.vault.pw.v1";
    static final String FILE_NAME = "vault.json";

    static final int SEED_LEN = 32;
    static final int BLOB_LEN = 77;

    static final String CANCELLED = "CANCELLED";
    static final String LOCKOUT = "LOCKOUT";
    static final String LOCKOUT_PERMANENT = "LOCKOUT_PERMANENT";
    static final String INVALIDATED = "INVALIDATED";
    static final String NOT_ENROLLED = "NOT_ENROLLED";
    static final String NO_HARDWARE = "NO_HARDWARE";
    static final String NO_VAULT = "NO_VAULT";
    static final String CORRUPT = "CORRUPT";

    /** Every code the app is told (VaultErrorCode in app/src/lib/seed-vault.ts). */
    static final String[] CODES = {
        CANCELLED, LOCKOUT, LOCKOUT_PERMANENT, INVALIDATED, NOT_ENROLLED, NO_HARDWARE, NO_VAULT, CORRUPT
    };

    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String FORMAT_TAG = "keystone-vault-v1";

    /** A failure the app can act on. The message is fixed text, never key material. */
    static final class VaultException extends Exception {
        final String code;

        VaultException(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    static final class PasswordBlob {
        final String pubkey;
        final byte[] blob;

        PasswordBlob(String pubkey, byte[] blob) {
            this.pubkey = pubkey;
            this.blob = blob;
        }
    }

    static final class Unlocked {
        final String pubkey;
        /** The 32-byte key. Whoever holds this wipes it. */
        final byte[] seed;

        Unlocked(String pubkey, byte[] seed) {
            this.pubkey = pubkey;
            this.seed = seed;
        }
    }

    /** Makes one Keystore key. A seam for the test of the StrongBox fallback. */
    interface KeyMaker {
        SecretKey make(String alias, boolean biometric, boolean strongBox) throws GeneralSecurityException;
    }

    static final KeyMaker KEYSTORE_MAKER = (alias, biometric, strongBox) -> {
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256);
        if (biometric) {
            spec.setUserAuthenticationRequired(true);
            spec.setInvalidatedByBiometricEnrollment(true);
            if (Build.VERSION.SDK_INT >= 30) {
                // 0: every use needs its own authentication. Strong biometric only, no PIN.
                spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            } else {
                // -1: every use needs its own authentication (a fingerprint, on these versions).
                spec.setUserAuthenticationValidityDurationSeconds(-1);
            }
        }
        if (strongBox && Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        generator.init(spec.build());
        return generator.generateKey();
    };

    private final AtomicFile file;
    private final boolean tryStrongBox;
    private final KeyMaker maker;

    /**
     * @param dir          where vault.json lives: the app's noBackupFilesDir
     * @param tryStrongBox whether to ask for StrongBox first (the phone says it has one)
     */
    SeedVault(File dir, boolean tryStrongBox) {
        this(dir, tryStrongBox, KEYSTORE_MAKER);
    }

    SeedVault(File dir, boolean tryStrongBox, KeyMaker maker) {
        this.file = new AtomicFile(new File(dir, FILE_NAME));
        this.tryStrongBox = tryStrongBox && Build.VERSION.SDK_INT >= 28;
        this.maker = maker;
    }

    // --- Pure parts ---

    static byte[] aad(String slot, String pubkey) {
        if (!"pw".equals(slot) && !"bio".equals(slot)) throw new IllegalArgumentException("Unknown slot");
        if (!VaultFile.isPubkey(pubkey)) throw new IllegalArgumentException("Bad public key");
        return (FORMAT_TAG + '\u0000' + slot + '\u0000' + pubkey).getBytes(StandardCharsets.UTF_8);
    }

    /** An androidx.biometric.BiometricPrompt.ERROR_* number as one of CODES. */
    static String biometricErrorCode(int error) {
        switch (error) {
            case 7: // ERROR_LOCKOUT
                return LOCKOUT;
            case 9: // ERROR_LOCKOUT_PERMANENT
                return LOCKOUT_PERMANENT;
            case 11: // ERROR_NO_BIOMETRICS
                return NOT_ENROLLED;
            case 1: // ERROR_HW_UNAVAILABLE
            case 12: // ERROR_HW_NOT_PRESENT
            case 15: // ERROR_SECURITY_UPDATE_REQUIRED
                return NO_HARDWARE;
            default:
                // The person backed out, the system took the prompt away, or it timed out.
                // Nothing was unlocked and nothing changed.
                return CANCELLED;
        }
    }

    // --- The file ---

    synchronized boolean exists() {
        return file.getBaseFile().exists() || backupFile().exists();
    }

    // AtomicFile keeps the previous file beside the new one while it writes.
    private File backupFile() {
        return new File(file.getBaseFile().getPath() + ".bak");
    }

    synchronized VaultFile read() throws VaultException {
        byte[] bytes;
        try {
            bytes = file.readFully();
        } catch (FileNotFoundException e) {
            throw new VaultException(NO_VAULT, "No key is stored on this device");
        } catch (IOException e) {
            throw new VaultException(CORRUPT, "The stored key could not be read");
        }
        try {
            return VaultFile.parse(bytes);
        } catch (VaultFile.CorruptException e) {
            throw new VaultException(CORRUPT, "The stored key is damaged");
        }
    }

    private void write(VaultFile vault) throws IOException {
        FileOutputStream out = file.startWrite();
        try {
            out.write(vault.toBytes());
            file.finishWrite(out);
        } catch (IOException | RuntimeException e) {
            file.failWrite(out);
            throw e;
        }
    }

    // --- The password slot ---

    /**
     * Stores the v3 blob for this identity. With no vault yet, both Keystore keys are made new.
     * A vault of the same identity keeps its biometric slot. A vault of another identity, or a
     * damaged one, is refused: it has to be wiped first.
     */
    synchronized void storePasswordBlob(String pubkey, byte[] blob)
        throws VaultException, GeneralSecurityException, IOException {
        if (!VaultFile.isPubkey(pubkey)) throw new IllegalArgumentException("Bad public key");
        if (blob == null || blob.length != BLOB_LEN || blob[0] != 0x03) throw new IllegalArgumentException("Bad key blob");

        VaultFile existing = null;
        if (exists()) {
            existing = read();
            if (!existing.pubkey.equals(pubkey)) throw new IllegalStateException("A different key is already stored");
        }
        KeyStore keyStore = keyStore();
        SecretKey key = existing == null ? null : secretKey(keyStore, PW_ALIAS);
        boolean madeKey = false;
        if (key == null) {
            // No vault, or its key is gone: nothing older can be read again, so start clean.
            deleteAlias(keyStore, PW_ALIAS);
            if (existing == null) deleteAlias(keyStore, BIO_ALIAS);
            key = generate(PW_ALIAS, false);
            madeKey = true;
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key);
            cipher.updateAAD(aad("pw", pubkey));
            VaultFile.Slot slot = new VaultFile.Slot(cipher.getIV(), cipher.doFinal(blob));
            write(existing == null ? new VaultFile(pubkey, slot, null) : existing.withPw(slot));
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            if (madeKey && existing == null) deleteAlias(keyStore, PW_ALIAS);
            throw e;
        }
    }

    synchronized PasswordBlob loadPasswordBlob() throws VaultException, GeneralSecurityException {
        VaultFile vault = read();
        SecretKey key = secretKey(keyStore(), PW_ALIAS);
        if (key == null) throw new VaultException(CORRUPT, "The stored key cannot be opened on this device");
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(VaultFile.TAG_LEN * 8, vault.pw.iv));
            cipher.updateAAD(aad("pw", vault.pubkey));
            byte[] blob = cipher.doFinal(vault.pw.ct);
            if (blob.length != BLOB_LEN) throw new VaultException(CORRUPT, "The stored key is damaged");
            return new PasswordBlob(vault.pubkey, blob);
        } catch (BadPaddingException | IllegalBlockSizeException | InvalidKeyException | ProviderException e) {
            // AEADBadTagException is a BadPaddingException: the file was changed, or is another key's.
            throw new VaultException(CORRUPT, "The stored key is damaged");
        }
    }

    // --- The biometric slot ---

    /**
     * Makes a new biometric key and returns a cipher that will encrypt with it once the person
     * has authenticated. Any earlier biometric slot is removed first.
     */
    synchronized Cipher beginEnrol() throws VaultException, GeneralSecurityException, IOException {
        VaultFile vault = read();
        KeyStore keyStore = keyStore();
        if (vault.bio != null) write(vault.withBio(null));
        deleteAlias(keyStore, BIO_ALIAS);
        try {
            SecretKey key = generate(BIO_ALIAS, true);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key);
            return cipher;
        } catch (InvalidAlgorithmParameterException | IllegalStateException | ProviderException | InvalidKeyException e) {
            // The system makes no such key unless a strong biometric is enrolled.
            deleteAlias(keyStore, BIO_ALIAS);
            throw new VaultException(NOT_ENROLLED, "No fingerprint or face is set up on this phone");
        }
    }

    /** After the prompt: encrypts the key and writes the slot. The caller wipes {@code seed}. */
    synchronized void finishEnrol(Cipher cipher, byte[] seed) throws VaultException, GeneralSecurityException, IOException {
        if (seed == null || seed.length != SEED_LEN) throw new IllegalArgumentException("Bad key");
        VaultFile vault = read();
        try {
            cipher.updateAAD(aad("bio", vault.pubkey));
            VaultFile.Slot slot = new VaultFile.Slot(cipher.getIV(), cipher.doFinal(seed));
            write(vault.withBio(slot));
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            abandonEnrol();
            throw e;
        }
    }

    /** The prompt did not succeed: the key made for it is deleted, unless a slot uses it. */
    synchronized void abandonEnrol() {
        try {
            if (exists() && read().bio != null) return;
        } catch (VaultException e) {
            // Unreadable: no slot can be using the key.
        }
        try {
            deleteAlias(keyStore(), BIO_ALIAS);
        } catch (GeneralSecurityException e) {
            // Nothing refers to the key; it is replaced at the next enrolment.
        }
    }

    /** Returns a cipher that will decrypt the biometric slot once the person has authenticated. */
    synchronized Cipher beginUnlock() throws VaultException, GeneralSecurityException {
        VaultFile vault = read();
        if (vault.bio == null) throw new VaultException(NOT_ENROLLED, "Biometric unlock is not set up");
        try {
            SecretKey key = secretKey(keyStore(), BIO_ALIAS);
            // The slot is there and its key is not: the system removed it.
            if (key == null) throw new VaultException(INVALIDATED, "Biometric unlock is no longer valid");
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(VaultFile.TAG_LEN * 8, vault.bio.iv));
            return cipher;
        } catch (KeyPermanentlyInvalidatedException | UnrecoverableKeyException e) {
            // A fingerprint or face was added, or the screen lock was removed.
            throw new VaultException(INVALIDATED, "Biometric unlock is no longer valid");
        }
    }

    /** After the prompt: the 32-byte key. The caller wipes it. */
    synchronized Unlocked finishUnlock(Cipher cipher) throws VaultException, GeneralSecurityException {
        VaultFile vault = read();
        if (vault.bio == null) throw new VaultException(NOT_ENROLLED, "Biometric unlock is not set up");
        try {
            cipher.updateAAD(aad("bio", vault.pubkey));
            byte[] seed = cipher.doFinal(vault.bio.ct);
            if (seed.length != SEED_LEN) {
                Arrays.fill(seed, (byte) 0);
                throw new VaultException(CORRUPT, "The stored key is damaged");
            }
            return new Unlocked(vault.pubkey, seed);
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new VaultException(CORRUPT, "The stored key is damaged");
        }
    }

    synchronized void removeBiometric() throws VaultException, GeneralSecurityException, IOException {
        if (exists()) {
            VaultFile vault = read();
            if (vault.bio != null) write(vault.withBio(null));
        }
        deleteAlias(keyStore(), BIO_ALIAS);
    }

    // --- Everything ---

    /** Deletes both keys and the file. Without the keys the file is noise, so they go first. */
    synchronized void wipe() throws GeneralSecurityException, IOException {
        KeyStore keyStore = keyStore();
        deleteAlias(keyStore, BIO_ALIAS);
        deleteAlias(keyStore, PW_ALIAS);
        file.delete();
        File left = new File(file.getBaseFile().getPath() + ".new");
        if (left.exists() && !left.delete()) throw new IOException("The vault file could not be deleted");
        if (exists()) throw new IOException("The vault file could not be deleted");
        if (keyStore.containsAlias(BIO_ALIAS) || keyStore.containsAlias(PW_ALIAS)) {
            throw new GeneralSecurityException("The vault keys could not be deleted");
        }
    }

    /** Where the key lives: STRONGBOX, TEE, SOFTWARE or UNKNOWN. Null if there is no such key. */
    synchronized String securityLevel(String alias) {
        try {
            SecretKey key = secretKey(keyStore(), alias);
            if (key == null) return null;
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), KEYSTORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {
                switch (info.getSecurityLevel()) {
                    case KeyProperties.SECURITY_LEVEL_STRONGBOX:
                        return "STRONGBOX";
                    case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT:
                        return "TEE";
                    case KeyProperties.SECURITY_LEVEL_SOFTWARE:
                        return "SOFTWARE";
                    default:
                        return "UNKNOWN";
                }
            }
            // Before Android 12 the system says only whether the key is in secure hardware, not
            // which: a StrongBox key is reported as TEE here.
            return legacyInsideSecureHardware(info) ? "TEE" : "SOFTWARE";
        } catch (GeneralSecurityException | RuntimeException e) {
            return "UNKNOWN";
        }
    }

    @SuppressWarnings("deprecation")
    private static boolean legacyInsideSecureHardware(KeyInfo info) {
        return info.isInsideSecureHardware();
    }

    // --- Keystore ---

    private static KeyStore keyStore() throws GeneralSecurityException {
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
        try {
            keyStore.load(null);
        } catch (IOException e) {
            throw new GeneralSecurityException("The key store could not be opened");
        }
        return keyStore;
    }

    private static SecretKey secretKey(KeyStore keyStore, String alias) throws GeneralSecurityException {
        Key key = keyStore.getKey(alias, null);
        return key instanceof SecretKey ? (SecretKey) key : null;
    }

    private static void deleteAlias(KeyStore keyStore, String alias) throws GeneralSecurityException {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias);
    }

    // StrongBox first where the phone has one. If that fails for any reason (no StrongBox after
    // all, or one that cannot make this key), the same key is made in the TEE; a failure there
    // is the real one.
    private SecretKey generate(String alias, boolean biometric) throws GeneralSecurityException {
        if (tryStrongBox) {
            try {
                return maker.make(alias, biometric, true);
            } catch (GeneralSecurityException | RuntimeException e) {
                // StrongBoxUnavailableException is a ProviderException. Fall through.
            }
        }
        return maker.make(alias, biometric, false);
    }
}
