package com.keystone.app;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.DocumentsContract;
import android.webkit.WebStorage;

import androidx.activity.result.ActivityResult;
import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

import javax.crypto.Cipher;

/**
 * The app's own native code, and the only native code that touches the key.
 *
 * The vault (SeedVault, VaultFile): the key sealed with the app password, and optionally the key
 * itself behind a strong biometric, both encrypted by Android Keystore keys and kept in
 * noBackupFilesDir/vault.json. This class is the bridge to app/src/lib/vault.ts and shows the
 * biometric prompt; the rules are in SeedVault.
 *
 * Backup files: saved and opened through the Storage Access Framework, so the person picks the
 * place and the app holds no storage permission. That text is the backup file of
 * app/src/lib/backup-file.ts, the key sealed with the backup password. A file that comes back is
 * from outside the app: it is capped here and read strictly in backup-file.ts.
 *
 * Binary values cross the bridge as lowercase hex. A failure the app can act on is rejected with
 * one of SeedVault.CODES; the messages are fixed text. Nothing here logs, and Capacitor's own
 * logging is off (capacitor.config.ts).
 */
@CapacitorPlugin(name = "SeedVault")
public class SeedVaultPlugin extends Plugin {

    private SeedVault vault;

    @Override
    public void load() {
        boolean strongBox = Build.VERSION.SDK_INT >= 28
            && getContext().getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
        vault = new SeedVault(getContext().getNoBackupFilesDir(), strongBox);
    }

    // --- The vault ---

    @PluginMethod
    public void getStatus(PluginCall call) {
        JSObject out = new JSObject();
        boolean exists = vault.exists();
        boolean corrupt = false;
        boolean enrolled = false;
        if (exists) {
            try {
                VaultFile file = vault.read();
                out.put("pubkey", file.pubkey);
                enrolled = file.bio != null;
                String level = vault.securityLevel(SeedVault.PW_ALIAS);
                // The file without its key opens nothing.
                if (level == null) corrupt = true;
                else out.put("securityLevel", level);
            } catch (SeedVault.VaultException e) {
                corrupt = true;
            }
        }
        if (corrupt) out.remove("pubkey");
        out.put("exists", exists);
        out.put("corrupt", corrupt);
        out.put("biometricEnrolled", enrolled && !corrupt);
        out.put("biometricAvailable", biometricAvailability());
        call.resolve(out);
    }

    private String biometricAvailability() {
        int can = BiometricManager.from(getContext()).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        if (can == BiometricManager.BIOMETRIC_SUCCESS) return "OK";
        if (can == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) return SeedVault.NOT_ENROLLED;
        return SeedVault.NO_HARDWARE;
    }

    @PluginMethod
    public void storePasswordBlob(PluginCall call) {
        String pubkey = call.getString("pubkey");
        byte[] blob = VaultFile.unhex(call.getString("blob"));
        if (!VaultFile.isPubkey(pubkey) || blob == null || blob.length != SeedVault.BLOB_LEN) {
            call.reject("Bad key blob");
            return;
        }
        try {
            vault.storePasswordBlob(pubkey, blob);
            call.resolve();
        } catch (Exception e) {
            fail(call, e, "The key could not be stored");
        }
    }

    @PluginMethod
    public void loadPasswordBlob(PluginCall call) {
        try {
            SeedVault.PasswordBlob loaded = vault.loadPasswordBlob();
            JSObject out = new JSObject();
            out.put("pubkey", loaded.pubkey);
            out.put("blob", VaultFile.hex(loaded.blob));
            call.resolve(out);
        } catch (Exception e) {
            fail(call, e, "The stored key could not be read");
        }
    }

    @PluginMethod
    public void enrolBiometric(PluginCall call) {
        byte[] seed = VaultFile.unhex(call.getString("seed"));
        if (seed == null || seed.length != SeedVault.SEED_LEN) {
            call.reject("Bad key");
            return;
        }
        String available = biometricAvailability();
        if (!"OK".equals(available)) {
            Arrays.fill(seed, (byte) 0);
            call.reject("Biometric unlock is not available on this phone", available);
            return;
        }
        Cipher cipher;
        try {
            cipher = vault.beginEnrol();
        } catch (Exception e) {
            Arrays.fill(seed, (byte) 0);
            fail(call, e, "Biometric unlock could not be turned on");
            return;
        }
        authenticate(call, cipher, "Turn on biometric unlock", "Cancel", new Authenticated() {
            @Override
            public void ok(Cipher authorised) {
                try {
                    vault.finishEnrol(authorised, seed);
                    call.resolve();
                } catch (Exception e) {
                    fail(call, e, "Biometric unlock could not be turned on");
                } finally {
                    Arrays.fill(seed, (byte) 0);
                }
            }

            @Override
            public void failed() {
                Arrays.fill(seed, (byte) 0);
                vault.abandonEnrol();
            }
        });
    }

    @PluginMethod
    public void unlockBiometric(PluginCall call) {
        Cipher cipher;
        try {
            cipher = vault.beginUnlock();
        } catch (Exception e) {
            fail(call, e, "Biometric unlock failed");
            return;
        }
        authenticate(call, cipher, "Unlock Keystone", "Use password", new Authenticated() {
            @Override
            public void ok(Cipher authorised) {
                SeedVault.Unlocked unlocked = null;
                try {
                    unlocked = vault.finishUnlock(authorised);
                    JSObject out = new JSObject();
                    out.put("pubkey", unlocked.pubkey);
                    out.put("seed", VaultFile.hex(unlocked.seed));
                    call.resolve(out);
                } catch (Exception e) {
                    fail(call, e, "Biometric unlock failed");
                } finally {
                    if (unlocked != null) Arrays.fill(unlocked.seed, (byte) 0);
                }
            }

            @Override
            public void failed() {}
        });
    }

    @PluginMethod
    public void removeBiometric(PluginCall call) {
        try {
            vault.removeBiometric();
            call.resolve();
        } catch (Exception e) {
            fail(call, e, "Biometric unlock could not be turned off");
        }
    }

    @PluginMethod
    public void wipe(PluginCall call) {
        try {
            vault.wipe();
            call.resolve();
        } catch (Exception e) {
            fail(call, e, "The key could not be deleted");
        }
    }

    /**
     * Deletes everything the WebView has stored for the app (localStorage, IndexedDB, and the
     * rest of DOM storage), on disk. Called once the key has moved into the vault, so no copy
     * of what an earlier build kept in localStorage stays in the WebView's files. The app puts
     * back the little it keeps there (the pinned service keys).
     */
    @PluginMethod
    public void wipeWebStorage(PluginCall call) {
        getActivity().runOnUiThread(() -> {
            try {
                WebStorage.getInstance().deleteAllData();
                call.resolve();
            } catch (RuntimeException e) {
                call.reject("Web storage could not be cleared");
            }
        });
    }

    private interface Authenticated {
        /** The person authenticated; the cipher may be used once. Not on the main thread. */
        void ok(Cipher authorised);

        /** The prompt ended without that. The call is already rejected. */
        void failed();
    }

    // A strong biometric only: no PIN, pattern or password of the phone. The way round a
    // biometric that will not read is the app password.
    private void authenticate(PluginCall call, Cipher cipher, String title, String negative, Authenticated then) {
        AtomicBoolean done = new AtomicBoolean(false);
        getActivity().runOnUiThread(() -> {
            try {
                BiometricPrompt prompt = new BiometricPrompt(
                    getActivity(),
                    ContextCompat.getMainExecutor(getContext()),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                            if (!done.compareAndSet(false, true)) return;
                            call.reject("Biometric unlock did not finish", SeedVault.biometricErrorCode(errorCode));
                            getBridge().execute(then::failed);
                        }

                        @Override
                        public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                            if (!done.compareAndSet(false, true)) return;
                            BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                            Cipher authorised = crypto == null ? null : crypto.getCipher();
                            if (authorised == null) {
                                call.reject("Biometric unlock did not finish", SeedVault.CANCELLED);
                                getBridge().execute(then::failed);
                                return;
                            }
                            getBridge().execute(() -> then.ok(authorised));
                        }
                        // onAuthenticationFailed: a finger that did not match. The prompt stays up.
                    });
                BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setNegativeButtonText(negative)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build();
                prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
            } catch (RuntimeException e) {
                if (!done.compareAndSet(false, true)) return;
                call.reject("Biometric unlock is not available on this phone", SeedVault.NO_HARDWARE);
                getBridge().execute(then::failed);
            }
        });
    }

    private static void fail(PluginCall call, Exception e, String message) {
        if (e instanceof SeedVault.VaultException) {
            call.reject(e.getMessage(), ((SeedVault.VaultException) e).code);
        } else if (e instanceof IllegalStateException && e.getMessage() != null && e.getMessage().startsWith("A different key")) {
            call.reject("A different key is already stored on this device");
        } else {
            call.reject(message);
        }
    }

    // --- Backup files ---

    /** The same limit as BACKUP_FILE_MAX_BYTES in backup-file.ts. */
    static final int MAX_BACKUP_BYTES = 4096;

    private static final Pattern FILE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,79}\\.json");

    @PluginMethod
    public void saveBackupFile(PluginCall call) {
        String name = call.getString("name");
        String text = call.getString("text");
        if (name == null || !FILE_NAME.matcher(name).matches()) {
            call.reject("Bad file name");
            return;
        }
        if (text == null || text.isEmpty() || text.getBytes(StandardCharsets.UTF_8).length > MAX_BACKUP_BYTES) {
            call.reject("Bad backup file");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_TITLE, name);
        try {
            startActivityForResult(call, intent, "backupFileSaved");
        } catch (ActivityNotFoundException e) {
            call.reject("Nothing on this device can save a file");
        }
    }

    @ActivityCallback
    private void backupFileSaved(PluginCall call, ActivityResult result) {
        if (call == null) return;
        Uri uri = pickedUri(result);
        String text = call.getString("text");
        if (uri == null || text == null) {
            JSObject out = new JSObject();
            out.put("saved", false);
            call.resolve(out);
            return;
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        // The place may be on a network: not on the main thread.
        getBridge().execute(() -> {
            ContentResolver resolver = getContext().getContentResolver();
            try (OutputStream out = resolver.openOutputStream(uri, "w")) {
                if (out == null) throw new IOException("no stream");
                out.write(bytes);
                out.flush();
            } catch (IOException | RuntimeException e) {
                // Do not leave an empty or half-written file that looks like a backup.
                try {
                    DocumentsContract.deleteDocument(resolver, uri);
                } catch (Exception ignored) {
                    // The provider may not allow it; the failure is reported either way.
                }
                call.reject("The backup file could not be written");
                return;
            }
            JSObject out = new JSObject();
            out.put("saved", true);
            call.resolve(out);
        });
    }

    @PluginMethod
    public void openBackupFile(PluginCall call) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        // Providers disagree on the type of a .json file, so any file may be picked. What is
        // picked is capped below and parsed strictly by the app.
        intent.setType("*/*");
        try {
            startActivityForResult(call, intent, "backupFileOpened");
        } catch (ActivityNotFoundException e) {
            call.reject("Nothing on this device can open a file");
        }
    }

    @ActivityCallback
    private void backupFileOpened(PluginCall call, ActivityResult result) {
        if (call == null) return;
        Uri uri = pickedUri(result);
        if (uri == null) {
            JSObject out = new JSObject();
            out.put("cancelled", true);
            call.resolve(out);
            return;
        }
        getBridge().execute(() -> {
            String text;
            try (InputStream in = getContext().getContentResolver().openInputStream(uri)) {
                if (in == null) throw new IOException("no stream");
                text = readCapped(in);
            } catch (TooLargeException e) {
                call.reject("This file is too large to be a Keystone key backup");
                return;
            } catch (CharacterCodingException e) {
                call.reject("This file is not text");
                return;
            } catch (IOException | RuntimeException e) {
                call.reject("The file could not be read");
                return;
            }
            JSObject out = new JSObject();
            out.put("cancelled", false);
            out.put("text", text);
            call.resolve(out);
        });
    }

    private static Uri pickedUri(ActivityResult result) {
        if (result == null || result.getResultCode() != Activity.RESULT_OK) return null;
        Intent data = result.getData();
        return data == null ? null : data.getData();
    }

    static final class TooLargeException extends IOException {}

    /** Reads at most MAX_BACKUP_BYTES and decodes them as strict UTF-8. Never reads a large file in. */
    static String readCapped(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(MAX_BACKUP_BYTES);
        byte[] chunk = new byte[1024];
        int n;
        while ((n = in.read(chunk)) != -1) {
            if (buffer.size() + n > MAX_BACKUP_BYTES) throw new TooLargeException();
            buffer.write(chunk, 0, n);
        }
        return StandardCharsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(buffer.toByteArray()))
            .toString();
    }
}
