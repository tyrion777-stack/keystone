package com.keystone.app;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.provider.DocumentsContract;

import androidx.activity.result.ActivityResult;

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
import java.util.regex.Pattern;

/**
 * The app's own native code. For now: saving and opening a key backup file through the Storage
 * Access Framework, so the person picks the place and the app holds no storage permission.
 *
 * The text that passes through is the backup file of app/src/lib/backup-file.ts: the key sealed
 * with the backup password. The key itself never reaches this class. A file that comes back is
 * from outside the app: it is capped here and read strictly in backup-file.ts.
 */
@CapacitorPlugin(name = "SeedVault")
public class SeedVaultPlugin extends Plugin {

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
