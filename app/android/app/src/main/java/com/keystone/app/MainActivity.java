package com.keystone.app;

import android.os.Bundle;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {

    @Override
    public void onCreate(Bundle savedInstanceState) {
        // FLAG_SECURE: no screenshots, no screen recording and a blank recents thumbnail, so the
        // seed, the backup screens and approvals never leave the app as an image. Set before
        // super.onCreate so the first frame is already covered.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        registerPlugin(SeedVaultPlugin.class);
        super.onCreate(savedInstanceState);
    }
}
