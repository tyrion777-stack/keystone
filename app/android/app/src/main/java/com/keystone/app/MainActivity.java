package com.keystone.app;

import android.os.Bundle;

import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(SeedVaultPlugin.class);
        super.onCreate(savedInstanceState);
    }
}
