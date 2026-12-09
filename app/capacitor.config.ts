import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.keystone.app',
  appName: 'Keystone',
  webDir: 'build',
  // The default ('debug') writes plugin calls and their results to logcat. Nothing the app passes
  // through a plugin belongs in a device log.
  loggingBehavior: 'none'
};

export default config;
