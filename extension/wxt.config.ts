import { defineConfig } from 'wxt';

export default defineConfig({
  srcDir: 'src',
  entrypointsDir: 'entrypoints',

  modules: ['@wxt-dev/module-react'],

  manifest: {
    name: 'VeilGuard — AI Privacy Firewall',
    description:
      'Local-first privacy firewall for AI conversations.',
    version: '0.1.0',

    permissions: [
      'sidePanel',
      'offscreen'
    ],

    host_permissions: [
      'https://chatgpt.com/*',
      'https://claude.ai/*'
    ],

    side_panel: {
      default_path: 'sidepanel.html'
    },

    content_security_policy: {
      extension_pages:
        "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'"
    }
  }
});