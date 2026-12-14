import { connectVeilGuard } from "../frontend/content/runtime-client";

export default defineContentScript({
  matches: ["https://chatgpt.com/*", "https://claude.ai/*"],

  runAt: "document_idle",

  main() {
    console.info(
      `[VeilGuard] Content script initialized on ${location.hostname}`,
    );

    void connectVeilGuard().then((connected) => {
      if (connected) {
        console.info("[VeilGuard] Background handshake successful.");
      } else {
        console.error("[VeilGuard] Background handshake failed.");
      }
    });
  },
});
