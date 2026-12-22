import { connectVeilGuard } from "../frontend/content/runtime-client";
import { initializeOutboundInterceptor } from "../frontend/content/interceptor";
import {
  initializeRehydrator,
  USER_MESSAGE_SELECTORS,
} from "../frontend/content/rehydrator";
import { getSiteAdapter } from "../frontend/content/site-adapters";

export default defineContentScript({
  matches: ["https://chatgpt.com/*", "https://claude.ai/*"],

  runAt: "document_idle",

  main() {
    console.info(
      `[VeilGuard] Content script initialized on ${location.hostname}`,
    );

    // Install protection BEFORE the background handshake.
    // If the background is unavailable, the interceptor still
    // blocks outbound submissions when sanitization cannot run.
    const disposeInterceptor = initializeOutboundInterceptor();

    let disposeRehydrator = (): void => undefined;

    void connectVeilGuard()
      .then((connected) => {
        if (connected) {
          const adapter = getSiteAdapter();

          if (adapter) {
            disposeRehydrator = initializeRehydrator(
              USER_MESSAGE_SELECTORS[adapter.site],
            );
          }

          console.info("[VeilGuard] Background handshake successful.");
        } else {
          console.error(
            "[VeilGuard] Background handshake failed. Outbound protection remains fail-closed.",
          );
        }
      })
      .catch(() => {
        console.error(
          "[VeilGuard] Background connection failed. Outbound protection remains fail-closed.",
        );
      });

    // Keep the disposer available for future lifecycle integration.
    return () => {
      disposeInterceptor();
      disposeRehydrator();
    };
  },
});
