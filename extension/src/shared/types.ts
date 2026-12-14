// File: extension/src/shared/types.ts

export type SupportedSite = "chatgpt" | "claude";

export type RuntimeRequest =
  | {
      type: "VG_HELLO";
      payload: {
        site: SupportedSite;
        url: string;
      };
    }
  | {
      type: "VG_GET_STATUS";
    }
  | {
      type: "VG_SANITIZE_PROMPT";
      payload: {
        text: string;
      };
    }
  | {
      type: "VG_REHYDRATE_TEXT";
      payload: {
        text: string;
      };
    };

export interface PublicDetection {
  type:
    | "EMAIL"
    | "IP_ADDRESS"
    | "CREDIT_CARD"
    | "API_KEY"
    | "JWT"
    | "DATABASE_URI";
  start: number;
  end: number;
  token: string;
}

export type RuntimeResponse =
  | {
      type: "VG_HELLO_ACK";
      payload: {
        ok: true;
        site: SupportedSite;
        service: "veilguard-background";
      };
    }
  | {
      type: "VG_STATUS";
      payload: {
        ready: true;
        layer1: "ready";
        layer2: "not-initialized";
      };
    }
  | {
      type: "VG_SANITIZE_RESULT";
      payload: {
        sanitizedText: string;
        detections: PublicDetection[];
        durationMs: number;
      };
    }
  | {
      type: "VG_REHYDRATE_RESULT";
      payload: {
        text: string;
      };
    }
  | {
      type: "VG_ERROR";
      payload: {
        code:
          | "INVALID_REQUEST"
          | "UNKNOWN_MESSAGE"
          | "UNAUTHORIZED_SENDER"
          | "SESSION_UNAVAILABLE"
          | "PROCESSING_FAILED";
        message: string;
      };
    };
