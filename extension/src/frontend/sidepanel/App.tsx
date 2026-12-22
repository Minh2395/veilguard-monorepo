import React from "react";

export default function App(): React.JSX.Element {
  return (
    <main
      style={{
        minHeight: "100vh",
        padding: "24px",
        background: "#09090b",
        color: "#fafafa",
        fontFamily: "system-ui, sans-serif",
      }}
    >
      <header>
        <h1>VeilGuard</h1>
        <p>Local-first AI Privacy Firewall</p>
      </header>

      <section
        style={{
          marginTop: "24px",
          padding: "16px",
          border: "1px solid #27272a",
          borderRadius: "12px",
        }}
      >
        <p>Protection status</p>
        <strong style={{ color: "#34d399" }}>Initializing</strong>
      </section>

      <button
        type="button"
        style={{
          marginTop: "20px",
          width: "100%",
          padding: "12px",
          border: 0,
          borderRadius: "8px",
          background: "#059669",
          color: "#ffffff",
          cursor: "pointer",
        }}
      >
        ⚡ Try Sample Leak
      </button>

      <p
        style={{
          marginTop: "24px",
          color: "#a1a1aa",
          fontSize: "12px",
        }}
      >
        Network Payload Proof will be enabled in the next implementation stage.
      </p>
    </main>
  );
}
