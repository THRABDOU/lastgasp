import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./theme.css";

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
} else {
  // Should never happen with the embedded index.html; show something readable.
  document.body.textContent = "LastGasp UI failed to start: missing #root element.";
}
