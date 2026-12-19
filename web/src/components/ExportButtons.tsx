import { useState } from "react";
import { bundleURL, getToken } from "../api";

export default function ExportButtons({ incidentID }: { incidentID: string }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function download(redact: boolean) {
    setBusy(true);
    setError("");
    try {
      const res = await fetch(bundleURL(incidentID, redact), {
        headers: { Authorization: "Bearer " + getToken() },
        cache: "no-store",
      });
      if (!res.ok) throw new Error("Download failed (" + res.status + ")");
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await res.blob());
      link.download = incidentID + (redact ? "-redacted" : "") + ".gasp";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div>
      <div className="row">
        <button className="btn primary" disabled={busy} onClick={() => download(true)}>
          Redacted bundle
        </button>
        <button className="btn" disabled={busy} onClick={() => download(false)}>
          Full bundle
        </button>
      </div>
      <small className="muted">Full exports can include addresses, names and DNS queries.</small>
      {error && <div role="alert">{error}</div>}
    </div>
  );
}
