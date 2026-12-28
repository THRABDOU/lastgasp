// EventSource wrapper for /v1/stream. EventSource cannot set headers, which
// is why the server accepts the token as ?token=; the token never appears in
// a log line of ours.

import { desktop, getStatus, streamURL, type StreamEvent } from "./api";

export interface StatusStream {
  close(): void;
}

export function openStatusStream(
  onEvent: (ev: StreamEvent) => void,
  onError: (err: Event | Error) => void,
): StatusStream {
  // Native WebView asset handlers buffer responses. Use finite requests
  // so reconnects work even when the recorder changes ports.
  if (desktop) {
    const ctrl = new AbortController();
    let timer: number;
    const poll = async () => {
      try {
        const status = await getStatus(ctrl.signal);
        if (!ctrl.signal.aborted) onEvent({ schema: "lastgasp.status.v1", server_time: status.at, status });
      } catch {
        if (!ctrl.signal.aborted) onError(new Error("Recorder unavailable"));
      }
      if (!ctrl.signal.aborted) timer = window.setTimeout(poll, 2000);
    };
    void poll();
    return { close() { ctrl.abort(); clearTimeout(timer); } };
  }
  if (typeof EventSource === "undefined") {
    onError(new Error("this browser does not support server-sent events"));
    return { close() {} };
  }
  const es = new EventSource(streamURL());
  let closed = false;
  es.addEventListener("status", (msg) => {
    if (closed) return;
    try {
      onEvent(JSON.parse((msg as MessageEvent).data) as StreamEvent);
    } catch (err) {
      onError(err instanceof Error ? err : new Error(String(err)));
    }
  });
  es.onerror = (err) => {
    if (!closed) onError(err);
  };
  return {
    close() {
      closed = true;
      es.close();
    },
  };
}
