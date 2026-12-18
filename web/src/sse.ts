// EventSource wrapper for /v1/stream. EventSource cannot set headers, which
// is why the server accepts the token as ?token=; the token never appears in
// a log line of ours.

import { streamURL, type StreamEvent } from "./api";

export interface StatusStream {
  close(): void;
}

export function openStatusStream(
  onEvent: (ev: StreamEvent) => void,
  onError: (err: Event | Error) => void,
): StatusStream {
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
