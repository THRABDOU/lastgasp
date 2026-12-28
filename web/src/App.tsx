import { useCallback, useEffect, useState } from "react";
import { clearToken, desktop, getToken, setToken } from "./api";
import { openStatusStream } from "./sse";
import { getStatus, type Status } from "./api";
import Now from "./screens/Now";
import TimelineScreen from "./screens/Timeline";
import IncidentScreen from "./screens/Incident";
import Settings from "./screens/Settings";

type Route = { name: "now" } | { name: "timeline" } | { name: "settings" } | { name: "incident"; id: string };

function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [head, ...rest] = raw.split("/");
  if (head === "timeline") return { name: "timeline" };
  if (desktop && head === "settings") return { name: "settings" };
  if (head === "incident" && rest.length > 0 && rest[0]) {
    let id = rest[0];
    try {
      id = decodeURIComponent(id);
    } catch {
      // keep the raw segment
    }
    return { name: "incident", id };
  }
  return { name: "now" };
}

function TokenGate({ onToken }: { onToken: (token: string) => void }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  return (
    <div className="gate card">
      <h1>LastGasp needs its access token</h1>
      <p className="muted">
        The local API only answers this browser with the token printed by <code>lastgasp serve</code>. It is also stored
        in the file named next to the database (for example <code>lastgasp.db.token</code>).
      </p>
      {error && (
        <div className="error-box" style={{ marginTop: 12, marginBottom: 0 }}>
          {error}
        </div>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const t = value.trim();
          if (!t) {
            setError("Paste the token first.");
            return;
          }
          onToken(t);
        }}
      >
        <input
          type="password"
          autoFocus
          autoComplete="off"
          spellCheck={false}
          placeholder="paste token"
          aria-label="Access token"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <button className="btn primary" type="submit">
          Open
        </button>
      </form>
      <p className="faint small" style={{ marginBottom: 0 }}>
        The token is kept in this browser's local storage and sent only to this address.
      </p>
    </div>
  );
}

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  const [token, setTokenState] = useState(() => getToken());
  const [needToken, setNeedToken] = useState(() => !desktop && !getToken());
  const [generation, setGeneration] = useState(0);

  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    if (!window.location.hash) {
      window.history.replaceState(null, "", "#/now");
    }
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  const onUnauthorized = useCallback(() => {
    if (!desktop) setNeedToken(true);
  }, []);

  const navigate = useCallback((hash: string) => {
    window.location.hash = hash;
  }, []);

  const [status, setStatus] = useState<Status | null>(null);
  const [live, setLive] = useState(false);
  useEffect(() => {
    if (needToken) return;
    let timeout: number;
    const ctrl = new AbortController();
    void getStatus(ctrl.signal)
      .then((st) => setStatus((old) => old ?? st))
      .catch(() => {});
    const stream = openStatusStream(
      ({ status }) => {
        setStatus(status);
        setLive(true);
        clearTimeout(timeout);
        timeout = window.setTimeout(() => setLive(false), 8000);
      },
      () => setLive(false),
    );
    return () => {
      ctrl.abort();
      stream.close();
      clearTimeout(timeout);
      setLive(false);
      setStatus(null);
    };
  }, [needToken, generation]);
  const watching = !!(live && status?.daemon_running && status.current_coverage?.watching);
  const latest = route.name === "incident" ? route.id : status?.incidents?.latest_id;
  if (needToken) {
    return (
      <div className="shell">
        <TokenGate
          onToken={(t) => {
            setToken(t);
            setTokenState(t);
            setNeedToken(false);
            setGeneration((g) => g + 1);
          }}
        />
      </div>
    );
  }

  return (
    <div className="shell">
      <header className="topbar">
        <a className="brand" href="#/now">
          <svg
            width="35"
            height="38"
            viewBox="0 0 36 40"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            aria-hidden="true"
          >
            <path d="M2 18a16 16 0 0 1 32 0Q18 25 2 18ZM9 19Q9 5 18 2Q27 5 27 19M18 2V21" />
            {[6, 11, 16, 21, 26, 31].map((x, i) => (
              <path key={x} d={`M${x} 21q-4 4 0 8t0 ${6 + (i % 2) * 3}`} />
            ))}
          </svg>{" "}
          LASTGASP
        </a>
        <nav className="nav" aria-label="Main">
          <a href="#/now" className={route.name === "now" ? "active" : ""}>
            Now
          </a>
          <a href="#/timeline" className={route.name === "timeline" ? "active" : ""}>
            Timeline
          </a>
          <a
            className={route.name === "incident" ? "active" : ""}
            href={latest ? "#/incident/" + encodeURIComponent(latest) : "#/timeline"}
            title={latest ? "Latest incident" : "Browse incident history"}
          >
            Incident
          </a>
          {desktop && <a href="#/settings" className={route.name === "settings" ? "active" : ""}>Settings</a>}
        </nav>
        <div className="topbar-right">
          <span role="status">
            <i className={"live-dot" + (watching ? "" : " off")} />
            {watching ? "Recording" : live ? "Paused" : "Disconnected"}
          </span>
          <span className="local">Local only</span>
          {!desktop && <button
            className="btn small"
            title="Forget the token in this browser"
            onClick={() => {
              const clean = new URL(location.href);
              clean.searchParams.delete("token");
              history.replaceState(null, "", clean);
              clearToken();
              setToken("");
              setTokenState("");
              setNeedToken(true);
            }}
          >
            Sign out
          </button>}
        </div>
      </header>
      <main className="content">
        {route.name === "settings" && <Settings />}
        {route.name === "now" && (
          <Now
            reconnect={() => setGeneration((g) => g + 1)}
            status={status}
            watching={watching}
            key={`now-${generation}-${token ? "t" : "n"}`}
            onUnauthorized={onUnauthorized}
            navigate={navigate}
          />
        )}
        {route.name === "timeline" && (
          <TimelineScreen
            key={`tl-${generation}-${token ? "t" : "n"}`}
            connected={live}
            onUnauthorized={onUnauthorized}
            navigate={navigate}
          />
        )}
        {route.name === "incident" && (
          <IncidentScreen
            key={`inc-${route.id}-${generation}-${token ? "t" : "n"}`}
            id={route.id}
            onUnauthorized={onUnauthorized}
          />
        )}
      </main>
      <footer className="footer">
        LastGasp runs on this machine. Nothing on this page leaves it: no telemetry, no external fonts, no CDN.
      </footer>
    </div>
  );
}
