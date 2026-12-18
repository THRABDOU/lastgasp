import { useCallback, useEffect, useState } from "react";
import { clearToken, getToken, setToken } from "./api";
import Now from "./screens/Now";
import TimelineScreen from "./screens/Timeline";
import IncidentScreen from "./screens/Incident";

type Route = { name: "now" } | { name: "timeline" } | { name: "incident"; id: string };

function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [head, ...rest] = raw.split("/");
  if (head === "timeline") return { name: "timeline" };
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
        The local API only answers this browser with the token printed by <code>lastgasp serve</code>. It is also stored in the file named next to the
        database (for example <code>lastgasp.db.token</code>).
      </p>
      {error && <div className="error-box" style={{ marginTop: 12, marginBottom: 0 }}>{error}</div>}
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
  const [needToken, setNeedToken] = useState(() => !getToken());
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
    setNeedToken(true);
  }, []);

  const navigate = useCallback((hash: string) => {
    window.location.hash = hash;
  }, []);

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
          LastGasp <small>network flight recorder</small>
        </a>
        <nav className="nav" aria-label="Main">
          <a href="#/now" className={route.name === "now" ? "active" : ""}>
            Now
          </a>
          <a href="#/timeline" className={route.name === "timeline" ? "active" : ""}>
            Timeline
          </a>
        </nav>
        <div className="topbar-right">
          <span>local · read-only</span>
          <button
            className="btn small"
            title="Forget the token in this browser"
            onClick={() => {
              clearToken();
              setToken("");
              setTokenState("");
              setNeedToken(true);
            }}
          >
            Sign out
          </button>
        </div>
      </header>
      <main className="content">
        {route.name === "now" && <Now key={`now-${generation}-${token ? "t" : "n"}`} onUnauthorized={onUnauthorized} navigate={navigate} />}
        {route.name === "timeline" && <TimelineScreen key={`tl-${generation}-${token ? "t" : "n"}`} onUnauthorized={onUnauthorized} navigate={navigate} />}
        {route.name === "incident" && <IncidentScreen key={`inc-${route.id}-${generation}-${token ? "t" : "n"}`} id={route.id} onUnauthorized={onUnauthorized} />}
      </main>
      <footer className="footer">LastGasp runs on this machine. Nothing on this page leaves it: no telemetry, no external fonts, no CDN.</footer>
    </div>
  );
}
