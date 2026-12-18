#!/usr/bin/env bash
# Soak test for the Phase 2 always-on recorder.
#
# Runs the real `lastgasp serve` binary for --duration (default 7 days), polls
# `lastgasp status` every --interval, and writes a CSV of process health
# (RSS, goroutines, CPU, store flush times, bus drops, coverage) to --out.
# When the run ends it sends SIGTERM, reads the database offline, and fails if
# the Phase 2 soak gates are not met:
#
#   * the daemon never died early or restarted
#   * RSS stayed under --max-rss-mb (default 50)
#   * idle CPU (after warm-up) stayed under --max-idle-cpu percent (default 1)
#   * no database flush took longer than --max-flush-ms (default 1000)
#   * the store never dropped rows and had no flush errors
#   * coverage ended closed, with every hour accounted for and no gaps
#     (pass --allow-gaps when the machine is expected to suspend)
#   * the incident count is under --max-incidents (optional; a live week with
#     zero false incidents is the Phase 3 exit gate, so pass --max-incidents 0
#     on a quiet network)
#
# Requires bash, python3 and a built lastgasp (set LASTGASP_BIN or let the
# script run `go build`). Works on a laptop or a Raspberry Pi.
#
#   scripts/soak.sh --duration 30m --out /tmp/soak-30m
#   scripts/soak.sh --duration 7d --out soak-7d-pi -- --iface eth0
#
set -euo pipefail

usage() {
	sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
	echo "soak: $*" >&2
	exit 2
}

parse_duration() { # "7d" -> 604800
	local v="$1" n
	case "$v" in
	*d) n="${v%d}"; echo $((n * 86400)) ;;
	*h) n="${v%h}"; echo $((n * 3600)) ;;
	*m) n="${v%m}"; echo $((n * 60)) ;;
	*s) n="${v%s}"; echo "$n" ;;
	*) echo "$v" ;;
	esac
}

DURATION_RAW="7d"
INTERVAL_RAW="60s"
WARMUP_RAW=""
OUT=""
DB=""
ADDR="127.0.0.1:8787"
IFACE=""
MAX_RSS_MB="50"
MAX_IDLE_CPU="1.0"
MAX_FLUSH_MS="1000"
MAX_INCIDENTS=""
ALLOW_GAPS=0
SERVE_ARGS=()

while [ $# -gt 0 ]; do
	case "$1" in
	--duration) DURATION_RAW="${2:?--duration needs a value}"; shift 2 ;;
	--interval) INTERVAL_RAW="${2:?--interval needs a value}"; shift 2 ;;
	--out) OUT="${2:?--out needs a value}"; shift 2 ;;
	--db) DB="${2:?--db needs a value}"; shift 2 ;;
	--addr) ADDR="${2:?--addr needs a value}"; shift 2 ;;
	--iface) IFACE="${2:?--iface needs a value}"; shift 2 ;;
	--warmup) WARMUP_RAW="${2:?--warmup needs a value}"; shift 2 ;;
	--max-rss-mb) MAX_RSS_MB="${2:?--max-rss-mb needs a value}"; shift 2 ;;
	--max-idle-cpu) MAX_IDLE_CPU="${2:?--max-idle-cpu needs a value}"; shift 2 ;;
	--max-flush-ms) MAX_FLUSH_MS="${2:?--max-flush-ms needs a value}"; shift 2 ;;
	--max-incidents) MAX_INCIDENTS="${2:?--max-incidents needs a value}"; shift 2 ;;
	--allow-gaps) ALLOW_GAPS=1; shift ;;
	-h | --help) usage; exit 0 ;;
	--) shift; SERVE_ARGS=("$@"); break ;;
	*) die "unknown argument $1 (try --help)" ;;
	esac
done

command -v python3 >/dev/null || die "python3 is required to parse status JSON"
command -v go >/dev/null || [ -n "${LASTGASP_BIN:-}" ] || die "go not found and LASTGASP_BIN is not set"

DURATION="$(parse_duration "$DURATION_RAW")"
INTERVAL="$(parse_duration "$INTERVAL_RAW")"
case "$DURATION" in ''|*[!0-9]*) die "invalid --duration $DURATION_RAW" ;; esac
case "$INTERVAL" in ''|*[!0-9]*) die "invalid --interval $INTERVAL_RAW" ;; esac
[ "$DURATION" -gt 0 ] || die "--duration must be positive"
[ "$INTERVAL" -gt 0 ] || die "--interval must be positive"
if [ -n "$WARMUP_RAW" ]; then
	WARMUP="$(parse_duration "$WARMUP_RAW")"
else
	WARMUP=$((DURATION / 10))
	[ "$WARMUP" -le 300 ] || WARMUP=300
fi
case "$WARMUP" in ''|*[!0-9]*) die "invalid --warmup $WARMUP_RAW" ;; esac
if [ -n "$MAX_INCIDENTS" ]; then
	case "$MAX_INCIDENTS" in
	'' | *[!0-9]*) die "invalid --max-incidents $MAX_INCIDENTS" ;;
	esac
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "$OUT" ] || OUT="$ROOT/soak-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT/offline"
OUT="$(cd "$OUT" && pwd)"
[ -n "$DB" ] || DB="$OUT/lastgasp.db"

BIN="${LASTGASP_BIN:-}"
if [ -z "$BIN" ]; then
	BIN="$OUT/lastgasp"
	echo "soak: building $BIN"
	(cd "$ROOT" && go build -trimpath -o "$BIN" ./cmd/lastgasp)
fi
[ -x "$BIN" ] || die "binary $BIN is not executable"

# Refuse to soak against someone else's daemon on the same address.
if "$BIN" status --addr "$ADDR" --api-timeout 300ms --db "$OUT/no-such.db" >/dev/null 2>&1; then
	die "a daemon is already answering on $ADDR; pass --addr 127.0.0.1:<other port>"
fi

CSV="$OUT/samples.csv"
LOG="$OUT/serve.log"
OFFLINE="$OUT/offline/status.json"
TICKS="$OUT/ticks.log"
: >"$TICKS"

cat >"$CSV" <<'EOF'
epoch,at,source,rss_mb,goroutines,cpu_seconds,samples_total,samples_written,flushes,flush_errors,rows_dropped,last_flush_ms,bus_published,bus_dropped,watcher_running,watcher_restarts,coverage_open,coverage_watching_s,gap_s,gaps,probes_ok,probes_failed
EOF

collect() { # args: epoch csv status-json
	python3 - "$@" <<'PY'
import json, sys

epoch, csv_path, json_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(json_path) as f:
        s = json.load(f)
except Exception as exc:
    print(f"invalid JSON: {exc}")
    sys.exit(3)
if s.get("schema") != "lastgasp.status.v1":
    print(f"unexpected schema {s.get('schema')!r}")
    sys.exit(3)
if s.get("source") != "daemon" or not s.get("daemon_running"):
    print(f"status did not come from a live daemon (source={s.get('source')!r})")
    sys.exit(4)

store = s.get("store") or {}
proc = s.get("process") or {}
bus = s.get("bus") or {}
watcher = s.get("watcher") or {}
cov = s.get("coverage") or {}
probes = s.get("probes") or {}
p_ok = sum(int(p.get("ok", 0)) for p in probes.values())
p_fail = sum(int(p.get("failed", 0)) for p in probes.values())
row = [
    epoch,
    s.get("at", ""),
    s.get("source", ""),
    f"{proc.get('rss_bytes', 0) / (1024 * 1024):.2f}",
    proc.get("goroutines", 0),
    f"{proc.get('cpu_seconds', 0):.3f}",
    store.get("samples_total", 0),
    store.get("samples_written", 0),
    store.get("flushes", 0),
    store.get("flush_errors", 0),
    store.get("rows_dropped", 0),
    f"{store.get('last_flush_ms', 0):.2f}",
    bus.get("published", 0),
    bus.get("dropped", 0),
    int(bool(watcher.get("running"))),
    watcher.get("restarts", 0),
    int(bool(cov.get("open"))),
    f"{cov.get('watching_s', 0):.2f}",
    f"{cov.get('gap_s', 0):.2f}",
    cov.get("gaps", 0),
    p_ok,
    p_fail,
]
with open(csv_path, "a") as f:
    f.write(",".join(str(x) for x in row) + "\n")
print(
    f"rss={row[3]}MB goroutines={row[4]} cpu={row[5]}s samples={row[6]} "
    f"flush={row[11]}ms gaps={row[19]} probes_ok={p_ok} probes_failed={p_fail}"
)
PY
}

SERVE_PID=""
STOPPING=0
START_EPOCH=0

stop_serve() {
	[ -n "$SERVE_PID" ] || return 0
	if kill -0 "$SERVE_PID" 2>/dev/null; then
		kill -TERM "$SERVE_PID" 2>/dev/null || true
		for _ in $(seq 1 150); do
			kill -0 "$SERVE_PID" 2>/dev/null || break
			sleep 0.1
		done
		if kill -0 "$SERVE_PID" 2>/dev/null; then
			echo "soak: serve did not stop within 15s of SIGTERM; killing it" >&2
			kill -KILL "$SERVE_PID" 2>/dev/null || true
		fi
	fi
	wait "$SERVE_PID" 2>/dev/null || true
	SERVE_PID=""
}

on_signal() {
	STOPPING=1
}

cleanup() {
	local rc=$?
	trap - INT TERM EXIT
	stop_serve
	exit "$rc"
}
trap on_signal INT TERM
trap cleanup EXIT

echo "soak: binary $BIN"
echo "soak: duration ${DURATION}s, interval ${INTERVAL}s, warmup ${WARMUP}s, out $OUT"
echo "soak: db $DB, addr $ADDR"

SERVE_CMD=("$BIN" serve --db "$DB" --addr "$ADDR")
if [ -n "$IFACE" ]; then
	SERVE_CMD+=(--iface "$IFACE")
fi
if [ "${#SERVE_ARGS[@]}" -gt 0 ]; then
	SERVE_CMD+=("${SERVE_ARGS[@]}")
fi
"${SERVE_CMD[@]}" >"$LOG" 2>&1 &
SERVE_PID=$!

# Wait for the API to come up.
UP=0
for _ in $(seq 1 100); do
	if ! kill -0 "$SERVE_PID" 2>/dev/null; then
		echo "soak: serve exited during startup; log follows:" >&2
		cat "$LOG" >&2
		SERVE_PID=""
		exit 1
	fi
	if "$BIN" status --addr "$ADDR" --api-timeout 1s --db "$OUT/no-such.db" >"$OUT/startup-status.json" 2>/dev/null; then
		if grep -q '"source": "daemon"' "$OUT/startup-status.json"; then
			UP=1
			break
		fi
	fi
	sleep 0.2
done
if [ "$UP" -ne 1 ]; then
	echo "soak: daemon did not answer on $ADDR within 20s; log follows:" >&2
	cat "$LOG" >&2
	exit 1
fi

START_EPOCH="$(date +%s)"
END_EPOCH=$((START_EPOCH + DURATION))
NEXT_TICK=$START_EPOCH
TICK_FAILURES=0
DEAD_EARLY=0
LAST_COLLECT=""

while :; do
	NOW="$(date +%s)"
	[ "$NOW" -ge "$END_EPOCH" ] && break
	[ "$STOPPING" -eq 1 ] && break

	if [ "$NOW" -lt "$NEXT_TICK" ]; then
		sleep 1
		continue
	fi
	NEXT_TICK=$((NOW + INTERVAL))

	if ! kill -0 "$SERVE_PID" 2>/dev/null; then
		echo "soak: serve exited early at +$((NOW - START_EPOCH))s; log tail:" >&2
		tail -n 30 "$LOG" >&2 || true
		DEAD_EARLY=1
		SERVE_PID=""
		break
	fi

	JSON="$OUT/status-latest.json"
	if "$BIN" status --addr "$ADDR" --api-timeout 5s --db "$OUT/no-such.db" >"$JSON" 2>"$OUT/status-latest.err"; then
		if LINE="$(collect "$NOW" "$CSV" "$JSON")"; then
			LAST_COLLECT="$LINE"
			echo "soak: +$((NOW - START_EPOCH))s $LINE" | tee -a "$OUT/progress.log"
		else
			TICK_FAILURES=$((TICK_FAILURES + 1))
			echo "soak: +$((NOW - START_EPOCH))s status check failed: $LINE" | tee -a "$TICKS" >&2
		fi
	else
		TICK_FAILURES=$((TICK_FAILURES + 1))
		echo "soak: +$((NOW - START_EPOCH))s status command failed: $(tr '\n' ' ' <"$OUT/status-latest.err")" | tee -a "$TICKS" >&2
	fi
done

ELAPSED=$(($(date +%s) - START_EPOCH))
if [ "$STOPPING" -eq 1 ]; then
	echo "soak: interrupted after ${ELAPSED}s; stopping the daemon"
fi
# Graceful shutdown: SIGTERM, wait, then read the database offline.
stop_serve

if ! "$BIN" status --offline --db "$DB" >"$OFFLINE" 2>"$OUT/offline/status.err"; then
	echo "soak: offline status failed; see $OUT/offline/status.err" >&2
	cat "$OUT/offline/status.err" >&2
	exit 1
fi

# The report enforces the gates and prints them.
set +e
python3 - "$CSV" "$OFFLINE" "$DURATION" "$WARMUP" "$INTERVAL" "$MAX_RSS_MB" "$MAX_IDLE_CPU" "$MAX_FLUSH_MS" "$ALLOW_GAPS" "$TICK_FAILURES" "$DEAD_EARLY" "$STOPPING" "$ELAPSED" "$MAX_INCIDENTS" <<'PY' | tee "$OUT/report.txt"
import csv, json, sys

(csv_path, offline_path, duration, warmup, interval, max_rss_mb, max_idle_cpu,
 max_flush_ms, allow_gaps, tick_failures, dead_early, stopping, elapsed,
 max_incidents) = sys.argv[1:]
duration, warmup, interval = int(duration), int(warmup), int(interval)
max_rss_mb, max_idle_cpu, max_flush_ms = float(max_rss_mb), float(max_idle_cpu), float(max_flush_ms)
allow_gaps, tick_failures, dead_early, stopping, elapsed = map(int, (allow_gaps, tick_failures, dead_early, stopping, elapsed))
max_incidents = int(max_incidents) if max_incidents != "" else None

violations = []
with open(csv_path) as f:
    rows = list(csv.DictReader(f))
if not rows:
    print("soak report: FAIL — no status samples were collected")
    sys.exit(1)

def col(name):
    return [float(r[name]) for r in rows]

epochs = col("epoch")
span = epochs[-1] - epochs[0]
max_rss = max(col("rss_mb"))
max_gor = max(col("goroutines"))
cpu = col("cpu_seconds")
max_flush = max(col("last_flush_ms"))
flush_errors = sum(col("flush_errors"))
rows_dropped = sum(col("rows_dropped"))
bus_dropped = sum(col("bus_dropped"))
watcher_restarts = max(col("watcher_restarts"))
samples = col("samples_total")
probe_ok = col("probes_ok")[-1]
probe_failed = col("probes_failed")[-1]
open_ticks = sum(int(float(r["coverage_open"])) for r in rows)

# Idle CPU: burn rate after warm-up, as a percentage of one core.
cpu_pct = 0.0
base = next((i for i, e in enumerate(epochs) if e >= epochs[0] + warmup), len(epochs) - 1)
if base < len(rows) - 1 and epochs[-1] > epochs[base]:
    cpu_pct = (cpu[-1] - cpu[base]) / (epochs[-1] - epochs[base]) * 100.0

# Hourly accounting: every clock hour touched by the run must have a status
# sample with coverage open and samples still being written.
hours = {}
for i, r in enumerate(rows):
    hour = int((epochs[i] - epochs[0]) // 3600)
    h = hours.setdefault(hour, {"open": False, "start": samples[i], "end": samples[i]})
    h["open"] = h["open"] or r["coverage_open"] == "1"
    h["end"] = max(h["end"], samples[i])
unaccounted = [h for h, v in sorted(hours.items()) if not v["open"] or v["end"] <= v["start"]]
hours_total = len(hours)
hours_ok = hours_total - len(unaccounted)

with open(offline_path) as f:
    off = json.load(f)
ocov = off.get("coverage") or {}
osource = off.get("source")
odown = not off.get("daemon_running", True)
oincidents = off.get("incidents") or {}
incident_total = int(oincidents.get("total", 0))
incident_open = int(oincidents.get("open", 0))

if osource != "db" or not odown:
    violations.append(f"offline status did not read the database cleanly (source={osource!r})")
if off.get("current_coverage") is not None or ocov.get("open"):
    violations.append("coverage interval was still open after SIGTERM")
if dead_early:
    violations.append("daemon exited before the soak finished")
if tick_failures:
    violations.append(f"{tick_failures} status poll(s) failed during the run")
if max_rss > max_rss_mb:
    violations.append(f"peak RSS {max_rss:.1f} MB exceeded {max_rss_mb:.0f} MB")
if cpu_pct > max_idle_cpu:
    violations.append(f"idle CPU {cpu_pct:.2f}% exceeded {max_idle_cpu:.2f}%")
if max_flush > max_flush_ms:
    violations.append(f"slowest database flush {max_flush:.0f} ms exceeded {max_flush_ms:.0f} ms")
if flush_errors:
    violations.append(f"{int(flush_errors)} database flush error(s)")
if rows_dropped:
    violations.append(f"{int(rows_dropped)} store row(s) dropped")
if bus_dropped:
    violations.append(f"{int(bus_dropped)} bus event(s) dropped")
if unaccounted:
    violations.append(f"{len(unaccounted)} hour(s) without coverage: {unaccounted}")
gaps = int(ocov.get("gaps", 0))
gap_s = float(ocov.get("gap_s", 0.0))
if (gaps or gap_s > 0) and not allow_gaps:
    violations.append(f"coverage has {gaps} gap(s) totalling {gap_s:.0f}s (pass --allow-gaps if suspend was expected)")
# Coverage must account for the whole observed run: watching time (plus any
# allowed gaps) must cover from the first status sample to the last one. The
# daemon starts before the first tick and stops after the last, so the ledger
# is normally a little longer than the observed span, never shorter.
accounted = float(ocov.get("watching_s", 0.0)) + gap_s
if not allow_gaps and accounted < span - 2.0:
    violations.append(f"coverage accounts for {accounted:.1f}s of {span:.1f}s observed between the first and last status samples")
if probe_ok == 0:
    violations.append("no successful probes were recorded")
if max_incidents is not None and incident_total > max_incidents:
    violations.append(f"{incident_total} incident(s) recorded (limit {max_incidents})")

print("soak report")
print(f"  samples collected     : {len(rows)} over {span:.0f}s (planned {duration}s, warmup {warmup}s)")
print(f"  peak RSS              : {max_rss:.1f} MB (limit {max_rss_mb:.0f})")
print(f"  goroutines            : peak {int(max_gor)}")
print(f"  idle CPU              : {cpu_pct:.2f}% of one core (limit {max_idle_cpu:.2f}%)")
print(f"  slowest DB flush      : {max_flush:.0f} ms (limit {max_flush_ms:.0f}), errors {int(flush_errors)}, dropped rows {int(rows_dropped)}")
print(f"  bus drops             : {int(bus_dropped)}, watcher restarts {int(watcher_restarts)}")
print(f"  probes (last sample)  : ok {int(probe_ok)}, failed {int(probe_failed)}")
print(f"  incidents (offline)   : {incident_total} recorded, {incident_open} still open")
print(f"  coverage (offline)    : watching {float(ocov.get('watching_s', 0)):.0f}s, gaps {gaps} ({gap_s:.0f}s), covered {float(ocov.get('covered_fraction', 0)) * 100:.2f}%")
print(f"  hours accounted for   : {hours_ok}/{hours_total}")
print(f"  status samples with open coverage: {open_ticks}/{len(rows)}")
if stopping:
    print("  note                  : run was interrupted; gates below still apply to what ran")
if violations:
    print("soak report: FAIL")
    for v in violations:
        print(f"  - {v}")
    sys.exit(1)
print("soak report: PASS")
PY
RC=${PIPESTATUS[0]}
set -e
exit "$RC"
