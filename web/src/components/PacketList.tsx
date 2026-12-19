import { useState } from "react";
// PacketList is the table of summarized packets of an incident replay.

import { fmtClock, protoName, type PacketSummary } from "../api";

function endpoint(ip: string | undefined, port: number | undefined): string {
  if (!ip) return "—";
  return port ? `${ip}:${port}` : ip;
}

function describe(p: PacketSummary): string {
  const f = p.frame;
  if (!f) return p.note || "unparsed frame";
  const bits: string[] = [];
  if (f.DNSNames && f.DNSNames.length > 0) bits.push(`DNS ${f.DNSNames.join(", ")}`);
  if (f.ARP) bits.push("ARP");
  if (p.note) bits.push(p.note);
  if (!bits.length && f.TCPFlags) bits.push(`flags 0x${f.TCPFlags.toString(16)}`);
  return bits.join(" · ") || "—";
}

export default function PacketList({
  packets,
  truncated,
  selected,
}: {
  selected: number;
  packets: PacketSummary[];
  truncated?: boolean;
}) {
  const nearest = packets.reduce(
    (best, p, i) =>
      Math.abs(Date.parse(p.at) - selected) < Math.abs(Date.parse(packets[best].at) - selected) ? i : best,
    0,
  );
  const [page, setPage] = useState(Math.floor(nearest / 100));
  if (packets.length === 0) {
    return <div className="empty">No matching packets in this window.</div>;
  }
  return (
    <>
      {truncated && (
        <div className="notice">
          The packet list was truncated at the API limit; export the bundle for the full capture.
        </div>
      )}
      {packets.length > 100 && (
        <div className="row">
          <button className="btn" disabled={!page} onClick={() => setPage(page - 1)}>
            Previous
          </button>
          Page {page + 1} / {Math.ceil(packets.length / 100)}
          <button className="btn" disabled={(page + 1) * 100 >= packets.length} onClick={() => setPage(page + 1)}>
            Next
          </button>
        </div>
      )}
      <div className="table-wrap" tabIndex={0}>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Length</th>
              <th>Proto</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {packets.slice(page * 100, page * 100 + 100).map((p, i) => {
              const f = p.frame;
              return (
                <tr key={i} aria-current={page * 100 + i === nearest ? "time" : undefined}>
                  <td className="mono">
                    {fmtClock(p.at)} · {String(new Date(p.at).getMilliseconds()).padStart(3, "0")} ms
                  </td>
                  <td className="mono">
                    {p.length} B{p.kept < p.length ? ` (kept ${p.kept})` : ""}
                  </td>
                  <td className="mono">{protoName(f)}</td>
                  <td className="mono">{endpoint(f?.SrcIP, f?.SrcPort)}</td>
                  <td className="mono">{endpoint(f?.DstIP, f?.DstPort)}</td>
                  <td>{describe(p)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
