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

export default function PacketList({ packets, truncated }: { packets: PacketSummary[]; truncated?: boolean }) {
  if (packets.length === 0) {
    return <div className="empty">No packets were captured for this incident, or none fall inside the selected window.</div>;
  }
  return (
    <>
      {truncated && <div className="notice">The packet list was truncated at the API limit; export the bundle for the full capture.</div>}
      <div className="table-wrap">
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
            {packets.map((p, i) => {
              const f = p.frame;
              return (
                <tr key={i}>
                  <td className="mono">{fmtClock(p.at)}</td>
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
