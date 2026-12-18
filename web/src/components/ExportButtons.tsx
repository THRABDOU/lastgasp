// ExportButtons download the incident bundle, optionally redacted.

import { bundleURL } from "../api";

export default function ExportButtons({ incidentID }: { incidentID: string }) {
  return (
    <div className="row">
      <a className="btn primary" href={bundleURL(incidentID, false)} download>
        Download bundle (.gasp)
      </a>
      <a className="btn" href={bundleURL(incidentID, true)} download title="Addresses, names, Wi-Fi names and DNS queries are replaced by consistent pseudonyms.">
        Redacted bundle
      </a>
    </div>
  );
}
