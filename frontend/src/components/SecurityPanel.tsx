import type { SecretLeakRow, SecurityEventRow } from "../types/api";

interface SecurityPanelProps {
  security: SecurityEventRow[];
  leaks: SecretLeakRow[];
}

function severityDot(severity: string): string {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "bg-[#e5484d]";
    case "MEDIUM":
      return "bg-[#e5a00d]";
    default:
      return "bg-[#71717a]";
  }
}

function severityText(severity: string): string {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "text-[#e5484d]";
    case "MEDIUM":
      return "text-[#e5a00d]";
    default:
      return "text-[#a1a1aa]";
  }
}

export function SecurityPanel({ security, leaks }: SecurityPanelProps) {
  const totalSecHits = security.reduce((acc, s) => acc + s.occurrences, 0);
  const totalLeakHits = leaks.reduce((acc, l) => acc + l.occurrences, 0);
  const distinctIps = new Set(
    security.map((s) => s.ip_hash).filter((ip) => ip.length > 0 && ip !== "unknown")
  ).size;

  return (
    <div className="space-y-4">
      <div className="grid divide-y divide-[#202024] rounded-md border border-[#202024] bg-[#111114] sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-[#71717a]">Secret leaks caught</div>
          <div
            className={`mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums ${
              totalLeakHits > 0 ? "text-[#e5484d]" : "text-[#f4f4f5]"
            }`}
          >
            {totalLeakHits.toLocaleString()}
          </div>
          <div className="mt-2 text-[11px] text-[#71717a]">Redacted before SQLite write</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#71717a]">Security detections</div>
          <div
            className={`mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums ${
              totalSecHits > 0 ? "text-[#e5a00d]" : "text-[#f4f4f5]"
            }`}
          >
            {totalSecHits.toLocaleString()}
          </div>
          <div className="mt-2 text-[11px] tabular-nums text-[#71717a]">
            {security.length} grouped signature{security.length === 1 ? "" : "s"}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#71717a]">Distinct source hashes</div>
          <div className="mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums text-[#f4f4f5]">
            {distinctIps}
          </div>
          <div className="mt-2 text-[11px] text-[#71717a]">Daily salted SHA-256 IP hashes</div>
        </div>
      </div>

      <section className="overflow-hidden rounded-md border border-[#202024] bg-[#111114]">
        <div className="flex items-center justify-between border-b border-[#1c1c20] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full bg-[#e5484d]" />
            <h2 className="text-[13px] font-medium text-[#f4f4f5]">Secret leak radar</h2>
          </div>
          <span className="font-mono text-[11px] tabular-nums text-[#71717a]">
            {leaks.length} finding{leaks.length === 1 ? "" : "s"}
          </span>
        </div>

        {leaks.length === 0 ? (
          <p className="p-8 text-center text-xs text-[#52525b]">
            No credential leaks detected in ingested logs.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1c1c20] bg-[#0c0c0e] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
                <tr>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Kind</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Service</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Path</th>
                  <th className="px-4 py-2.5 font-medium">Redacted sample</th>
                  <th className="whitespace-nowrap px-4 py-2.5 text-right font-medium">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
                {leaks.map((leak, idx) => (
                  <tr
                    key={`${leak.service}-${leak.secret_kind}-${leak.path}-${idx}`}
                    className="transition hover:bg-white/[0.02]"
                  >
                    <td className="whitespace-nowrap px-4 py-2.5 font-medium text-[#e5484d]">
                      {leak.secret_kind}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-[#f4f4f5]">
                      {leak.service}
                    </td>
                    <td
                      title={leak.path}
                      className="max-w-[200px] truncate whitespace-nowrap px-4 py-2.5 text-[#a1a1aa]"
                    >
                      {leak.path.length > 0 ? leak.path : "—"}
                    </td>
                    <td
                      title={leak.redacted_sample}
                      className="max-w-md truncate px-4 py-2.5 text-[#d4d4d8]"
                    >
                      {leak.redacted_sample}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-right text-[#f4f4f5]">
                      {leak.occurrences}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="overflow-hidden rounded-md border border-[#202024] bg-[#111114]">
        <div className="flex items-center justify-between border-b border-[#1c1c20] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full bg-[#e5a00d]" />
            <h2 className="text-[13px] font-medium text-[#f4f4f5]">Security detections</h2>
          </div>
          <span className="font-mono text-[11px] tabular-nums text-[#71717a]">
            {security.length} grouped
          </span>
        </div>

        {security.length === 0 ? (
          <p className="p-8 text-center text-xs text-[#52525b]">No security events detected.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1c1c20] bg-[#0c0c0e] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
                <tr>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Severity</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Signature</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Service</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">IP hash</th>
                  <th className="whitespace-nowrap px-4 py-2.5 font-medium">Path</th>
                  <th className="px-4 py-2.5 font-medium">Sample</th>
                  <th className="whitespace-nowrap px-4 py-2.5 text-right font-medium">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
                {security.map((item, idx) => (
                  <tr
                    key={`${item.ip_hash}-${item.attack_type}-${item.first_seen_ms}-${idx}`}
                    className="transition hover:bg-white/[0.02]"
                  >
                    <td className="whitespace-nowrap px-4 py-2.5">
                      <span className={`inline-flex items-center gap-1.5 font-medium ${severityText(item.severity)}`}>
                        <span className={`h-1.5 w-1.5 rounded-full ${severityDot(item.severity)}`} />
                        {item.severity}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-[#f4f4f5]">
                      {item.attack_type}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-[#d4d4d8]">{item.service}</td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-[#71717a]">{item.ip_hash}</td>
                    <td
                      title={item.path ?? "—"}
                      className="max-w-[200px] truncate whitespace-nowrap px-4 py-2.5 text-[#a1a1aa]"
                    >
                      {item.path ?? "—"}
                    </td>
                    <td
                      title={item.sample_message}
                      className="max-w-[260px] truncate whitespace-nowrap px-4 py-2.5 text-[#71717a]"
                    >
                      {item.sample_message}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-right text-[#f4f4f5]">
                      {item.occurrences}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
