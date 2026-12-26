import type { AnomalyRow } from "../types/api";

interface AnomaliesPanelProps {
  anomalies: AnomalyRow[];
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

export function AnomaliesPanel({ anomalies }: AnomaliesPanelProps) {
  const highCount = anomalies.filter((item) => {
    const sev = item.severity.toUpperCase();
    return sev === "HIGH" || sev === "CRITICAL";
  }).length;

  const peakScore = anomalies.reduce((max, item) => Math.max(max, item.score), 0);
  const distinctServices = new Set(anomalies.map((item) => item.service)).size;

  return (
    <div className="space-y-4">
      <div className="grid divide-y divide-[#202024] rounded-md border border-[#202024] bg-[#111114] sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="p-4">
          <div className="text-xs text-[#71717a]">Detected anomalies</div>
          <div className="mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums text-[#f4f4f5]">
            {anomalies.length}
          </div>
          <div className="mt-2 text-[11px] text-[#71717a]">
            Across {distinctServices} service{distinctServices === 1 ? "" : "s"}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#71717a]">High / critical</div>
          <div
            className={`mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums ${
              highCount > 0 ? "text-[#e5484d]" : "text-[#f4f4f5]"
            }`}
          >
            {highCount}
          </div>
          <div className="mt-2 text-[11px] text-[#71717a]">Latency spikes &amp; drifts</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#71717a]">Peak deviation score</div>
          <div className="mt-2 font-mono text-[26px] font-medium tracking-tight tabular-nums text-[#f4f4f5]">
            {peakScore > 0 ? peakScore.toFixed(1) : "0.0"}
          </div>
          <div className="mt-2 text-[11px] text-[#71717a]">Welford z-score / heuristic</div>
        </div>
      </div>

      {anomalies.length === 0 ? (
        <div className="rounded-md border border-[#202024] bg-[#111114] p-12 text-center text-xs text-[#52525b]">
          No behavioral or latency anomalies detected in the active window.
        </div>
      ) : (
        <div className="divide-y divide-[#1c1c20] overflow-hidden rounded-md border border-[#202024] bg-[#111114]">
          {anomalies.map((item, idx) => {
            const barWidth = Math.min(100, Math.max(6, (item.score / 10) * 100));
            return (
              <div
                key={`${item.ts_ms}-${item.service}-${item.anomaly_kind}-${idx}`}
                className="p-4 transition hover:bg-white/[0.015]"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5 font-mono text-xs">
                    <span
                      className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${severityText(item.severity)}`}
                    >
                      <span className={`h-1.5 w-1.5 rounded-full ${severityDot(item.severity)}`} />
                      {item.severity}
                    </span>
                    <span className="rounded bg-[#1b1b1f] px-1.5 py-0.5 text-[11px] text-[#d4d4d8]">
                      {item.anomaly_kind}
                    </span>
                    <span className="font-medium text-[#f4f4f5]">{item.service}</span>
                    {item.path !== null && (
                      <span title={item.path} className="max-w-xs truncate text-[11px] text-[#71717a]">
                        {item.path}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums">
                    <div className="flex items-center gap-2">
                      <span className="text-[#52525b]">score</span>
                      <div className="h-1 w-14 overflow-hidden rounded-full bg-[#222226]">
                        <div
                          className={`h-full ${
                            item.score >= 6 ? "bg-[#e5484d]" : "bg-[#a1a1aa]"
                          }`}
                          style={{ width: `${barWidth}%` }}
                        />
                      </div>
                      <span className="text-[#e4e4e7]">{item.score.toFixed(1)}</span>
                    </div>
                    <span className="text-[#52525b]">{new Date(item.ts_ms).toLocaleString()}</span>
                  </div>
                </div>

                <p className="mt-2 text-xs text-[#d4d4d8]">{item.reason}</p>
                <pre className="mt-2 overflow-x-auto rounded border border-[#1e1e22] bg-[#09090b] px-3 py-2 font-mono text-[11px] text-[#a1a1aa]">
                  {item.sample_message}
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
