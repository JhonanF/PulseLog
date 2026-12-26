import { useState } from "react";
import { ArrowUpRight, Check, Copy } from "lucide-react";

import type {
  BugIncidentRow,
  DailyDigest,
  MetricsOverview,
  SecretLeakRow,
  SecurityEventRow
} from "../types/api";

interface OverviewPanelProps {
  overview: MetricsOverview | null;
  digest: DailyDigest | null;
  bugs: BugIncidentRow[];
  security: SecurityEventRow[];
  leaks: SecretLeakRow[];
  loading: boolean;
  onNavigate: (tab: "bugs" | "security" | "explorer") => void;
}

export function OverviewPanel({
  overview,
  digest,
  bugs,
  security,
  leaks,
  loading,
  onNavigate
}: OverviewPanelProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [copiedDigest, setCopiedDigest] = useState(false);

  if (loading && overview === null) {
    return (
      <div className="rounded-md border border-[#202024] bg-[#111114] p-12 text-center text-xs text-[#71717a]">
        Loading telemetry...
      </div>
    );
  }

  if (overview === null) {
    return (
      <div className="rounded-md border border-[#202024] bg-[#111114] p-12 text-center text-xs text-[#71717a]">
        No telemetry recorded in this window.
      </div>
    );
  }

  const noiseRatio =
    overview.total_events > 0 ? (overview.noise_events / overview.total_events) * 100 : 0;
  const storedCount = Math.max(0, overview.total_events - overview.noise_events);

  const buckets = overview.buckets;
  const maxStored = Math.max(
    1,
    ...buckets.map((b) => Math.max(0, b.total_events - b.noise_events))
  );
  const maxLatency = Math.max(50, ...buckets.map((b) => b.avg_latency_ms));
  const hoveredBucket = hoveredIdx !== null ? (buckets[hoveredIdx] ?? null) : null;

  async function handleCopyDigest() {
    if (digest === null) {
      return;
    }
    const text =
      digest.top_bug !== null
        ? `${digest.summary_text}\nTop bug: ${digest.top_bug}`
        : digest.summary_text;
    await navigator.clipboard.writeText(text);
    setCopiedDigest(true);
    setTimeout(() => setCopiedDigest(false), 1800);
  }

  const activeBugs = bugs.slice(0, 5);
  const topSecurity = security.slice(0, 4);

  const plotLeft = 42;
  const plotRight = 782;
  const plotWidth = plotRight - plotLeft;
  const plotTop = 20;
  const plotBottom = 186;
  const plotHeight = plotBottom - plotTop;

  return (
    <div className="space-y-4">
      <div className="grid divide-y divide-[#202024] rounded-md border border-[#202024] bg-[#111114] sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
        <div className="p-4 sm:border-b sm:border-[#202024] lg:border-b-0">
          <div className="text-xs text-[#71717a]">Ingested volume</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-[26px] font-medium tracking-tight tabular-nums text-[#f4f4f5]">
              {overview.total_events.toLocaleString()}
            </span>
            <span className="font-mono text-[11px] tabular-nums text-[#71717a]">
              {storedCount.toLocaleString()} indexed
            </span>
          </div>
          <div className="mt-2.5 text-[11px] tabular-nums text-[#71717a]">
            Noise filtered{" "}
            <span className="font-mono text-[#a1a1aa]">
              {noiseRatio.toFixed(1)}% ({overview.noise_events.toLocaleString()})
            </span>
          </div>
        </div>

        <div className="p-4 sm:border-b sm:border-[#202024] sm:border-l lg:border-b-0 lg:border-l-0">
          <div className="flex items-center justify-between text-xs text-[#71717a]">
            <span>Error rate</span>
            {overview.open_bugs > 0 && (
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums text-[#e5484d]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#e5484d]" />
                {overview.open_bugs} open
              </span>
            )}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`font-mono text-[26px] font-medium tracking-tight tabular-nums ${
                overview.error_rate_pct > 0 ? "text-[#e5484d]" : "text-[#f4f4f5]"
              }`}
            >
              {overview.error_rate_pct.toFixed(2)}%
            </span>
          </div>
          <div className="mt-2.5 text-[11px] tabular-nums text-[#71717a]">
            Error events{" "}
            <span className="font-mono text-[#a1a1aa]">
              {overview.error_events.toLocaleString()}
            </span>
          </div>
        </div>

        <div className="p-4">
          <div className="flex items-center justify-between text-xs text-[#71717a]">
            <span>Security events</span>
            {overview.secret_leaks > 0 && (
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums text-[#e5484d]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#e5484d]" />
                {overview.secret_leaks} leak{overview.secret_leaks === 1 ? "" : "s"}
              </span>
            )}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`font-mono text-[26px] font-medium tracking-tight tabular-nums ${
                overview.security_events > 0 ? "text-[#e5a00d]" : "text-[#f4f4f5]"
              }`}
            >
              {overview.security_events.toLocaleString()}
            </span>
          </div>
          <div className="mt-2.5 text-[11px] tabular-nums text-[#71717a]">
            Anomalies{" "}
            <span className="font-mono text-[#a1a1aa]">
              {overview.anomaly_events.toLocaleString()}
            </span>
          </div>
        </div>

        <div className="p-4 sm:border-l sm:border-[#202024] lg:border-l-0">
          <div className="flex items-center justify-between text-xs text-[#71717a]">
            <span>Latency p95</span>
            <span className="font-mono text-[11px] text-[#52525b]">approx</span>
          </div>
          <div className="mt-2 flex items-baseline gap-1">
            <span className="font-mono text-[26px] font-medium tracking-tight tabular-nums text-[#f4f4f5]">
              {overview.approx_p95_ms.toFixed(0)}
            </span>
            <span className="font-mono text-xs text-[#71717a]">ms</span>
          </div>
          <div className="mt-2.5 flex items-center gap-3 font-mono text-[11px] tabular-nums text-[#71717a]">
            <span>
              p50 <span className="text-[#a1a1aa]">{overview.approx_p50_ms.toFixed(0)}</span>
            </span>
            <span>
              p95 <span className="text-[#a1a1aa]">{overview.approx_p95_ms.toFixed(0)}</span>
            </span>
            <span>
              p99 <span className="text-[#a1a1aa]">{overview.approx_p99_ms.toFixed(0)}</span>
            </span>
          </div>
        </div>
      </div>

      <section className="rounded-md border border-[#202024] bg-[#111114]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1c1c20] px-4 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-[13px] font-medium text-[#f4f4f5]">Throughput &amp; latency</h2>
            {hoveredBucket !== null ? (
              <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-[#71717a]">
                <span className="text-[#e4e4e7]">
                  {new Date(hoveredBucket.bucket_ms).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit"
                  })}
                </span>
                <span>
                  total <span className="text-[#f4f4f5]">{hoveredBucket.total_events}</span>
                </span>
                <span>
                  err <span className="text-[#e5484d]">{hoveredBucket.error_events}</span>
                </span>
                <span>
                  sec <span className="text-[#e5a00d]">{hoveredBucket.security_events}</span>
                </span>
                <span>
                  anom <span className="text-[#a1a1aa]">{hoveredBucket.anomaly_events}</span>
                </span>
                <span>
                  avg{" "}
                  <span className="text-[#e4e4e7]">
                    {hoveredBucket.avg_latency_ms.toFixed(1)}ms
                  </span>
                </span>
              </div>
            ) : (
              <span className="font-mono text-[11px] text-[#52525b]">
                1m buckets · hover to inspect
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3.5 text-[11px] text-[#71717a]">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-[1px] bg-[#3f3f46]" /> Traffic
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-[1px] bg-[#71717a]" /> Anomaly
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-[1px] bg-[#e5a00d]" /> Security
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-[1px] bg-[#e5484d]" /> Error
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-[1.5px] w-3 bg-[#e4e4e7]" /> Avg ms
            </span>
          </div>
        </div>

        <div className="p-4">
          {buckets.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-xs text-[#52525b]">
              No minute buckets recorded in this window.
            </div>
          ) : (
            <div className="w-full overflow-x-auto">
              <svg
                viewBox="0 0 840 216"
                className="h-52 w-full min-w-[560px]"
                onMouseLeave={() => setHoveredIdx(null)}
              >
                <defs>
                  <linearGradient id="latencyArea" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#e4e4e7" stopOpacity="0.10" />
                    <stop offset="100%" stopColor="#e4e4e7" stopOpacity="0.0" />
                  </linearGradient>
                </defs>

                {[0, 0.25, 0.5, 0.75, 1].map((tick) => {
                  const y = plotBottom - tick * plotHeight;
                  return (
                    <g key={tick}>
                      <line
                        x1={plotLeft}
                        x2={plotRight}
                        y1={y}
                        y2={y}
                        stroke={tick === 0 ? "#27272a" : "#1c1c20"}
                        strokeWidth="1"
                      />
                      <text
                        x={plotLeft - 8}
                        y={y + 3}
                        textAnchor="end"
                        fill="#71717a"
                        fontSize="10"
                        fontFamily="var(--font-mono)"
                      >
                        {Math.round(tick * maxStored)}
                      </text>
                      <text
                        x={plotRight + 8}
                        y={y + 3}
                        textAnchor="start"
                        fill="#71717a"
                        fontSize="10"
                        fontFamily="var(--font-mono)"
                      >
                        {Math.round(tick * maxLatency)}ms
                      </text>
                    </g>
                  );
                })}

                {buckets.length > 1 && (() => {
                  const step = plotWidth / buckets.length;
                  const pts = buckets.map((bucket, idx) => {
                    const cx = plotLeft + idx * step + step / 2;
                    const cy = plotBottom - (bucket.avg_latency_ms / maxLatency) * plotHeight;
                    return { cx, cy };
                  });
                  const first = pts[0];
                  const last = pts[pts.length - 1];
                  if (first === undefined || last === undefined) {
                    return null;
                  }
                  const linePath = pts
                    .map((p, i) => `${i === 0 ? "M" : "L"}${p.cx.toFixed(1)},${p.cy.toFixed(1)}`)
                    .join(" ");
                  const areaPath = `${linePath} L${last.cx.toFixed(1)},${plotBottom} L${first.cx.toFixed(1)},${plotBottom} Z`;
                  return <path d={areaPath} fill="url(#latencyArea)" />;
                })()}

                {buckets.map((bucket, idx) => {
                  const step = plotWidth / Math.max(buckets.length, 1);
                  const barWidth = Math.max(6, Math.min(22, step * 0.36));
                  const slotX = plotLeft + idx * step;
                  const cx = slotX + step / 2;
                  const x = cx - barWidth / 2;

                  const traffic = Math.max(
                    0,
                    bucket.total_events -
                      bucket.noise_events -
                      bucket.error_events -
                      bucket.security_events -
                      bucket.anomaly_events
                  );

                  const scale = plotHeight / maxStored;
                  const hTraffic = traffic * scale;
                  const hAnomaly = bucket.anomaly_events * scale;
                  const hSecurity = bucket.security_events * scale;
                  const hError = bucket.error_events * scale;

                  const yTraffic = plotBottom - hTraffic;
                  const yAnomaly = yTraffic - hAnomaly;
                  const ySecurity = yAnomaly - hSecurity;
                  const yError = ySecurity - hError;
                  const label = new Date(bucket.bucket_ms).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit"
                  });

                  return (
                    <g
                      key={bucket.bucket_ms}
                      onMouseEnter={() => setHoveredIdx(idx)}
                      className="cursor-crosshair"
                    >
                      <rect
                        x={slotX}
                        y={plotTop}
                        width={step}
                        height={plotHeight}
                        fill="transparent"
                      />
                      {hoveredIdx === idx && (
                        <line
                          x1={cx}
                          x2={cx}
                          y1={plotTop}
                          y2={plotBottom}
                          stroke="#3f3f46"
                          strokeDasharray="2 2"
                        />
                      )}
                      {hTraffic > 0 && (
                        <rect
                          x={x}
                          y={yTraffic}
                          width={barWidth}
                          height={hTraffic}
                          fill={hoveredIdx === idx ? "#52525b" : "#3f3f46"}
                          rx="1"
                        />
                      )}
                      {hAnomaly > 0 && (
                        <rect
                          x={x}
                          y={yAnomaly}
                          width={barWidth}
                          height={hAnomaly}
                          fill="#71717a"
                          rx="1"
                        />
                      )}
                      {hSecurity > 0 && (
                        <rect
                          x={x}
                          y={ySecurity}
                          width={barWidth}
                          height={hSecurity}
                          fill="#e5a00d"
                          rx="1"
                        />
                      )}
                      {hError > 0 && (
                        <rect
                          x={x}
                          y={yError}
                          width={barWidth}
                          height={hError}
                          fill="#e5484d"
                          rx="1"
                        />
                      )}
                      {(idx % Math.max(1, Math.ceil(buckets.length / 8)) === 0 ||
                        idx === buckets.length - 1) && (
                        <text
                          x={cx}
                          y="204"
                          textAnchor="middle"
                          fill="#71717a"
                          fontSize="10"
                          fontFamily="var(--font-mono)"
                        >
                          {label}
                        </text>
                      )}
                    </g>
                  );
                })}

                {buckets.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="#e4e4e7"
                    strokeWidth="1.4"
                    points={buckets
                      .map((bucket, idx) => {
                        const step = plotWidth / Math.max(buckets.length, 1);
                        const cx = plotLeft + idx * step + step / 2;
                        const cy = plotBottom - (bucket.avg_latency_ms / maxLatency) * plotHeight;
                        return `${cx.toFixed(1)},${cy.toFixed(1)}`;
                      })
                      .join(" ")}
                  />
                )}

                {buckets.map((bucket, idx) => {
                  if (hoveredIdx !== idx) {
                    return null;
                  }
                  const step = plotWidth / Math.max(buckets.length, 1);
                  const cx = plotLeft + idx * step + step / 2;
                  const cy = plotBottom - (bucket.avg_latency_ms / maxLatency) * plotHeight;
                  return (
                    <circle
                      key={`pt-${bucket.bucket_ms}`}
                      cx={cx}
                      cy={cy}
                      r={3.2}
                      fill="#f4f4f5"
                      stroke="#09090b"
                      strokeWidth="1.5"
                    />
                  );
                })}
              </svg>
            </div>
          )}
        </div>
      </section>

      {digest !== null && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#202024] bg-[#111114] px-4 py-2.5">
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <span className="shrink-0 font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
              24h digest
            </span>
            <span className="h-3 w-px bg-[#27272a]" />
            <p className="truncate font-mono text-xs text-[#d4d4d8]">{digest.summary_text}</p>
          </div>
          <button
            type="button"
            onClick={() => void handleCopyDigest()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[11px] font-medium text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white"
          >
            {copiedDigest ? (
              <>
                <Check className="h-3 w-3 text-[#30a46c]" /> Copied
              </>
            ) : (
              <>
                <Copy className="h-3 w-3 text-[#71717a]" /> Copy
              </>
            )}
          </button>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-md border border-[#202024] bg-[#111114]">
          <div className="flex items-center justify-between border-b border-[#1c1c20] px-4 py-2.5">
            <h3 className="text-[13px] font-medium text-[#f4f4f5]">Active bug incidents</h3>
            <button
              type="button"
              onClick={() => onNavigate("bugs")}
              className="inline-flex items-center gap-1 text-xs text-[#a1a1aa] transition hover:text-white"
            >
              View all <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
          {activeBugs.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-[#52525b]">No active bugs.</p>
          ) : (
            <div className="divide-y divide-[#1c1c20]">
              {activeBugs.map((bug) => (
                <div
                  key={bug.fingerprint}
                  className="flex items-center justify-between gap-4 px-4 py-2.5 transition hover:bg-white/[0.02]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#e5484d]" />
                      <span className="font-mono text-xs font-medium text-[#f4f4f5]">
                        {bug.service}
                      </span>
                      {bug.first_deploy_version !== null && (
                        <span className="rounded bg-[#1b1b1f] px-1.5 py-0.5 font-mono text-[10px] text-[#a1a1aa]">
                          {bug.first_deploy_version}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 truncate pl-3.5 font-mono text-[11px] text-[#71717a]">
                      {bug.sample_message}
                    </p>
                  </div>
                  <span className="shrink-0 font-mono text-xs tabular-nums text-[#e5484d]">
                    {bug.occurrences}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-md border border-[#202024] bg-[#111114]">
          <div className="flex items-center justify-between border-b border-[#1c1c20] px-4 py-2.5">
            <h3 className="text-[13px] font-medium text-[#f4f4f5]">Security &amp; leaks</h3>
            <button
              type="button"
              onClick={() => onNavigate("security")}
              className="inline-flex items-center gap-1 text-xs text-[#a1a1aa] transition hover:text-white"
            >
              Inspect <ArrowUpRight className="h-3 w-3" />
            </button>
          </div>
          {leaks.length === 0 && topSecurity.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-[#52525b]">
              No security findings or secret leaks.
            </p>
          ) : (
            <div className="divide-y divide-[#1c1c20]">
              {leaks.slice(0, 2).map((leak, idx) => (
                <div
                  key={`lk-${leak.service}-${leak.secret_kind}-${idx}`}
                  className="flex items-center justify-between gap-4 px-4 py-2.5 transition hover:bg-white/[0.02]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#e5484d]" />
                    <span className="shrink-0 font-mono text-[11px] font-medium text-[#e5484d]">
                      {leak.secret_kind}
                    </span>
                    <span className="truncate font-mono text-[11px] text-[#a1a1aa]">
                      {leak.service} {leak.path}
                    </span>
                  </div>
                  <span className="shrink-0 font-mono text-xs tabular-nums text-[#a1a1aa]">
                    {leak.occurrences}
                  </span>
                </div>
              ))}
              {topSecurity.slice(0, 3).map((sec, idx) => (
                <div
                  key={`sc-${sec.ip_hash}-${sec.attack_type}-${idx}`}
                  className="flex items-center justify-between gap-4 px-4 py-2.5 transition hover:bg-white/[0.02]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#e5a00d]" />
                    <span className="shrink-0 font-mono text-[11px] font-medium text-[#e4e4e7]">
                      {sec.attack_type}
                    </span>
                    <span className="truncate font-mono text-[11px] text-[#71717a]">
                      {sec.service} · {sec.path ?? sec.sample_message}
                    </span>
                  </div>
                  <span className="shrink-0 font-mono text-xs tabular-nums text-[#a1a1aa]">
                    {sec.occurrences}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
