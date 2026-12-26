import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  Check,
  Copy,
  Download,
  Pause,
  Play,
  Radio,
  Search,
  Trash2,
  X
} from "lucide-react";

import { PulseApiClient, streamLiveLogs } from "../services/api";
import type { ExportFormat, LiveLogEvent, LogRow } from "../types/api";

interface ExplorerPanelProps {
  client: PulseApiClient;
  apiKey: string;
}

const MAX_LIVE_ITEMS = 300;
const QUICK_CHIPS = [
  "lane:BUGS",
  "lane:SECURITY",
  "lane:ANOMALIES",
  "status:5xx",
  "latency:>500"
];
const LIVE_LANES = ["", "BUGS", "SECURITY", "ANOMALIES", "TRAFFIC"] as const;

function laneDot(lane: string): string {
  switch (lane) {
    case "BUGS":
      return "bg-[#e5484d]";
    case "SECURITY":
      return "bg-[#e5a00d]";
    case "ANOMALIES":
      return "bg-[#a1a1aa]";
    default:
      return "bg-[#52525b]";
  }
}

function levelColor(level: string): string {
  switch (level.toUpperCase()) {
    case "FATAL":
    case "ERROR":
      return "text-[#e5484d]";
    case "WARN":
      return "text-[#e5a00d]";
    default:
      return "text-[#a1a1aa]";
  }
}

function statusColor(code: number | null): string {
  if (code === null) {
    return "text-[#52525b]";
  }
  if (code >= 500) {
    return "text-[#e5484d]";
  }
  if (code >= 400) {
    return "text-[#e5a00d]";
  }
  return "text-[#a1a1aa]";
}

function formatMetadata(raw: string | null): string | null {
  if (raw === null || raw.trim().length === 0) {
    return null;
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function ExplorerPanel({ client, apiKey }: ExplorerPanelProps) {
  const [query, setQuery] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");
  const [logs, setLogs] = useState<LogRow[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dedupExport, setDedupExport] = useState(true);
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [selectedLog, setSelectedLog] = useState<LogRow | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  const [liveEnabled, setLiveEnabled] = useState(false);
  const [livePaused, setLivePaused] = useState(false);
  const [liveService, setLiveService] = useState("");
  const [liveLane, setLiveLane] = useState("");
  const [liveEvents, setLiveEvents] = useState<LiveLogEvent[]>([]);
  const [liveLagged, setLiveLagged] = useState(0);
  const [liveError, setLiveError] = useState<string | null>(null);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const pausedRef = useRef(livePaused);
  pausedRef.current = livePaused;

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      const target = e.target as HTMLElement | null;
      if (
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      searchInputRef.current?.focus();
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const fetchPage = useCallback(
    async (qValue: string, cursor?: string, append = false) => {
      setLoading(true);
      setError(null);
      try {
        const res = await client.queryLogs({
          q: qValue,
          cursor,
          limit: 50
        });
        setLogs((prev) => (append ? [...prev, ...res.items] : res.items));
        setNextCursor(res.next_cursor);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to query logs.");
      } finally {
        setLoading(false);
      }
    },
    [client]
  );

  useEffect(() => {
    void fetchPage(appliedQuery);
  }, [appliedQuery, fetchPage]);

  useEffect(() => {
    if (!liveEnabled) {
      return;
    }
    const controller = new AbortController();
    setLiveError(null);
    setLiveLagged(0);

    void streamLiveLogs(
      apiKey,
      {
        service: liveService.trim() || undefined,
        lane: liveLane || undefined
      },
      {
        onLog: (evt) => {
          if (pausedRef.current) {
            return;
          }
          setLiveEvents((prev) => [evt, ...prev].slice(0, MAX_LIVE_ITEMS));
        },
        onLagged: (skipped) => setLiveLagged((prev) => prev + skipped),
        onError: (err) => setLiveError(err.message)
      },
      controller.signal
    );

    return () => {
      controller.abort();
    };
  }, [apiKey, liveEnabled, liveLane, liveService]);

  function handleSearchSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setAppliedQuery(query);
  }

  function applyChip(chip: string) {
    setQuery(chip);
    setAppliedQuery(chip);
  }

  async function handleExport(format: ExportFormat) {
    setExporting(format);
    setError(null);
    try {
      await client.downloadExport(format, dedupExport, appliedQuery);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed.");
    } finally {
      setExporting(null);
    }
  }

  async function handleCopyJson(row: LogRow) {
    const payload = {
      ...row,
      metadata:
        row.metadata_json !== null
          ? (() => {
              try {
                return JSON.parse(row.metadata_json) as unknown;
              } catch {
                return row.metadata_json;
              }
            })()
          : null
    };
    await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 1800);
  }

  const prettyMeta = selectedLog ? formatMetadata(selectedLog.metadata_json) : null;

  return (
    <div className="space-y-4">
      <div className="rounded-md border border-[#202024] bg-[#111114] p-3.5">
        <form onSubmit={(e) => void handleSearchSubmit(e)} className="flex flex-wrap gap-2">
          <div className="relative min-w-[260px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#52525b]" />
            <input
              ref={searchInputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder='service:checkout-api status:5xx meta.provider:stripe "timeout"'
              className="w-full rounded border border-[#27272a] bg-[#09090b] py-1.5 pl-8 pr-9 font-mono text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
            />
            <kbd className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-[#27272a] bg-[#141417] px-1.5 py-0.5 font-mono text-[10px] text-[#71717a]">
              /
            </kbd>
          </div>
          <button
            type="submit"
            className="rounded bg-[#f4f4f5] px-3.5 py-1.5 text-xs font-medium text-[#09090b] transition hover:bg-white"
          >
            Run query
          </button>
          <button
            type="button"
            onClick={() => {
              setLiveEnabled((v) => !v);
              setLivePaused(false);
            }}
            className={`inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium transition ${
              liveEnabled
                ? "border-[#30a46c]/50 bg-[#30a46c]/10 text-[#66d9a3]"
                : "border-[#27272a] bg-[#09090b] text-[#d4d4d8] hover:border-[#3f3f46] hover:text-white"
            }`}
          >
            <Radio className={`h-3.5 w-3.5 ${liveEnabled ? "animate-pulse" : ""}`} />
            {liveEnabled ? "Live tail on" : "Live tail"}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#1c1c20] pt-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {QUICK_CHIPS.map((chip) => {
              const active = appliedQuery === chip;
              return (
                <button
                  key={chip}
                  type="button"
                  onClick={() => applyChip(chip)}
                  className={`rounded border px-2 py-0.5 font-mono text-[11px] transition ${
                    active
                      ? "border-[#52525b] bg-[#222226] text-[#f4f4f5]"
                      : "border-[#222226] bg-[#09090b] text-[#a1a1aa] hover:border-[#3f3f46] hover:text-[#f4f4f5]"
                  }`}
                >
                  {chip}
                </button>
              );
            })}
            {appliedQuery.length > 0 && (
              <button
                type="button"
                onClick={() => applyChip("")}
                className="px-2 py-0.5 text-[11px] text-[#71717a] transition hover:text-[#f4f4f5]"
              >
                Reset
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-[#71717a]">
              <input
                type="checkbox"
                checked={dedupExport}
                onChange={(e) => setDedupExport(e.target.checked)}
                className="rounded border-[#3f3f46] bg-[#09090b] accent-[#f4f4f5]"
              />
              Dedup
            </label>
            {(["ndjson", "csv", "zip"] as ExportFormat[]).map((fmt) => (
              <button
                key={fmt}
                type="button"
                disabled={exporting !== null}
                onClick={() => void handleExport(fmt)}
                className="inline-flex items-center gap-1 rounded border border-[#222226] bg-[#09090b] px-2 py-1 font-mono text-[10px] uppercase text-[#a1a1aa] transition hover:border-[#3f3f46] hover:text-[#f4f4f5] disabled:opacity-50"
              >
                <Download className="h-3 w-3" />
                {exporting === fmt ? "..." : fmt}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error !== null && (
        <div className="rounded border border-[#e5484d]/30 bg-[#e5484d]/10 px-3 py-2 text-xs text-[#ff8a8e]">
          {error}
        </div>
      )}

      {liveEnabled && (
        <div className="rounded-md border border-[#27272a] bg-[#0d1110] p-3.5">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-[#e4e4e7]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#30a46c] animate-pulse" />
              <span>Live tail SSE</span>
              <span className="font-mono text-[11px] tabular-nums text-[#71717a]">
                ({liveEvents.length})
              </span>
              {liveLagged > 0 && (
                <span className="font-mono text-[11px] text-[#e5a00d]">+{liveLagged} skipped</span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <input
                type="text"
                value={liveService}
                onChange={(e) => setLiveService(e.target.value)}
                placeholder="service filter"
                className="w-32 rounded border border-[#27272a] bg-[#09090b] px-2 py-1 font-mono text-[11px] text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
              />
              <select
                value={liveLane}
                onChange={(e) => setLiveLane(e.target.value)}
                className="rounded border border-[#27272a] bg-[#09090b] px-2 py-1 font-mono text-[11px] text-[#f4f4f5] focus:border-[#52525b] focus:outline-none"
              >
                {LIVE_LANES.map((lane) => (
                  <option key={lane || "all"} value={lane}>
                    {lane === "" ? "all lanes" : lane}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => setLivePaused((p) => !p)}
                className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#09090b] px-2 py-1 text-[11px] text-[#d4d4d8] transition hover:border-[#3f3f46]"
              >
                {livePaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                {livePaused ? "Resume" : "Pause"}
              </button>
              <button
                type="button"
                onClick={() => {
                  setLiveEvents([]);
                  setLiveLagged(0);
                }}
                className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#09090b] px-2 py-1 text-[11px] text-[#d4d4d8] transition hover:border-[#3f3f46]"
              >
                <Trash2 className="h-3 w-3" /> Clear
              </button>
            </div>
          </div>

          {liveError !== null && <p className="mb-2 text-xs text-[#e5484d]">{liveError}</p>}

          <div className="max-h-52 space-y-1 overflow-auto font-mono text-[11px]">
            {liveEvents.length === 0 ? (
              <p className="py-2 text-[#52525b]">Waiting for incoming events...</p>
            ) : (
              liveEvents.map((evt, idx) => (
                <div
                  key={`${evt.ts_ms}-${evt.fingerprint}-${idx}`}
                  className="flex items-center gap-2.5 rounded bg-[#09090b] px-2.5 py-1"
                >
                  <span className="shrink-0 tabular-nums text-[#52525b]">
                    {new Date(evt.ts_ms).toLocaleTimeString()}
                  </span>
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${laneDot(evt.lane)}`} />
                  <span className="shrink-0 text-[#f4f4f5]">{evt.service}</span>
                  <span className="truncate text-[#a1a1aa]" title={evt.message}>
                    {evt.message}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      <div className="overflow-hidden rounded-md border border-[#202024] bg-[#111114]">
        <div className="flex items-center justify-between border-b border-[#1c1c20] px-4 py-2 text-[11px] text-[#71717a]">
          <span className="font-mono tabular-nums">
            {logs.length} indexed event{logs.length === 1 ? "" : "s"}
          </span>
          <span>Select a row to inspect payload</span>
        </div>

        <div className="max-h-[600px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 z-10 border-b border-[#1c1c20] bg-[#0c0c0e] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
              <tr>
                <th className="whitespace-nowrap px-3.5 py-2.5 font-medium">Time</th>
                <th className="whitespace-nowrap px-3.5 py-2.5 font-medium">Lane</th>
                <th className="whitespace-nowrap px-3.5 py-2.5 font-medium">Level</th>
                <th className="whitespace-nowrap px-3.5 py-2.5 font-medium">Service</th>
                <th className="whitespace-nowrap px-3.5 py-2.5 text-right font-medium">Status</th>
                <th className="whitespace-nowrap px-3.5 py-2.5 text-right font-medium">Latency</th>
                <th className="px-3.5 py-2.5 font-medium">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3.5 py-10 text-center text-[#52525b]">
                    {loading ? "Querying index..." : "No matching logs."}
                  </td>
                </tr>
              ) : (
                logs.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => {
                      setSelectedLog(row);
                      setCopiedJson(false);
                    }}
                    className="cursor-pointer transition hover:bg-white/[0.025]"
                  >
                    <td className="whitespace-nowrap px-3.5 py-2 text-[#71717a]">
                      {new Date(row.ts_ms).toLocaleTimeString()}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2 text-[#a1a1aa]">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`h-1.5 w-1.5 rounded-full ${laneDot(row.lane)}`} />
                        {row.lane}
                      </span>
                    </td>
                    <td className={`whitespace-nowrap px-3.5 py-2 font-medium ${levelColor(row.level)}`}>
                      {row.level}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2 text-[#f4f4f5]">{row.service}</td>
                    <td
                      className={`whitespace-nowrap px-3.5 py-2 text-right ${statusColor(row.status_code)}`}
                    >
                      {row.status_code ?? "—"}
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2 text-right text-[#71717a]">
                      {row.latency_ms !== null ? `${row.latency_ms.toFixed(0)}ms` : "—"}
                    </td>
                    <td className="max-w-md truncate px-3.5 py-2 text-[#d4d4d8]" title={row.message}>
                      {row.message}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {nextCursor !== null && (
          <div className="border-t border-[#1c1c20] p-2.5 text-center">
            <button
              type="button"
              disabled={loading}
              onClick={() => void fetchPage(appliedQuery, nextCursor, true)}
              className="rounded border border-[#27272a] bg-[#09090b] px-4 py-1.5 text-xs text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white disabled:opacity-50"
            >
              {loading ? "Loading..." : "Load more"}
            </button>
          </div>
        )}
      </div>

      {selectedLog !== null && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70"
          onClick={() => setSelectedLog(null)}
        >
          <div
            className="flex h-full w-full max-w-xl flex-col border-l border-[#222226] bg-[#111114]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#1c1c20] px-5 py-3.5">
              <div>
                <div className="flex items-center gap-2">
                  <span className={`h-2 w-2 rounded-full ${laneDot(selectedLog.lane)}`} />
                  <h3 className="font-mono text-sm font-medium text-[#f4f4f5]">
                    Event #{selectedLog.id}
                  </h3>
                  <span className="font-mono text-[11px] text-[#71717a]">{selectedLog.lane}</span>
                </div>
                <p className="mt-0.5 font-mono text-[11px] tabular-nums text-[#71717a]">
                  {new Date(selectedLog.ts_ms).toISOString()}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopyJson(selectedLog)}
                  className="inline-flex items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-xs text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white"
                >
                  {copiedJson ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[#30a46c]" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-[#71717a]" /> Copy JSON
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedLog(null)}
                  className="rounded p-1 text-[#71717a] transition hover:bg-[#1e1e22] hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 space-y-4 overflow-auto p-5 text-xs">
              <div className="grid grid-cols-2 divide-x divide-y divide-[#1c1c20] rounded border border-[#1e1e22] bg-[#09090b] font-mono text-[11px]">
                <div className="p-2.5">
                  <div className="text-[10px] text-[#52525b]">service / env</div>
                  <div className="mt-0.5 text-[#f4f4f5]">
                    {selectedLog.service} · {selectedLog.env}
                  </div>
                </div>
                <div className="p-2.5">
                  <div className="text-[10px] text-[#52525b]">level</div>
                  <div className={`mt-0.5 font-medium ${levelColor(selectedLog.level)}`}>
                    {selectedLog.level}
                  </div>
                </div>
                <div className="p-2.5">
                  <div className="text-[10px] text-[#52525b]">route</div>
                  <div className="mt-0.5 truncate text-[#d4d4d8]" title={selectedLog.path ?? ""}>
                    {selectedLog.method ?? ""} {selectedLog.path ?? "—"}
                  </div>
                </div>
                <div className="p-2.5">
                  <div className="text-[10px] text-[#52525b]">status / latency</div>
                  <div className="mt-0.5 tabular-nums text-[#d4d4d8]">
                    <span className={statusColor(selectedLog.status_code)}>
                      {selectedLog.status_code ?? "—"}
                    </span>{" "}
                    /{" "}
                    {selectedLog.latency_ms !== null
                      ? `${selectedLog.latency_ms.toFixed(1)}ms`
                      : "—"}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                {selectedLog.trace_id !== null && (
                  <button
                    type="button"
                    onClick={() => {
                      applyChip(`trace_id:${selectedLog.trace_id ?? ""}`);
                      setSelectedLog(null);
                    }}
                    className="rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-[#e4e4e7] transition hover:border-[#52525b]"
                  >
                    Filter trace_id:{selectedLog.trace_id}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    applyChip(`fp:${selectedLog.fingerprint}`);
                    setSelectedLog(null);
                  }}
                  className="rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-[#a1a1aa] transition hover:border-[#52525b] hover:text-white"
                >
                  Filter fp:{selectedLog.fingerprint}
                </button>
              </div>

              <div>
                <h4 className="mb-1.5 text-xs font-medium text-[#a1a1aa]">Message</h4>
                <pre className="whitespace-pre-wrap break-words rounded border border-[#1e1e22] bg-[#09090b] p-3 font-mono text-[11px] text-[#e4e4e7]">
                  {selectedLog.message}
                </pre>
              </div>

              {prettyMeta !== null && (
                <div>
                  <h4 className="mb-1.5 text-xs font-medium text-[#a1a1aa]">Metadata</h4>
                  <pre className="overflow-auto rounded border border-[#1e1e22] bg-[#09090b] p-3 font-mono text-[11px] text-[#d4d4d8]">
                    {prettyMeta}
                  </pre>
                </div>
              )}

              {selectedLog.stacktrace !== null && (
                <div>
                  <h4 className="mb-1.5 text-xs font-medium text-[#a1a1aa]">Stacktrace</h4>
                  <pre className="overflow-auto rounded border border-[#1e1e22] bg-[#09090b] p-3 font-mono text-[11px] text-[#d4d4d8]">
                    {selectedLog.stacktrace}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
