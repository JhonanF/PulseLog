import { useMemo, useState } from "react";
import { Check, Copy, Search } from "lucide-react";

import type { BlackboxEntry, BugIncidentRow, BugStatus } from "../types/api";

interface BugsPanelProps {
  bugs: BugIncidentRow[];
  onUpdateStatus: (fingerprint: string, status: BugStatus) => Promise<void>;
}

type StatusFilter = "all" | BugStatus;

function parseBlackbox(raw: string | null): BlackboxEntry[] {
  if (raw === null || raw.trim().length === 0) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as BlackboxEntry[]) : [];
  } catch {
    return [];
  }
}

function buildGithubIssueMarkdown(bug: BugIncidentRow, context: BlackboxEntry[]): string {
  const lines: string[] = [
    `### Bug Incident: \`${bug.service}\` (\`${bug.fingerprint}\`)`,
    ""
  ];
  if (bug.first_deploy_version !== null) {
    lines.push(`- **First seen in deploy:** \`${bug.first_deploy_version}\``);
  }
  lines.push(`- **Level:** \`${bug.level}\``);
  lines.push(`- **Occurrences:** ${bug.occurrences}`);
  lines.push(`- **Status:** \`${bug.status}\``);
  lines.push(`- **Message:** \`${bug.sample_message.replace(/`/g, "'")}\``);
  lines.push("");

  if (context.length > 0) {
    lines.push("#### Blackbox Context (preceding events)");
    lines.push("```text");
    for (const entry of context) {
      const status = entry.status_code !== null ? ` [${entry.status_code}]` : "";
      const path = entry.path !== null ? ` ${entry.path}` : "";
      lines.push(`${entry.ts_ms} ${entry.level}${path}${status}: ${entry.message}`);
    }
    lines.push("```");
    lines.push("");
  }

  if (bug.sample_stacktrace !== null) {
    lines.push("#### Stacktrace");
    lines.push("```text");
    lines.push(bug.sample_stacktrace);
    lines.push("```");
  }

  return lines.join("\n");
}

function statusDot(status: BugStatus): string {
  switch (status) {
    case "resolved":
      return "bg-[#30a46c]";
    case "muted":
      return "bg-[#52525b]";
    default:
      return "bg-[#e5484d]";
  }
}

export function BugsPanel({ bugs, onUpdateStatus }: BugsPanelProps) {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedFp, setSelectedFp] = useState<string | null>(
    bugs[0]?.fingerprint ?? null
  );
  const [copiedFp, setCopiedFp] = useState<string | null>(null);
  const [updatingFp, setUpdatingFp] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const needle = searchTerm.trim().toLowerCase();
    return bugs.filter((b) => {
      if (statusFilter !== "all" && b.status !== statusFilter) {
        return false;
      }
      if (needle.length > 0) {
        return (
          b.service.toLowerCase().includes(needle) ||
          b.sample_message.toLowerCase().includes(needle) ||
          b.fingerprint.toLowerCase().includes(needle)
        );
      }
      return true;
    });
  }, [bugs, searchTerm, statusFilter]);

  const selectedBug =
    filtered.find((b) => b.fingerprint === selectedFp) ?? filtered[0] ?? null;
  const blackbox = selectedBug ? parseBlackbox(selectedBug.blackbox_json) : [];

  async function handleCopyMarkdown(bug: BugIncidentRow) {
    const md = buildGithubIssueMarkdown(bug, parseBlackbox(bug.blackbox_json));
    await navigator.clipboard.writeText(md);
    setCopiedFp(bug.fingerprint);
    setTimeout(() => {
      setCopiedFp((current) => (current === bug.fingerprint ? null : current));
    }, 1800);
  }

  async function handleStatusChange(fingerprint: string, status: BugStatus) {
    setUpdatingFp(fingerprint);
    try {
      await onUpdateStatus(fingerprint, status);
    } finally {
      setUpdatingFp(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex rounded border border-[#222226] bg-[#111114] p-0.5 text-xs">
          {(["all", "open", "resolved", "muted"] as StatusFilter[]).map((item) => (
            <button
              key={item}
              type="button"
              onClick={() => setStatusFilter(item)}
              className={`rounded-[3px] px-2.5 py-1 capitalize transition ${
                statusFilter === item
                  ? "bg-[#222226] font-medium text-[#f4f4f5]"
                  : "text-[#71717a] hover:text-[#d4d4d8]"
              }`}
            >
              {item}
            </button>
          ))}
        </div>

        <div className="relative min-w-[220px] max-w-sm flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#52525b]" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter service, message, fingerprint..."
            className="w-full rounded border border-[#222226] bg-[#111114] py-1.5 pl-8 pr-3 font-mono text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-md border border-[#202024] bg-[#111114] p-12 text-center text-xs text-[#71717a]">
          No bug incidents match the current filter.
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="overflow-hidden rounded-md border border-[#202024] bg-[#111114] lg:col-span-5">
            <div className="divide-y divide-[#1c1c20]">
              {filtered.map((bug) => {
                const isSelected = selectedBug?.fingerprint === bug.fingerprint;
                return (
                  <button
                    key={bug.fingerprint}
                    type="button"
                    onClick={() => setSelectedFp(bug.fingerprint)}
                    className={`relative w-full px-4 py-3 text-left transition ${
                      isSelected ? "bg-white/[0.04]" : "hover:bg-white/[0.02]"
                    }`}
                  >
                    {isSelected && (
                      <span className="absolute inset-y-0 left-0 w-[2px] bg-[#f4f4f5]" />
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${statusDot(bug.status)}`} />
                        <span className="truncate font-mono text-xs font-medium text-[#f4f4f5]">
                          {bug.service}
                        </span>
                        {bug.first_deploy_version !== null && (
                          <span className="shrink-0 rounded bg-[#1b1b1f] px-1.5 py-0.5 font-mono text-[10px] text-[#a1a1aa]">
                            {bug.first_deploy_version}
                          </span>
                        )}
                      </div>
                      <span className="shrink-0 font-mono text-xs tabular-nums text-[#e5484d]">
                        {bug.occurrences}
                      </span>
                    </div>
                    <p className="mt-1.5 line-clamp-2 font-mono text-[11px] leading-relaxed text-[#a1a1aa]">
                      {bug.sample_message}
                    </p>
                    <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-[#52525b]">
                      <span>{bug.fingerprint}</span>
                      <span className="capitalize text-[#71717a]">{bug.status}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-7">
            {selectedBug !== null && (
              <div className="sticky top-16 rounded-md border border-[#202024] bg-[#111114]">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#1c1c20] p-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`h-2 w-2 rounded-full ${statusDot(selectedBug.status)}`}
                      />
                      <h3 className="font-mono text-sm font-medium text-[#f4f4f5]">
                        {selectedBug.service}
                      </h3>
                      <span className="font-mono text-xs text-[#52525b]">
                        #{selectedBug.fingerprint}
                      </span>
                      {selectedBug.first_deploy_version !== null && (
                        <span className="rounded border border-[#27272a] bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] text-[#a1a1aa]">
                          first in {selectedBug.first_deploy_version}
                        </span>
                      )}
                    </div>
                    <p className="mt-2 font-mono text-xs text-[#d4d4d8]">
                      {selectedBug.sample_message}
                    </p>
                    <div className="mt-2 flex flex-wrap gap-4 font-mono text-[11px] tabular-nums text-[#71717a]">
                      <span>first {new Date(selectedBug.first_seen_ms).toLocaleString()}</span>
                      <span>last {new Date(selectedBug.last_seen_ms).toLocaleString()}</span>
                      <span>
                        count <span className="text-[#f4f4f5]">{selectedBug.occurrences}</span>
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopyMarkdown(selectedBug)}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1.5 text-xs font-medium text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white"
                  >
                    {copiedFp === selectedBug.fingerprint ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-[#30a46c]" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 text-[#71717a]" /> Copy issue MD
                      </>
                    )}
                  </button>
                </div>

                <div className="space-y-5 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-[#71717a]">Triage state</span>
                    <div className="flex rounded border border-[#222226] bg-[#09090b] p-0.5 text-xs">
                      {(["open", "resolved", "muted"] as BugStatus[]).map((status) => (
                        <button
                          key={status}
                          type="button"
                          disabled={updatingFp === selectedBug.fingerprint}
                          onClick={() => void handleStatusChange(selectedBug.fingerprint, status)}
                          className={`rounded-[3px] px-2.5 py-1 capitalize transition ${
                            selectedBug.status === status
                              ? "bg-[#222226] font-medium text-[#f4f4f5]"
                              : "text-[#71717a] hover:text-[#d4d4d8]"
                          }`}
                        >
                          {status}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h4 className="mb-1.5 text-xs font-medium text-[#a1a1aa]">
                      Normalized pattern
                    </h4>
                    <pre className="overflow-x-auto rounded border border-[#1e1e22] bg-[#09090b] p-3 font-mono text-xs text-[#d4d4d8]">
                      {selectedBug.sample_pattern}
                    </pre>
                  </div>

                  <div>
                    <h4 className="mb-2 text-xs font-medium text-[#a1a1aa]">
                      Blackbox context (±5s)
                    </h4>
                    {blackbox.length === 0 ? (
                      <p className="text-xs text-[#52525b]">
                        No preceding context events captured.
                      </p>
                    ) : (
                      <div className="space-y-2.5 border-l border-[#27272a] pl-4 font-mono text-[11px]">
                        {blackbox.map((entry, idx) => (
                          <div key={`${entry.ts_ms}-${idx}`} className="relative">
                            <span className="absolute -left-[20px] top-1.5 h-1.5 w-1.5 rounded-full bg-[#52525b]" />
                            <div className="flex flex-wrap items-center gap-2 text-[10px] tabular-nums text-[#71717a]">
                              <span>{new Date(entry.ts_ms).toLocaleTimeString()}</span>
                              <span
                                className={
                                  entry.level === "WARN"
                                    ? "text-[#e5a00d]"
                                    : entry.level === "ERROR" || entry.level === "FATAL"
                                      ? "text-[#e5484d]"
                                      : "text-[#a1a1aa]"
                                }
                              >
                                {entry.level}
                              </span>
                              {entry.path !== null && <span>{entry.path}</span>}
                              {entry.status_code !== null && <span>{entry.status_code}</span>}
                            </div>
                            <p className="mt-0.5 text-[#d4d4d8]">{entry.message}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {selectedBug.sample_stacktrace !== null && (
                    <div>
                      <h4 className="mb-1.5 text-xs font-medium text-[#a1a1aa]">Stacktrace</h4>
                      <pre className="max-h-64 overflow-auto rounded border border-[#1e1e22] bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-[#d4d4d8]">
                        {selectedBug.sample_stacktrace}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
