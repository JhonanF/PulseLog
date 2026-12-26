import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bug,
  LogOut,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  SlidersHorizontal
} from "lucide-react";

import { AnomaliesPanel } from "./components/AnomaliesPanel";
import { AuthGate } from "./components/AuthGate";
import { BugsPanel } from "./components/BugsPanel";
import { ExplorerPanel } from "./components/ExplorerPanel";
import { OverviewPanel } from "./components/OverviewPanel";
import { SecurityPanel } from "./components/SecurityPanel";
import { SettingsPanel } from "./components/SettingsPanel";
import { ApiClientError, PulseApiClient } from "./services/api";
import type {
  AnomalyRow,
  BugIncidentRow,
  BugStatus,
  DailyDigest,
  HealthResponse,
  MetricsOverview,
  SecretLeakRow,
  SecurityEventRow,
  TimeWindow
} from "./types/api";

type TabId = "overview" | "bugs" | "security" | "anomalies" | "explorer" | "settings";
type AutoRefreshSec = 0 | 10 | 30;

const STORAGE_KEY = "pulselog_api_key";

const TAB_LABEL: Record<TabId, string> = {
  overview: "Overview",
  explorer: "Log Explorer",
  bugs: "Bugs",
  security: "Security & Leaks",
  anomalies: "Anomalies",
  settings: "Alerts & Keys"
};

function formatDbSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function formatUptime(sec: number): string {
  if (sec < 60) {
    return `${sec}s`;
  }
  if (sec < 3600) {
    return `${Math.floor(sec / 60)}m`;
  }
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return `${h}h ${m}m`;
}

function PulseBrandMark() {
  return (
    <svg viewBox="0 0 20 20" className="h-4 w-4 shrink-0 text-[#f4f4f5]" fill="none" aria-hidden="true">
      <rect x="2" y="9" width="3" height="8" rx="0.75" fill="currentColor" opacity="0.45" />
      <rect x="7" y="4" width="3" height="13" rx="0.75" fill="currentColor" />
      <rect x="12" y="7" width="3" height="10" rx="0.75" fill="currentColor" opacity="0.7" />
      <rect x="17" y="11" width="2" height="6" rx="0.5" fill="currentColor" opacity="0.35" />
    </svg>
  );
}

export default function App() {
  const [apiKey, setApiKey] = useState<string>(
    () => sessionStorage.getItem(STORAGE_KEY) ?? ""
  );
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [windowRange, setWindowRange] = useState<TimeWindow>("1h");
  const [autoRefreshSec, setAutoRefreshSec] = useState<AutoRefreshSec>(0);
  const [loading, setLoading] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<MetricsOverview | null>(null);
  const [digest, setDigest] = useState<DailyDigest | null>(null);
  const [bugs, setBugs] = useState<BugIncidentRow[]>([]);
  const [security, setSecurity] = useState<SecurityEventRow[]>([]);
  const [leaks, setLeaks] = useState<SecretLeakRow[]>([]);
  const [anomalies, setAnomalies] = useState<AnomalyRow[]>([]);

  const client = useMemo(() => new PulseApiClient(apiKey), [apiKey]);

  const loadSnapshot = useCallback(async () => {
    if (apiKey.length === 0) {
      return;
    }
    setLoading(true);
    try {
      const [h, ov, dg, bg, sec, lk, an] = await Promise.all([
        client.getHealth(),
        client.getOverview(windowRange),
        client.getDigest(),
        client.listBugs(100),
        client.listSecurity(100),
        client.listLeaks(100),
        client.listAnomalies(100)
      ]);
      setHealth(h);
      setOverview(ov);
      setDigest(dg);
      setBugs(bg);
      setSecurity(sec);
      setLeaks(lk);
      setAnomalies(an);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 401) {
        sessionStorage.removeItem(STORAGE_KEY);
        setApiKey("");
      }
    } finally {
      setLoading(false);
    }
  }, [apiKey, client, windowRange]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  useEffect(() => {
    if (apiKey.length === 0 || autoRefreshSec === 0) {
      return;
    }
    const timer = window.setInterval(() => {
      void loadSnapshot();
    }, autoRefreshSec * 1000);
    return () => window.clearInterval(timer);
  }, [apiKey, autoRefreshSec, loadSnapshot]);

  function handleAuthenticated(key: string) {
    sessionStorage.setItem(STORAGE_KEY, key);
    setApiKey(key);
  }

  function handleDisconnect() {
    sessionStorage.removeItem(STORAGE_KEY);
    setApiKey("");
  }

  async function handleUpdateBugStatus(fingerprint: string, status: BugStatus) {
    await client.updateBugStatus(fingerprint, status);
    await loadSnapshot();
  }

  if (apiKey.length === 0) {
    return <AuthGate onAuthenticated={handleAuthenticated} />;
  }

  const openBugsCount = bugs.filter((b) => b.status === "open").length;
  const securityCount = security.length + leaks.length;

  const navGroups: Array<{
    label: string;
    items: Array<{
      id: TabId;
      label: string;
      icon: typeof Activity;
      count?: number;
      alertDot?: boolean;
    }>;
  }> = [
    {
      label: "Observability",
      items: [
        { id: "overview", label: "Overview", icon: Activity },
        { id: "explorer", label: "Log Explorer", icon: Search }
      ]
    },
    {
      label: "Triage",
      items: [
        { id: "bugs", label: "Bugs", icon: Bug, count: openBugsCount, alertDot: openBugsCount > 0 },
        { id: "security", label: "Security & Leaks", icon: ShieldAlert, count: securityCount },
        { id: "anomalies", label: "Anomalies", icon: SlidersHorizontal, count: anomalies.length }
      ]
    },
    {
      label: "System",
      items: [{ id: "settings", label: "Alerts & Keys", icon: Settings }]
    }
  ];

  const flatTabs = navGroups.flatMap((group) => group.items);

  return (
    <div className="min-h-screen bg-[#09090b] text-[#f4f4f5] lg:flex">
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-40 lg:flex lg:w-[228px] lg:flex-col lg:border-r lg:border-[#1e1e22] lg:bg-[#0c0c0e]">
        <div className="flex h-12 items-center gap-2.5 border-b border-[#1e1e22] px-4">
          <PulseBrandMark />
          <span className="text-[13px] font-semibold tracking-tight text-[#f4f4f5]">PulseLog</span>
          <span className="ml-auto font-mono text-[10px] text-[#52525b]">v0.1</span>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
          {navGroups.map((group) => (
            <div key={group.label}>
              <div className="mb-1.5 px-2 font-mono text-[10px] uppercase tracking-wider text-[#52525b]">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setActiveTab(item.id)}
                      className={`relative flex w-full items-center justify-between rounded px-2.5 py-1.5 text-[13px] transition ${
                        isActive
                          ? "bg-white/[0.06] font-medium text-[#f4f4f5]"
                          : "text-[#a1a1aa] hover:bg-white/[0.03] hover:text-[#f4f4f5]"
                      }`}
                    >
                      {isActive && (
                        <span className="absolute inset-y-1 left-0 w-[2px] rounded-full bg-[#f4f4f5]" />
                      )}
                      <span className="flex items-center gap-2">
                        <Icon
                          className={`h-3.5 w-3.5 ${isActive ? "text-[#f4f4f5]" : "text-[#71717a]"}`}
                        />
                        {item.label}
                      </span>
                      {item.count !== undefined && item.count > 0 && (
                        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums text-[#71717a]">
                          {item.alertDot === true && (
                            <span className="h-1.5 w-1.5 rounded-full bg-[#e5484d]" />
                          )}
                          {item.count}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-[#1e1e22] p-3">
          <div className="mb-2.5 flex items-center justify-between px-1 font-mono text-[11px] text-[#71717a]">
            <span className="inline-flex items-center gap-1.5">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health?.quick_check_ok === false ? "bg-[#e5484d]" : "bg-[#30a46c]"
                }`}
              />
              WAL · FTS5
            </span>
            {health !== null && (
              <span className="tabular-nums text-[#52525b]">
                {formatDbSize(health.db_size_bytes)} · {formatUptime(health.uptime_sec)}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={handleDisconnect}
            className="flex w-full items-center justify-center gap-1.5 rounded border border-[#222226] bg-[#111114] py-1.5 text-xs text-[#a1a1aa] transition hover:border-[#3f3f46] hover:text-[#f4f4f5]"
          >
            <LogOut className="h-3 w-3" /> Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col lg:pl-[228px]">
        <header className="sticky top-0 z-30 border-b border-[#1e1e22] bg-[#09090b]/95 backdrop-blur">
          <div className="flex min-h-12 flex-wrap items-center justify-between gap-2 px-4 py-2 lg:px-6">
            <div className="flex items-center gap-2 text-[13px]">
              <span className="lg:hidden">
                <PulseBrandMark />
              </span>
              <span className="hidden text-[#52525b] sm:inline">PulseLog</span>
              <span className="hidden text-[#3f3f46] sm:inline">/</span>
              <h1 className="font-medium tracking-tight text-[#f4f4f5]">
                {TAB_LABEL[activeTab]}
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex rounded border border-[#222226] bg-[#111114] p-0.5 font-mono text-[11px]">
                {(["15m", "1h", "24h", "7d"] as TimeWindow[]).map((w) => (
                  <button
                    key={w}
                    type="button"
                    onClick={() => setWindowRange(w)}
                    className={`rounded-[3px] px-2 py-0.5 transition ${
                      windowRange === w
                        ? "bg-[#222226] font-medium text-[#f4f4f5]"
                        : "text-[#71717a] hover:text-[#d4d4d8]"
                    }`}
                  >
                    {w}
                  </button>
                ))}
              </div>

              <div className="flex rounded border border-[#222226] bg-[#111114] p-0.5 font-mono text-[11px]">
                {([0, 10, 30] as AutoRefreshSec[]).map((sec) => (
                  <button
                    key={sec}
                    type="button"
                    onClick={() => setAutoRefreshSec(sec)}
                    className={`rounded-[3px] px-2 py-0.5 transition ${
                      autoRefreshSec === sec
                        ? "bg-[#222226] font-medium text-[#f4f4f5]"
                        : "text-[#71717a] hover:text-[#d4d4d8]"
                    }`}
                  >
                    {sec === 0 ? "Off" : `${sec}s`}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => void loadSnapshot()}
                className="inline-flex items-center gap-1.5 rounded border border-[#222226] bg-[#111114] px-2.5 py-1 text-xs text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white"
              >
                <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
                <span className="hidden sm:inline">Refresh</span>
              </button>

              <button
                type="button"
                onClick={handleDisconnect}
                className="inline-flex items-center rounded border border-[#222226] bg-[#111114] p-1 text-[#a1a1aa] transition hover:border-[#3f3f46] hover:text-white lg:hidden"
                title="Sign out"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <nav className="flex gap-1 overflow-x-auto border-t border-[#1c1c20] px-4 lg:hidden">
            {flatTabs.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-1.5 border-b-2 px-2.5 py-2 text-xs transition ${
                    isActive
                      ? "border-[#f4f4f5] font-medium text-[#f4f4f5]"
                      : "border-transparent text-[#71717a] hover:text-[#d4d4d8]"
                  }`}
                >
                  {tab.label}
                  {tab.count !== undefined && tab.count > 0 && (
                    <span className="font-mono text-[10px] tabular-nums text-[#71717a]">
                      {tab.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </header>

        <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-5 lg:px-6">
          {activeTab === "overview" && (
            <OverviewPanel
              overview={overview}
              digest={digest}
              bugs={bugs}
              security={security}
              leaks={leaks}
              loading={loading}
              onNavigate={(tab) => setActiveTab(tab)}
            />
          )}
          {activeTab === "bugs" && (
            <BugsPanel bugs={bugs} onUpdateStatus={handleUpdateBugStatus} />
          )}
          {activeTab === "security" && (
            <SecurityPanel security={security} leaks={leaks} />
          )}
          {activeTab === "anomalies" && <AnomaliesPanel anomalies={anomalies} />}
          {activeTab === "explorer" && (
            <ExplorerPanel client={client} apiKey={apiKey} />
          )}
          {activeTab === "settings" && <SettingsPanel client={client} />}
        </main>
      </div>
    </div>
  );
}
