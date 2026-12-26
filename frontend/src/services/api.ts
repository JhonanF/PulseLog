import type {
  AlertHistoryRow,
  AlertRuleRow,
  AnomalyRow,
  ApiKeyRecord,
  ApiScope,
  BugIncidentRow,
  BugStatus,
  CreateAlertRuleInput,
  CreatedApiKey,
  DailyDigest,
  ErrorPayload,
  ExportFormat,
  HealthResponse,
  LiveLogEvent,
  MetricsOverview,
  PaginatedLogs,
  SecretLeakRow,
  SecurityEventRow,
  TestAlertResponse,
  TimeWindow
} from "../types/api";

export class ApiClientError extends Error {
  public readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
  }
}

export interface QueryLogsParams {
  q?: string;
  from?: number;
  to?: number;
  cursor?: string;
  limit?: number;
}

export interface StreamCallbacks {
  onLog: (event: LiveLogEvent) => void;
  onLagged?: (skipped: number) => void;
  onError?: (err: Error) => void;
}

export class PulseApiClient {
  private readonly apiKey: string;

  constructor(apiKey: string) {
    this.apiKey = apiKey;
  }

  private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const headers = new Headers(init?.headers);
    if (this.apiKey.length > 0) {
      headers.set("X-API-Key", this.apiKey);
    }
    if (init?.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await fetch(path, { ...init, headers });
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try {
        const body = (await response.json()) as ErrorPayload;
        if (typeof body.error === "string" && body.error.length > 0) {
          message = body.error;
        }
      } catch {
        // Keep status-based fallback message.
      }
      throw new ApiClientError(response.status, message);
    }

    return (await response.json()) as T;
  }

  public getHealth(): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>("/api/v1/health");
  }

  public getOverview(window: TimeWindow): Promise<MetricsOverview> {
    return this.requestJson<MetricsOverview>(
      `/api/v1/metrics/overview?window=${encodeURIComponent(window)}`
    );
  }

  public getDigest(): Promise<DailyDigest> {
    return this.requestJson<DailyDigest>("/api/v1/digest");
  }

  public queryLogs(params: QueryLogsParams): Promise<PaginatedLogs> {
    const qs = new URLSearchParams();
    if (params.q !== undefined && params.q.trim().length > 0) {
      qs.set("q", params.q.trim());
    }
    if (params.from !== undefined) {
      qs.set("from", String(params.from));
    }
    if (params.to !== undefined) {
      qs.set("to", String(params.to));
    }
    if (params.cursor !== undefined && params.cursor.length > 0) {
      qs.set("cursor", params.cursor);
    }
    qs.set("limit", String(params.limit ?? 50));
    return this.requestJson<PaginatedLogs>(`/api/v1/logs?${qs.toString()}`);
  }

  public listBugs(limit = 100): Promise<BugIncidentRow[]> {
    return this.requestJson<BugIncidentRow[]>(`/api/v1/bugs?limit=${limit}`);
  }

  public updateBugStatus(
    fingerprint: string,
    status: BugStatus
  ): Promise<{ fingerprint: string; status: BugStatus }> {
    return this.requestJson<{ fingerprint: string; status: BugStatus }>(
      `/api/v1/bugs/${encodeURIComponent(fingerprint)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ status })
      }
    );
  }

  public listSecurity(limit = 100): Promise<SecurityEventRow[]> {
    return this.requestJson<SecurityEventRow[]>(`/api/v1/security?limit=${limit}`);
  }

  public listLeaks(limit = 100): Promise<SecretLeakRow[]> {
    return this.requestJson<SecretLeakRow[]>(`/api/v1/leaks?limit=${limit}`);
  }

  public listAnomalies(limit = 100): Promise<AnomalyRow[]> {
    return this.requestJson<AnomalyRow[]>(`/api/v1/anomalies?limit=${limit}`);
  }

  public listAlerts(): Promise<AlertRuleRow[]> {
    return this.requestJson<AlertRuleRow[]>("/api/v1/alerts");
  }

  public createAlert(input: CreateAlertRuleInput): Promise<AlertRuleRow> {
    return this.requestJson<AlertRuleRow>("/api/v1/alerts", {
      method: "POST",
      body: JSON.stringify(input)
    });
  }

  public deleteAlert(id: string): Promise<{ id: string; deleted: boolean }> {
    return this.requestJson<{ id: string; deleted: boolean }>(
      `/api/v1/alerts/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    );
  }

  public testAlert(id: string): Promise<TestAlertResponse> {
    return this.requestJson<TestAlertResponse>(
      `/api/v1/alerts/${encodeURIComponent(id)}/test`,
      { method: "POST" }
    );
  }

  public listAlertHistory(limit = 50): Promise<AlertHistoryRow[]> {
    return this.requestJson<AlertHistoryRow[]>(`/api/v1/alerts/history?limit=${limit}`);
  }

  public listKeys(): Promise<ApiKeyRecord[]> {
    return this.requestJson<ApiKeyRecord[]>("/api/v1/keys");
  }

  public createKey(name: string, scope: ApiScope): Promise<CreatedApiKey> {
    return this.requestJson<CreatedApiKey>("/api/v1/keys", {
      method: "POST",
      body: JSON.stringify({ name, scope })
    });
  }

  public revokeKey(id: string): Promise<{ id: string; revoked: boolean }> {
    return this.requestJson<{ id: string; revoked: boolean }>(
      `/api/v1/keys/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    );
  }

  public createDeploy(
    service: string,
    version: string,
    notes?: string
  ): Promise<{ service: string; version: string; ts_ms: number }> {
    return this.requestJson<{ service: string; version: string; ts_ms: number }>(
      "/api/v1/deploys",
      {
        method: "POST",
        body: JSON.stringify({ service, version, notes })
      }
    );
  }

  public async downloadExport(
    format: ExportFormat,
    dedup: boolean,
    q?: string
  ): Promise<void> {
    const qs = new URLSearchParams();
    qs.set("format", format);
    qs.set("dedup", String(dedup));
    if (q !== undefined && q.trim().length > 0) {
      qs.set("q", q.trim());
    }

    const response = await fetch(`/api/v1/export?${qs.toString()}`, {
      headers: { "X-API-Key": this.apiKey }
    });
    if (!response.ok) {
      throw new ApiClientError(response.status, `Export failed (HTTP ${response.status})`);
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `pulselog_export.${format}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }
}

export async function streamLiveLogs(
  apiKey: string,
  filters: { service?: string; lane?: string; level?: string },
  callbacks: StreamCallbacks,
  signal: AbortSignal
): Promise<void> {
  const qs = new URLSearchParams();
  if (filters.service && filters.service.trim().length > 0) {
    qs.set("service", filters.service.trim());
  }
  if (filters.lane && filters.lane.trim().length > 0) {
    qs.set("lane", filters.lane.trim());
  }
  if (filters.level && filters.level.trim().length > 0) {
    qs.set("level", filters.level.trim());
  }

  const querySuffix = qs.toString().length > 0 ? `?${qs.toString()}` : "";

  try {
    const response = await fetch(`/api/v1/logs/stream${querySuffix}`, {
      headers: {
        "X-API-Key": apiKey,
        Accept: "text/event-stream"
      },
      signal
    });

    if (!response.ok || response.body === null) {
      throw new ApiClientError(
        response.status,
        `SSE stream failed (HTTP ${response.status})`
      );
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });

      const frames = buffer.split("\n\n");
      buffer = frames.pop() ?? "";

      for (const frame of frames) {
        let eventName = "message";
        const dataLines: string[] = [];

        for (const rawLine of frame.split("\n")) {
          const line = rawLine.replace(/\r$/, "");
          if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trim());
          }
        }

        const payload = dataLines.join("\n");
        if (payload.length === 0) {
          continue;
        }

        if (eventName === "log") {
          const parsed = JSON.parse(payload) as LiveLogEvent;
          callbacks.onLog(parsed);
        } else if (eventName === "lagged" && callbacks.onLagged) {
          const skipped = Number.parseInt(payload, 10);
          if (!Number.isNaN(skipped)) {
            callbacks.onLagged(skipped);
          }
        }
      }
    }
  } catch (err) {
    if (signal.aborted) {
      return;
    }
    const wrapped = err instanceof Error ? err : new Error(String(err));
    callbacks.onError?.(wrapped);
  }
}
