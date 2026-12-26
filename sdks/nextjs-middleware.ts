export type PulseLogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR" | "FATAL";

export interface PulseLogEvent {
  ts_ms?: number;
  service: string;
  env?: string;
  level: PulseLogLevel;
  method?: string;
  path?: string;
  status_code?: number;
  latency_ms?: number;
  trace_id?: string;
  user_ref?: string;
  ip?: string;
  message: string;
  stacktrace?: string;
  [key: string]: string | number | boolean | undefined;
}

export interface PulseLogClientConfig {
  url: string;
  apiKey: string;
  batchSize?: number;
  flushIntervalMs?: number;
  maxQueueSize?: number;
  timeoutMs?: number;
}

export class PulseLogBatcher {
  private readonly url: string;
  private readonly apiKey: string;
  private readonly batchSize: number;
  private readonly flushIntervalMs: number;
  private readonly maxQueueSize: number;
  private readonly timeoutMs: number;
  private queue: PulseLogEvent[] = [];
  private timer: ReturnType<typeof setTimeout> | null = null;
  private flushing = false;

  constructor(config: PulseLogClientConfig) {
    this.url = config.url.replace(/\/+$/, "");
    this.apiKey = config.apiKey;
    this.batchSize = Math.max(1, config.batchSize ?? 50);
    this.flushIntervalMs = Math.max(200, config.flushIntervalMs ?? 2000);
    this.maxQueueSize = Math.max(this.batchSize, config.maxQueueSize ?? 500);
    this.timeoutMs = Math.max(100, config.timeoutMs ?? 800);
  }

  public log(event: PulseLogEvent): void {
    if (this.queue.length >= this.maxQueueSize) {
      return;
    }

    this.queue.push({
      ...event,
      ts_ms: event.ts_ms ?? Date.now()
    });

    if (this.queue.length >= this.batchSize) {
      void this.flush();
      return;
    }

    if (this.timer === null) {
      this.timer = setTimeout(() => {
        this.timer = null;
        void this.flush();
      }, this.flushIntervalMs);
    }
  }

  public async flush(): Promise<void> {
    if (this.flushing || this.queue.length === 0) {
      return;
    }
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }

    this.flushing = true;
    const batch = this.queue.splice(0, this.batchSize);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      await fetch(`${this.url}/api/v1/ingest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": this.apiKey
        },
        body: JSON.stringify({ events: batch }),
        signal: controller.signal
      });
    } catch {
      // Observability must never degrade the host application.
    } finally {
      clearTimeout(timeout);
      this.flushing = false;
    }

    if (this.queue.length >= this.batchSize) {
      void this.flush();
    }
  }
}

let defaultBatcher: PulseLogBatcher | null = null;

function getDefaultBatcher(): PulseLogBatcher | null {
  if (defaultBatcher !== null) {
    return defaultBatcher;
  }
  const url = process.env.PULSELOG_URL;
  const apiKey = process.env.PULSELOG_API_KEY;
  if (!url || !apiKey) {
    return null;
  }
  defaultBatcher = new PulseLogBatcher({ url, apiKey });
  return defaultBatcher;
}

export function logToPulse(event: PulseLogEvent): void {
  const batcher = getDefaultBatcher();
  if (batcher !== null) {
    batcher.log(event);
  }
}

export async function flushPulseLogs(): Promise<void> {
  const batcher = getDefaultBatcher();
  if (batcher !== null) {
    await batcher.flush();
  }
}
