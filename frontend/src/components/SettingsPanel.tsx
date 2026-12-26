import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Check, Copy, Send, Trash2 } from "lucide-react";

import { PulseApiClient } from "../services/api";
import type {
  AlertConditionType,
  AlertHistoryRow,
  AlertRuleRow,
  ApiKeyRecord,
  ApiScope
} from "../types/api";

interface SettingsPanelProps {
  client: PulseApiClient;
}

export function SettingsPanel({ client }: SettingsPanelProps) {
  const [rules, setRules] = useState<AlertRuleRow[]>([]);
  const [history, setHistory] = useState<AlertHistoryRow[]>([]);
  const [keys, setKeys] = useState<ApiKeyRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [newRawKey, setNewRawKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const [ruleName, setRuleName] = useState("");
  const [ruleService, setRuleService] = useState("");
  const [ruleCondition, setRuleCondition] = useState<AlertConditionType>("error_count");
  const [ruleThreshold, setRuleThreshold] = useState("5");
  const [ruleWebhook, setRuleWebhook] = useState("");

  const [keyName, setKeyName] = useState("");
  const [keyScope, setKeyScope] = useState<ApiScope>("ingest");

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [r, h, k] = await Promise.all([
        client.listAlerts(),
        client.listAlertHistory(30),
        client.listKeys()
      ]);
      setRules(r);
      setHistory(h);
      setKeys(k);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Admin scope is required to manage alerts and API keys."
      );
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleCreateRule(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const threshold = Number.parseFloat(ruleThreshold);
    if (Number.isNaN(threshold) || threshold <= 0) {
      setError("Threshold must be a positive number.");
      return;
    }
    try {
      await client.createAlert({
        name: ruleName.trim(),
        service: ruleService.trim().length > 0 ? ruleService.trim() : undefined,
        condition_type: ruleCondition,
        threshold,
        window_sec: 60,
        cooldown_sec: 300,
        webhook_url: ruleWebhook.trim()
      });
      setRuleName("");
      setRuleService("");
      setRuleWebhook("");
      setNotice("Alert rule saved.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create alert rule.");
    }
  }

  async function handleTestRule(id: string) {
    setError(null);
    setNotice(null);
    try {
      const res = await client.testAlert(id);
      if (res.delivered) {
        setNotice("Test webhook delivered.");
      } else {
        setError(res.error ?? "Webhook delivery failed.");
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Test delivery failed.");
    }
  }

  async function handleDeleteRule(id: string) {
    setError(null);
    try {
      await client.deleteAlert(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete rule.");
    }
  }

  async function handleCreateKey(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setNewRawKey(null);
    setCopiedKey(false);
    try {
      const created = await client.createKey(keyName.trim(), keyScope);
      setKeyName("");
      setNewRawKey(created.raw_key);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create API key.");
    }
  }

  async function handleCopyNewKey() {
    if (newRawKey === null) {
      return;
    }
    await navigator.clipboard.writeText(newRawKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 1800);
  }

  async function handleRevokeKey(id: string) {
    setError(null);
    try {
      await client.revokeKey(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke API key.");
    }
  }

  return (
    <div className="space-y-4">
      {error !== null && (
        <div className="rounded border border-[#e5484d]/30 bg-[#e5484d]/10 px-3.5 py-2 text-xs text-[#ff8a8e]">
          {error}
        </div>
      )}
      {notice !== null && (
        <div className="rounded border border-[#30a46c]/30 bg-[#30a46c]/10 px-3.5 py-2 text-xs text-[#66d9a3]">
          {notice}
        </div>
      )}

      <section className="rounded-md border border-[#202024] bg-[#111114]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1c1c20] px-4 py-3">
          <div>
            <h2 className="text-[13px] font-medium text-[#f4f4f5]">Alert rules &amp; webhooks</h2>
            <p className="mt-0.5 text-xs text-[#71717a]">
              Telegram, Discord, or HMAC-SHA256 webhook routing
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-[#71717a]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#30a46c]" />
            DNS SSRF guard active
          </span>
        </div>

        <div className="p-4">
          <form
            onSubmit={(e) => void handleCreateRule(e)}
            className="mb-4 grid gap-3 rounded border border-[#1e1e22] bg-[#09090b] p-3.5 sm:grid-cols-2 lg:grid-cols-6"
          >
            <label className="block space-y-1">
              <span className="text-[11px] text-[#71717a]">Rule name</span>
              <input
                required
                placeholder="Checkout 5xx spike"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px] text-[#71717a]">Service</span>
              <input
                placeholder="all services"
                value={ruleService}
                onChange={(e) => setRuleService(e.target.value)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 font-mono text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px] text-[#71717a]">Condition</span>
              <select
                value={ruleCondition}
                onChange={(e) => setRuleCondition(e.target.value as AlertConditionType)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 font-mono text-xs text-[#f4f4f5] focus:border-[#52525b] focus:outline-none"
              >
                <option value="error_count">error_count</option>
                <option value="error_rate">error_rate (%)</option>
                <option value="latency_p95">latency_p95 (ms)</option>
                <option value="security_count">security_count</option>
                <option value="secret_leak">secret_leak</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-[11px] text-[#71717a]">Threshold</span>
              <input
                required
                type="number"
                min="1"
                step="any"
                value={ruleThreshold}
                onChange={(e) => setRuleThreshold(e.target.value)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 font-mono text-xs tabular-nums text-[#f4f4f5] focus:border-[#52525b] focus:outline-none"
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px] text-[#71717a]">Webhook URL</span>
              <input
                required
                placeholder="https://discord.com/api/webhooks/..."
                value={ruleWebhook}
                onChange={(e) => setRuleWebhook(e.target.value)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 font-mono text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
              />
            </label>

            <div className="flex items-end">
              <button
                type="submit"
                className="w-full rounded bg-[#f4f4f5] px-3 py-1.5 text-xs font-medium text-[#09090b] transition hover:bg-white"
              >
                Add rule
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1c1c20] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
                <tr>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Rule</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Service</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Condition</th>
                  <th className="pb-2.5 pr-4 font-medium">Destination</th>
                  <th className="whitespace-nowrap pb-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
                {rules.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center font-sans text-xs text-[#52525b]">
                      No alert rules configured.
                    </td>
                  </tr>
                ) : (
                  rules.map((rule) => (
                    <tr key={rule.id} className="transition hover:bg-white/[0.02]">
                      <td className="whitespace-nowrap py-2.5 pr-4 font-sans text-xs font-medium text-[#f4f4f5]">
                        {rule.name}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-4 text-[#a1a1aa]">
                        {rule.service ?? "all"}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-4 text-[#d4d4d8]">
                        {rule.condition_type} &gt;= {rule.threshold} ({rule.window_sec}s)
                      </td>
                      <td
                        className="max-w-xs truncate py-2.5 pr-4 text-[#71717a]"
                        title={rule.webhook_url}
                      >
                        {rule.webhook_url}
                      </td>
                      <td className="whitespace-nowrap py-2.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleTestRule(rule.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#09090b] px-2 py-1 text-[10px] text-[#d4d4d8] transition hover:border-[#3f3f46] hover:text-white"
                          >
                            <Send className="h-3 w-3" /> Test
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteRule(rule.id)}
                            className="rounded border border-[#27272a] bg-[#09090b] p-1 text-[#a1a1aa] transition hover:border-[#e5484d]/50 hover:text-[#e5484d]"
                            title="Delete rule"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {history.length > 0 && (
            <div className="mt-5 border-t border-[#1c1c20] pt-4">
              <h3 className="mb-2.5 text-xs font-medium text-[#a1a1aa]">
                Recent deliveries ({history.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#1c1c20] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
                    <tr>
                      <th className="whitespace-nowrap pb-2 pr-3 font-medium">Status</th>
                      <th className="pb-2 pr-3 font-medium">Summary</th>
                      <th className="whitespace-nowrap pb-2 text-right font-medium">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
                    {history.map((h) => (
                      <tr key={h.id}>
                        <td className="whitespace-nowrap py-2 pr-3">
                          <span
                            className={`inline-flex items-center gap-1.5 ${
                              h.delivered ? "text-[#30a46c]" : "text-[#e5484d]"
                            }`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${
                                h.delivered ? "bg-[#30a46c]" : "bg-[#e5484d]"
                              }`}
                            />
                            {h.delivered ? "delivered" : "failed"}
                          </span>
                        </td>
                        <td className="py-2 pr-3 text-[#d4d4d8]">
                          <div>{h.summary}</div>
                          {h.error_msg !== null && (
                            <div className="mt-0.5 text-[10px] text-[#e5484d]">{h.error_msg}</div>
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2 text-right text-[#71717a]">
                          {new Date(h.ts_ms).toLocaleTimeString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="rounded-md border border-[#202024] bg-[#111114]">
        <div className="border-b border-[#1c1c20] px-4 py-3">
          <h2 className="text-[13px] font-medium text-[#f4f4f5]">Scoped API keys</h2>
          <p className="mt-0.5 text-xs text-[#71717a]">
            Stored exclusively as SHA-256 hashes and verified in constant time
          </p>
        </div>

        <div className="p-4">
          <form
            onSubmit={(e) => void handleCreateKey(e)}
            className="mb-4 flex flex-wrap items-end gap-3 rounded border border-[#1e1e22] bg-[#09090b] p-3.5"
          >
            <label className="min-w-[220px] flex-1 space-y-1">
              <span className="text-[11px] text-[#71717a]">Key label</span>
              <input
                required
                placeholder="nextjs-prod-ingest"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#52525b] focus:outline-none"
              />
            </label>

            <label className="w-36 space-y-1">
              <span className="text-[11px] text-[#71717a]">Scope</span>
              <select
                value={keyScope}
                onChange={(e) => setKeyScope(e.target.value as ApiScope)}
                className="w-full rounded border border-[#27272a] bg-[#111114] px-2.5 py-1.5 font-mono text-xs text-[#f4f4f5] focus:border-[#52525b] focus:outline-none"
              >
                <option value="ingest">ingest</option>
                <option value="read">read</option>
                <option value="admin">admin</option>
              </select>
            </label>

            <button
              type="submit"
              className="rounded bg-[#f4f4f5] px-4 py-1.5 text-xs font-medium text-[#09090b] transition hover:bg-white"
            >
              Generate key
            </button>
          </form>

          {newRawKey !== null && (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded border border-[#e5a00d]/40 bg-[#e5a00d]/10 px-4 py-3">
              <div className="min-w-0">
                <p className="text-[11px] font-medium text-[#f5c451]">
                  Copy this key now — it cannot be retrieved again:
                </p>
                <code className="mt-1 block truncate font-mono text-xs text-white">{newRawKey}</code>
              </div>
              <button
                type="button"
                onClick={() => void handleCopyNewKey()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[#27272a] bg-[#09090b] px-3 py-1.5 text-xs font-medium text-[#f4f4f5] transition hover:border-[#3f3f46]"
              >
                {copiedKey ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#30a46c]" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5 text-[#a1a1aa]" /> Copy secret
                  </>
                )}
              </button>
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1c1c20] font-mono text-[10px] uppercase tracking-wider text-[#71717a]">
                <tr>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Name</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Prefix</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Scope</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Created</th>
                  <th className="whitespace-nowrap pb-2.5 pr-4 font-medium">Status</th>
                  <th className="whitespace-nowrap pb-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c1c20] font-mono text-[11px] tabular-nums">
                {keys.map((k) => {
                  const revoked = k.revoked_at_ms !== null;
                  return (
                    <tr key={k.id} className="transition hover:bg-white/[0.02]">
                      <td className="whitespace-nowrap py-2.5 pr-4 font-sans text-xs font-medium text-[#f4f4f5]">
                        {k.name}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-4 text-[#71717a]">
                        {k.key_prefix}…
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-4 text-[#d4d4d8]">{k.scopes}</td>
                      <td className="whitespace-nowrap py-2.5 pr-4 text-[#71717a]">
                        {new Date(k.created_at_ms).toLocaleDateString()}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-4">
                        <span
                          className={`inline-flex items-center gap-1.5 ${
                            revoked ? "text-[#71717a]" : "text-[#30a46c]"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              revoked ? "bg-[#52525b]" : "bg-[#30a46c]"
                            }`}
                          />
                          {revoked ? "revoked" : "active"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap py-2.5 text-right">
                        {!revoked && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeKey(k.id)}
                            className="rounded border border-[#27272a] bg-[#09090b] px-2.5 py-1 text-[10px] text-[#a1a1aa] transition hover:border-[#e5484d]/50 hover:text-[#e5484d]"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
