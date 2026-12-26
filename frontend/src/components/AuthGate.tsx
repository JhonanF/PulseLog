import { useState, type FormEvent } from "react";
import { ArrowRight } from "lucide-react";

import { ApiClientError, PulseApiClient } from "../services/api";

interface AuthGateProps {
  onAuthenticated: (apiKey: string) => void;
}

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [apiKey, setApiKey] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = apiKey.trim();
    if (trimmed.length === 0) {
      setError("Enter a valid API key with read or admin scope.");
      return;
    }

    setChecking(true);
    setError(null);
    try {
      const client = new PulseApiClient(trimmed);
      await client.getOverview("15m");
      onAuthenticated(trimmed);
    } catch (err) {
      if (err instanceof ApiClientError && (err.status === 401 || err.status === 403)) {
        setError("Key rejected. Verify validity and read/admin scope.");
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("Unable to reach the PulseLog endpoint.");
      }
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#09090b] px-4">
      <div className="w-full max-w-[380px] rounded-md border border-[#222226] bg-[#111114] p-7">
        <div className="mb-7 flex items-center gap-2.5">
          <svg
            viewBox="0 0 20 20"
            className="h-5 w-5 text-[#f4f4f5]"
            fill="none"
            aria-hidden="true"
          >
            <rect x="2" y="9" width="3" height="8" rx="0.75" fill="currentColor" opacity="0.45" />
            <rect x="7" y="4" width="3" height="13" rx="0.75" fill="currentColor" />
            <rect x="12" y="7" width="3" height="10" rx="0.75" fill="currentColor" opacity="0.7" />
            <rect x="17" y="11" width="2" height="6" rx="0.5" fill="currentColor" opacity="0.35" />
          </svg>
          <span className="text-sm font-semibold tracking-tight text-[#f4f4f5]">PulseLog</span>
          <span className="ml-auto font-mono text-[11px] text-[#71717a]">local</span>
        </div>

        <div className="mb-5">
          <h1 className="text-[15px] font-medium tracking-tight text-[#f4f4f5]">
            Sign in to console
          </h1>
          <p className="mt-1 text-xs text-[#71717a]">
            Authenticate with a scoped read or admin API key.
          </p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div>
            <label
              htmlFor="pulselog-api-key"
              className="mb-1.5 block text-xs font-medium text-[#a1a1aa]"
            >
              API key
            </label>
            <input
              id="pulselog-api-key"
              type="password"
              autoComplete="off"
              autoFocus
              placeholder="pl_live_..."
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="w-full rounded border border-[#27272a] bg-[#09090b] px-3 py-2 font-mono text-xs text-[#f4f4f5] placeholder:text-[#52525b] focus:border-[#71717a] focus:outline-none"
            />
          </div>

          {error !== null && (
            <div className="rounded border border-[#e5484d]/30 bg-[#e5484d]/10 px-3 py-2 text-xs text-[#ff8a8e]">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={checking}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded bg-[#f4f4f5] px-4 py-2 text-xs font-medium text-[#09090b] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-55"
          >
            <span>{checking ? "Verifying..." : "Continue"}</span>
            {!checking && <ArrowRight className="h-3.5 w-3.5" />}
          </button>
        </form>

        <p className="mt-6 border-t border-[#1e1e22] pt-4 text-[11px] leading-relaxed text-[#71717a]">
          SHA-256 constant-time verification. Stored strictly in{" "}
          <span className="font-mono text-[#a1a1aa]">sessionStorage</span>.
        </p>
      </div>
    </div>
  );
}
