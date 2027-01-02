/**
 * cloudSignaling.ts — Zero-Dependency RealSafe Cloud Signaling Transport
 *
 * Connects @realsafe/sdk directly to RealSafe Cloud (/api/signal) using a
 * developer's rs_live_... / rs_test_... API key.
 * - Zero third-party dependencies (uses native fetch + AbortController)
 * - Adaptive polling (650ms while connecting, 30s once connected)
 * - Same-ms timestamp overlap protection + bounded signal ID deduplication
 * - Automatic 429 Retry-After / exponential backoff & clean unmount disposal
 */

export const DEFAULT_CLOUD_ENDPOINT = "https://realsafe-web.vercel.app";

export interface CloudSignalEnvelope {
  id: string;
  room: string;
  fromId: string;
  toId?: string;
  type: string;
  payload: any;
  timestamp: number;
}

export interface RealSafeCloudConfig {
  apiKey: string;
  room: string;
  peerId: string;
  endpoint?: string;
  pollIntervalMs?: number;
  connectedPollIntervalMs?: number;
  fetchImpl?: typeof fetch;
  onSignal?: (signal: CloudSignalEnvelope) => Promise<void> | void;
  onPeersChange?: (peers: string[]) => void;
  onError?: (error: Error) => void;
}

export class RealSafeCloudError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(message: string, status: number, code = "CLOUD_SIGNAL_ERROR") {
    super(message);
    this.name = "RealSafeCloudError";
    this.status = status;
    this.code = code;
  }
}

export class RealSafeCloudSignal {
  private readonly apiKey: string;
  private readonly room: string;
  private readonly peerId: string;
  private readonly endpoint: string;
  private readonly pollIntervalMs: number;
  private readonly connectedPollIntervalMs: number;
  private readonly fetchFn: typeof fetch;
  private onSignalHandler?: (signal: CloudSignalEnvelope) => Promise<void> | void;
  private readonly onPeersChange?: (peers: string[]) => void;
  private readonly onError?: (error: Error) => void;

  private isRunning = false;
  private isConnected = false;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private activeAbort: AbortController | null = null;
  private sinceTimestamp = 0;
  private consecutiveFailures = 0;
  private seenSignalIds = new Set<string>();
  private lastPeersKey = "";

  constructor(config: RealSafeCloudConfig) {
    if (!config.apiKey || typeof config.apiKey !== "string") {
      throw new Error("RealSafeCloudSignal requires a valid 'apiKey'.");
    }
    if (!config.room || typeof config.room !== "string") {
      throw new Error("RealSafeCloudSignal requires a non-empty 'room'.");
    }
    if (!config.peerId || typeof config.peerId !== "string") {
      throw new Error("RealSafeCloudSignal requires a non-empty 'peerId'.");
    }

    this.apiKey = config.apiKey.trim();
    this.room = config.room.trim();
    this.peerId = config.peerId.trim();
    this.endpoint = (config.endpoint || DEFAULT_CLOUD_ENDPOINT).replace(/\/+$/, "");
    this.pollIntervalMs = Math.max(250, config.pollIntervalMs ?? 650);
    this.connectedPollIntervalMs = Math.max(500, config.connectedPollIntervalMs ?? 30_000);

    const resolvedFetch = config.fetchImpl || (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
    if (!resolvedFetch) {
      throw new Error("RealSafeCloudSignal requires a global fetch() implementation (Browser or Node 18+).");
    }
    this.fetchFn = resolvedFetch;
    this.onSignalHandler = config.onSignal;
    this.onPeersChange = config.onPeersChange;
    this.onError = config.onError;
  }

  public setConnected(connected: boolean): void {
    const changed = this.isConnected !== connected;
    this.isConnected = connected;
    if (changed && this.isRunning && !this.activeAbort) {
      // Immediately back off to 30s on connect, or poll right away on disconnect for fast recovery.
      this.scheduleNextPoll(connected ? this.connectedPollIntervalMs : 0);
    }
  }

  public async send(
    targetPeerId: string | undefined,
    type: string,
    payload: any
  ): Promise<{ ok: boolean; signalId?: string }> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10_000);

    try {
      const res = await this.fetchFn(`${this.endpoint}/api/signal`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": this.apiKey,
        },
        body: JSON.stringify({
          room: this.room,
          fromId: this.peerId,
          ...(targetPeerId ? { toId: targetPeerId } : {}),
          type,
          payload,
        }),
        signal: controller.signal,
      });

      const data = await res.json().catch(() => ({} as any));
      if (!res.ok) {
        const err = new RealSafeCloudError(
          data?.error || `RealSafe Cloud signal POST failed (${res.status})`,
          res.status,
          data?.code || (res.status === 403 ? "INVALID_API_KEY" : "CLOUD_SIGNAL_ERROR")
        );
        this.onError?.(err);
        throw err;
      }

      return { ok: true, signalId: data?.signalId };
    } finally {
      clearTimeout(timeoutId);
    }
  }

  public start(onSignal?: (signal: CloudSignalEnvelope) => Promise<void> | void): void {
    if (onSignal) {
      this.onSignalHandler = onSignal;
    }
    if (this.isRunning) return;
    this.isRunning = true;
    this.consecutiveFailures = 0;
    this.sinceTimestamp = Math.max(0, Date.now() - 10_000);
    this.scheduleNextPoll(0);
  }

  public stop(): void {
    this.isRunning = false;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
    this.seenSignalIds.clear();
  }

  private scheduleNextPoll(delayMs: number): void {
    if (!this.isRunning) return;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
    }
    this.pollTimer = setTimeout(() => {
      void this.pollOnce();
    }, delayMs);
  }

  public async pollOnce(): Promise<CloudSignalEnvelope[]> {
    const controller = new AbortController();
    this.activeAbort = controller;
    const timeoutId = setTimeout(() => controller.abort(), 10_000);
    let nextDelay = this.isConnected ? this.connectedPollIntervalMs : this.pollIntervalMs;

    try {
      const params = new URLSearchParams({
        room: this.room,
        deviceId: this.peerId,
        since: String(this.sinceTimestamp),
      });

      const res = await this.fetchFn(`${this.endpoint}/api/signal?${params.toString()}`, {
        method: "GET",
        headers: {
          "x-api-key": this.apiKey,
        },
        cache: "no-store",
        signal: controller.signal,
      });

      if (res.status === 429) {
        const retryAfter = parseInt(res.headers.get("retry-after") || "2", 10);
        this.consecutiveFailures++;
        nextDelay = Math.max(1000, (Number.isFinite(retryAfter) ? retryAfter : 2) * 1000);
        return [];
      }

      const data = await res.json().catch(() => ({} as any));
      if (!res.ok) {
        const err = new RealSafeCloudError(
          data?.error || `RealSafe Cloud poll failed (${res.status})`,
          res.status,
          data?.code || "CLOUD_POLL_ERROR"
        );
        this.onError?.(err);
        if (res.status === 401 || res.status === 403) {
          // Stop retrying permanently on invalid or revoked credentials.
          this.isRunning = false;
          return [];
        }
        this.consecutiveFailures++;
        nextDelay = Math.min(15_000, this.pollIntervalMs * Math.pow(2, Math.min(this.consecutiveFailures, 4)));
        return [];
      }

      this.consecutiveFailures = 0;

      if (Array.isArray(data?.peers) && this.onPeersChange) {
        const sorted = [...data.peers].sort();
        const key = sorted.join("|");
        if (key !== this.lastPeersKey) {
          this.lastPeersKey = key;
          this.onPeersChange(sorted);
        }
      }

      const incoming: CloudSignalEnvelope[] = Array.isArray(data?.signals) ? data.signals : [];
      const delivered: CloudSignalEnvelope[] = [];
      let maxTs = this.sinceTimestamp;

      for (const sig of incoming) {
        if (!sig || typeof sig.id !== "string" || this.seenSignalIds.has(sig.id)) {
          continue;
        }
        this.seenSignalIds.add(sig.id);
        if (this.seenSignalIds.size > 500) {
          const first = this.seenSignalIds.values().next().value;
          if (first) this.seenSignalIds.delete(first);
        }
        if (typeof sig.timestamp === "number" && sig.timestamp > maxTs) {
          maxTs = sig.timestamp;
        }
        delivered.push(sig);
        if (this.onSignalHandler) {
          await this.onSignalHandler(sig);
        }
      }

      if (maxTs > this.sinceTimestamp) {
        // Subtract 1ms so concurrent same-millisecond signals are never skipped; seenSignalIds deduplicates.
        this.sinceTimestamp = maxTs - 1;
      }

      return delivered;
    } catch (err: any) {
      if (err?.name !== "AbortError") {
        this.consecutiveFailures++;
        this.onError?.(err instanceof Error ? err : new Error(String(err)));
        nextDelay = Math.min(15_000, this.pollIntervalMs * Math.pow(2, Math.min(this.consecutiveFailures, 4)));
      }
      return [];
    } finally {
      clearTimeout(timeoutId);
      if (this.activeAbort === controller) {
        this.activeAbort = null;
      }
      if (this.isRunning) {
        this.scheduleNextPoll(nextDelay);
      }
    }
  }
}
