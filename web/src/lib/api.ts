import type {
  FleetSnapshot,
  GeoShieldPolicy,
  NodeCommandAction,
  SharedBan,
  WhitelistEntry,
} from "./types";

export class AuthError extends Error {
  constructor(message = "Invalid or expired Hub token") {
    super(message);
    this.name = "AuthError";
  }
}

export class FleetAPI {
  private readonly baseURL: string;
  private readonly token: string;

  constructor(token: string, baseURL = "") {
    this.token = token.trim();
    this.baseURL = baseURL.trim().replace(/\/+$/, "");
  }

  private async request<T>(
    path: string,
    method: "GET" | "POST" = "GET",
    body?: unknown
  ): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const res = await fetch(`${this.baseURL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store",
    });

    if (res.status === 401) {
      throw new AuthError();
    }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const parsed = (await res.json()) as { error?: string };
        if (parsed.error) msg = parsed.error;
      } catch {
        // Ignore non-JSON error bodies.
      }
      throw new Error(msg);
    }
    return (await res.json()) as T;
  }

  snapshot(): Promise<FleetSnapshot> {
    return this.request<FleetSnapshot>("/api/v1/snapshot");
  }

  addBan(prefix: string, ttlSeconds: number, reason: string): Promise<SharedBan> {
    return this.request<SharedBan>("/api/v1/bans", "POST", {
      prefix: prefix.trim(),
      ttl_seconds: ttlSeconds,
      reason: reason.trim(),
    });
  }

  bulkAddBan(
    prefixes: string[],
    ttlSeconds: number,
    reason: string
  ): Promise<{ added: number; invalid?: string[] }> {
    return this.request<{ added: number; invalid?: string[] }>(
      "/api/v1/bans/bulk",
      "POST",
      {
        prefixes,
        ttl_seconds: ttlSeconds,
        reason: reason.trim(),
      }
    );
  }

  removeBan(prefix: string): Promise<{ removed: boolean; prefix: string }> {
    return this.request<{ removed: boolean; prefix: string }>(
      "/api/v1/bans/remove",
      "POST",
      { prefix }
    );
  }

  addWhitelist(prefix: string, reason: string): Promise<WhitelistEntry> {
    return this.request<WhitelistEntry>("/api/v1/whitelist", "POST", {
      prefix: prefix.trim(),
      reason: reason.trim(),
    });
  }

  removeWhitelist(prefix: string): Promise<{ removed: boolean; prefix: string }> {
    return this.request<{ removed: boolean; prefix: string }>(
      "/api/v1/whitelist/remove",
      "POST",
      { prefix }
    );
  }

  sendNodeCommand(
    nodeName: string,
    action: NodeCommandAction
  ): Promise<{ queued: boolean; node: string }> {
    return this.request<{ queued: boolean; node: string }>(
      `/api/v1/nodes/${encodeURIComponent(nodeName)}/command`,
      "POST",
      { action }
    );
  }

  sendBulkNodeCommand(
    action: NodeCommandAction
  ): Promise<{ queued: number; action: string }> {
    return this.request<{ queued: number; action: string }>(
      "/api/v1/nodes/all/command",
      "POST",
      { action }
    );
  }

  setGeoShield(
    allowedCountries: string[],
    allowedASNs: number[],
    ttlSeconds: number,
    reason: string
  ): Promise<GeoShieldPolicy> {
    return this.request<GeoShieldPolicy>("/api/v1/geoshield", "POST", {
      allowed_countries: allowedCountries,
      allowed_asns: allowedASNs,
      ttl_seconds: ttlSeconds,
      reason: reason.trim(),
    });
  }

  disableGeoShield(): Promise<{ active: boolean }> {
    return this.request<{ active: boolean }>("/api/v1/geoshield/disable", "POST");
  }

  async downloadPCAP(id: string, filename: string): Promise<void> {
    const res = await fetch(
      `${this.baseURL}/api/v1/pcaps/${encodeURIComponent(id)}`,
      {
        method: "GET",
        headers: { Authorization: `Bearer ${this.token}` },
        cache: "no-store",
      }
    );
    if (res.status === 401) {
      throw new AuthError();
    }
    if (!res.ok) {
      throw new Error(`PCAP download failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || `${id}.pcap`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async streamEvents(
    onEvent: (eventName: string) => void,
    onStatus: (connected: boolean) => void,
    signal: AbortSignal
  ): Promise<void> {
    try {
      const res = await fetch(`${this.baseURL}/api/v1/events`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.token}`,
          Accept: "text/event-stream",
        },
        cache: "no-store",
        signal,
      });
      if (!res.ok || !res.body) {
        onStatus(false);
        return;
      }
      onStatus(true);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (!signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let idx = buf.indexOf("\n\n");
        while (idx !== -1) {
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          const evLine = frame
            .split("\n")
            .find((l) => l.startsWith("event:"));
          if (evLine) {
            const name = evLine.slice(6).trim();
            if (name && name !== "connected") {
              onEvent(name);
            }
          }
          idx = buf.indexOf("\n\n");
        }
      }
    } catch {
      // Abort or transient network error; caller falls back to polling.
    } finally {
      onStatus(false);
    }
  }
}
