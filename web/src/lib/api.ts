import type { FleetSnapshot, SharedBan } from "./types";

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

  removeBan(prefix: string): Promise<{ removed: boolean; prefix: string }> {
    return this.request<{ removed: boolean; prefix: string }>(
      "/api/v1/bans/remove",
      "POST",
      { prefix }
    );
  }

  sendNodeCommand(
    nodeName: string,
    action: "panic" | "resume"
  ): Promise<{ queued: boolean; node: string }> {
    return this.request<{ queued: boolean; node: string }>(
      `/api/v1/nodes/${encodeURIComponent(nodeName)}/command`,
      "POST",
      { action }
    );
  }
}
