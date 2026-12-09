import { afterEach, describe, expect, it, vi } from "vitest";
import { API_BASE, ApiError, apiFetch } from "./api";

describe("apiFetch", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  // Regression: ISSUE-003 — direct IPv4 API calls make Strict cookies cross-site from localhost.
  // Found by /qa on 2026-12-05
  // Report: .gstack/qa-reports/run-20261203T1548Z/qa-report-blacksignal-2026-12-03.md
  it("uses a same-origin API path so Strict auth cookies remain available", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await apiFetch("/api/v1/health");

    expect(API_BASE).toBe("");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/health");
  });

  it("includes the session cookie and disables cached API responses", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiFetch("/api/v1/health")).resolves.toEqual({ status: "ok" });
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: "include", cache: "no-store" });
  });

  it("adds JSON headers for request bodies", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", {
      status: 200,
      headers: { "content-type": "application/json" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await apiFetch("/api/v1/assets", { method: "POST", body: JSON.stringify({ hostname: "lab-1" }) });
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("content-type")).toBe("application/json");
  });

  it("surfaces the API detail and HTTP status", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "Insufficient permissions" }), {
      status: 403,
      headers: { "content-type": "application/json" },
    })));

    await expect(apiFetch("/api/v1/admin")).rejects.toMatchObject({
      name: "ApiError",
      message: "Insufficient permissions",
      status: 403,
    } satisfies Partial<ApiError>);
  });

  it("returns undefined for no-content responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
    await expect(apiFetch("/api/v1/auth/logout", { method: "POST" })).resolves.toBeUndefined();
  });

  it("uses a safe message when the backend cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("network details must not leak")));
    const error = await apiFetch("/api/v1/dashboard").catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 0 });
    expect((error as Error).message).toMatch(/backend is running/);
    expect((error as Error).message).not.toContain("network details");
  });
});
