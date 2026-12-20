import {
  keychainDeleteRefreshToken,
  keychainGetRefreshToken,
  keychainSetRefreshToken,
} from "./desktop";

const API_URL_STORAGE_KEY = "codeshield_api_url";
const DEFAULT_API_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

let inMemoryAccessToken: string | null = null;

export function getApiBaseUrl(): string {
  return (localStorage.getItem(API_URL_STORAGE_KEY) || DEFAULT_API_URL).replace(/\/+$/, "");
}

export function setApiBaseUrl(url: string): void {
  localStorage.setItem(API_URL_STORAGE_KEY, url.trim().replace(/\/+$/, ""));
}

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export async function saveTokens(accessToken: string, refreshToken: string): Promise<void> {
  inMemoryAccessToken = accessToken;
  await keychainSetRefreshToken(refreshToken);
}

export async function clearTokens(): Promise<void> {
  inMemoryAccessToken = null;
  await keychainDeleteRefreshToken();
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function tryRefresh(): Promise<boolean> {
  const refreshToken = await keychainGetRefreshToken();
  if (!refreshToken) return false;
  try {
    const resp = await fetch(`${getApiBaseUrl()}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    if (!resp.ok) {
      await clearTokens();
      return false;
    }
    const data = await resp.json();
    await saveTokens(data.access_token, data.refresh_token);
    return true;
  } catch {
    return false;
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (inMemoryAccessToken) {
    headers.set("Authorization", `Bearer ${inMemoryAccessToken}`);
  }
  if (!(options.body instanceof FormData) && options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let resp: Response;
  try {
    resp = await fetch(`${getApiBaseUrl()}${path}`, {
      ...options,
      headers,
    });
  } catch {
    throw new ApiError(
      0,
      "backend_unreachable",
      `Cannot reach the CodeShield backend at ${getApiBaseUrl()}. Start the backend with \`docker compose up\`.`
    );
  }

  if (resp.status === 401 && retryOn401 && !path.startsWith("/auth/")) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      return apiRequest<T>(path, options, false);
    }
  }

  if (!resp.ok) {
    let code = "request_failed";
    let message = `Request failed (HTTP ${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail && typeof body.detail === "object") {
        code = body.detail.code || code;
        message = body.detail.message || message;
      } else if (typeof body?.detail === "string") {
        message = body.detail;
      }
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(resp.status, code, message);
  }

  return (await resp.json()) as T;
}

export async function apiDownloadBlob(path: string, filename: string): Promise<void> {
  const headers = new Headers();
  if (inMemoryAccessToken) {
    headers.set("Authorization", `Bearer ${inMemoryAccessToken}`);
  }
  const resp = await fetch(`${getApiBaseUrl()}${path}`, { headers });
  if (!resp.ok) {
    throw new ApiError(resp.status, "download_failed", `Download failed (HTTP ${resp.status})`);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
