import type { paths } from "@/generated/api";

export type ApiProblem = { title?: string; detail?: string; code?: string; request_id?: string };
export type APIError = Error & { status?: number; requestId?: string };
export type Session = { access_token: string; tenant_id: string; role: string; csrf_token?: string };
let accessToken: string | null = null;
let csrfToken: string | null = null;
export const sessionToken = () => accessToken;
export const setSession = (session: Session | null) => {
  accessToken = session?.access_token ?? null;
  csrfToken = session?.csrf_token ?? null;
};

export async function api<T>(path: keyof paths | string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
  if (csrfToken && init.method && init.method !== "GET") headers.set("X-CSRF-Token", csrfToken);
  const response = await fetch(path, { ...init, headers, credentials: "include", cache: "no-store" });
  if (response.status === 204) return undefined as T;
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err: APIError = Object.assign(new Error((payload as ApiProblem).detail || (payload as ApiProblem).title || `Request failed (${response.status})`), {});
    Object.assign(err, { status: response.status, requestId: (payload as ApiProblem).request_id });
    throw err;
  }
  return payload as T;
}

export async function refreshSession(): Promise<Session | null> {
  try {
    const s = await api<Session>("/v1/auth/refresh", { method: "POST" });
    setSession(s);
    return s;
  } catch { setSession(null); return null; }
}
