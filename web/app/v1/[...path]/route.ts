import { NextRequest, NextResponse } from "next/server";
async function forward(request: NextRequest) {
  const base = process.env.CP_API_URL || "http://127.0.0.1:8080";
  const target = new URL(request.nextUrl.pathname + request.nextUrl.search, base);
  const headers = new Headers(request.headers);
  headers.delete("host"); headers.delete("content-length");
  const csrf = request.cookies.get("csrf_token")?.value;
  if (csrf && request.method !== "GET" && request.method !== "HEAD") headers.set("X-CSRF-Token", csrf);
  const upstream = await fetch(target, { method: request.method, headers, body: ["GET", "HEAD"].includes(request.method) ? undefined : await request.arrayBuffer(), redirect: "manual", cache: "no-store" });
  const out = new NextResponse(upstream.body, { status: upstream.status });
  upstream.headers.forEach((value, key) => { if (!new Set(["connection", "transfer-encoding", "content-encoding", "content-length", "set-cookie"]).has(key.toLowerCase())) out.headers.set(key, value); });
  const setCookies = upstream.headers.getSetCookie?.() ?? [];
  for (const cookie of setCookies) out.headers.append("set-cookie", cookie);
  return out;
}
export const GET = forward; export const POST = forward; export const PUT = forward; export const PATCH = forward; export const DELETE = forward; export const OPTIONS = forward;
