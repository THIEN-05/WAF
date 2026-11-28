import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";
import { Providers } from "@/components/providers";
export const metadata: Metadata = { title: "WAF Control Plane", description: "Website protection dashboard" };
export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Read request headers so Next renders nonce-bearing scripts per request, not at build time.
  await headers();
  return <html lang="vi"><body><Providers>{children}</Providers></body></html>;
}
