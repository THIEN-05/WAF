"use client";
import { useState } from "react";
import { AuthProvider } from "@/lib/auth";
import { QueryProvider } from "@/lib/query";
import { Locale, LocaleProvider } from "@/lib/i18n";
export function Providers({ children }: { children: React.ReactNode }) {
  const [locale, setLocale] = useState<Locale>("vi");
  return <LocaleProvider value={{ locale, setLocale }}><QueryProvider><AuthProvider>{children}</AuthProvider></QueryProvider></LocaleProvider>;
}
