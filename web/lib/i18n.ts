"use client";
import { createContext, useContext } from "react";
export type Locale = "vi" | "en";
export const messages = {
  vi: { overview: "Tổng quan", sites: "Website", addSite: "Thêm website", security: "Sự kiện bảo mật", monitor: "Chế độ monitor", applying: "Đang áp dụng trên", noData: "Chưa có dữ liệu", signIn: "Đăng nhập", register: "Tạo tài khoản", email: "Email", password: "Mật khẩu", logout: "Đăng xuất", requestId: "Mã yêu cầu", unsupported: "API chưa được cung cấp ở backend hiện tại", analytics: "Phân tích", create: "Tạo website", next: "Tiếp tục", back: "Quay lại", domain: "Tên miền", origin: "Địa chỉ máy chủ gốc", name: "Tên website", verify: "Xác minh DNS", protection: "Mức bảo vệ", review: "Kiểm tra", save: "Lưu", loading: "Đang tải…", range: "24 giờ qua" },
  en: { overview: "Overview", sites: "Websites", addSite: "Add website", security: "Security events", monitor: "Monitor mode", applying: "Applying on", noData: "No data yet", signIn: "Sign in", register: "Create account", email: "Email", password: "Password", logout: "Sign out", requestId: "Request ID", unsupported: "This API is not available in the current backend", analytics: "Analytics", create: "Create website", next: "Continue", back: "Back", domain: "Domain", origin: "Origin URL", name: "Website name", verify: "Verify DNS", protection: "Protection level", review: "Review", save: "Save", loading: "Loading…", range: "Last 24 hours" },
} as const;
const LocaleContext = createContext<{ locale: Locale; setLocale: (v: Locale) => void }>({ locale: "vi", setLocale: () => {} });
export const LocaleProvider = LocaleContext.Provider;
export function useT() { const { locale } = useContext(LocaleContext); return { t: messages[locale], locale }; }
export function useLocaleState() { return useContext(LocaleContext); }
