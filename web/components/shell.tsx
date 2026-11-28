"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/lib/auth";
import { useLocaleState, useT } from "@/lib/i18n";
export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname(); const router = useRouter(); const { t } = useT(); const { logout, session, ready } = useAuth();
  if (ready && !session && !path.startsWith("/login") && !path.startsWith("/register")) { router.replace("/login"); return null; }
  const links = [["/dashboard", t.overview], ["/dashboard/sites/new", t.addSite], ["/dashboard/settings", "Thành viên & API key"], ["/dashboard/settings?tab=rules", "WAF · Quy tắc"], ["/dashboard/settings?tab=billing", "Thanh toán · Cảnh báo"]];
  return <div className="shell"><aside className="sidebar" aria-label="Điều hướng chính"><Link className="brand" href="/dashboard">◈ WAF Console</Link>{links.map(([href,label])=><Link key={href} className="navlink" aria-current={path===href.split("?")[0]?"page":undefined} href={href}>{label}</Link>)}<div style={{flex:1}}/><button className="navlink" onClick={async()=>{await logout();router.replace("/login")}}>{t.logout}</button></aside><div className="main"><header className="topbar"><strong>Control plane</strong><div className="row"><span className="muted">{session?.role ?? ""}</span><LanguageSwitch/></div></header><main className="content">{children}</main></div></div>;
}
function LanguageSwitch(){const {locale,setLocale}=useLocaleState();return <button className="btn secondary" aria-label="Switch language" onClick={()=>setLocale(locale==="vi"?"en":"vi")}>{locale.toUpperCase()}</button>;}
