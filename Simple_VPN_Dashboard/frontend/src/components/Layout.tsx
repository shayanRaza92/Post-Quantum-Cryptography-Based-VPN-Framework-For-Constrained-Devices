import clsx from "clsx";
import { Gauge, LogOut, ScrollText, Settings, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { useLive } from "../lib/live";
import { SuiteBadge, Status } from "./ui";

const NAV = [
  { to: "/", label: "Overview", Icon: Gauge, end: true },
  { to: "/logs", label: "Logs", Icon: ScrollText },
  { to: "/settings", label: "Settings", Icon: Settings },
];

export function Layout({ children, onLogout }: { children: ReactNode; onLogout: () => void }) {
  const live = useLive();
  const gw = live.gateway;
  return (
    <div className="flex h-full">
      <aside className="flex w-56 shrink-0 flex-col border-r border-line bg-panel">
        <div className="flex items-center gap-2 px-4 py-4">
          <ShieldCheck className="size-5 text-accent" aria-hidden />
          <div>
            <div className="text-sm font-semibold">ESP32 VPN</div>
            <div className="text-xs text-ink-3">Classical · ML-KEM-512</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 px-2" aria-label="Main">
          {NAV.map(({ to, label, Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => clsx("flex items-center gap-2.5 rounded-md px-3 py-2 text-sm",
              isActive ? "bg-raised text-ink" : "text-ink-2 hover:bg-raised/60 hover:text-ink")}>
              <Icon className="size-4" aria-hidden />{label}
            </NavLink>
          ))}
        </nav>
        <div className="space-y-2 border-t border-line px-4 py-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-ink-2">VPN</span>
            {gw ? (gw.running ? <Status tone="good">on</Status> : <Status tone="critical">off</Status>) : <span className="text-ink-3">…</span>}
          </div>
          <div className="flex items-center justify-between">
            <span className="text-ink-2">Mode</span><SuiteBadge suite={gw?.suite?.key} />
          </div>
          <div className="flex items-center justify-between">
            <span className="text-ink-2">Devices online</span><span className="tabular">{live.sessions.length}</span>
          </div>
          {!live.connected && <Status tone="warning">reconnecting…</Status>}
          <button onClick={onLogout} className="mt-1 flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-ink-2 hover:bg-raised hover:text-ink">
            <LogOut className="size-4" aria-hidden />Log out
          </button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-[1300px] px-6 py-6">{children}</div>
      </main>
    </div>
  );
}
