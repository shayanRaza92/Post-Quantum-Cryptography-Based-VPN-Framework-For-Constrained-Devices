import clsx from "clsx";
import { AlertTriangle, CheckCircle2, Info, Loader2, OctagonAlert, X, XCircle } from "lucide-react";
import { useEffect, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { SUITE_LABEL } from "../lib/format";
import type { Job } from "../lib/types";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 max-w-3xl text-sm text-ink-2">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, subtitle, actions, children, className, pad = true }: {
  title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={clsx("rounded-lg border border-line bg-card", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3">
          <div>
            {title && <h2 className="text-sm font-semibold">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-2">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={clsx(pad && "p-4")}>{children}</div>
    </section>
  );
}

type Variant = "primary" | "secondary" | "danger" | "ghost";
export function Button({ variant = "secondary", busy, className, children, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean }) {
  return (
    <button {...rest} disabled={rest.disabled || busy}
      className={clsx("inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50",
        variant === "primary" && "bg-accent text-page hover:bg-[#a3b0ff]",
        variant === "secondary" && "border border-line bg-raised text-ink hover:bg-[#252b36]",
        variant === "danger" && "border border-critical/60 bg-critical/15 text-[#ff9a9a] hover:bg-critical/25",
        variant === "ghost" && "text-ink-2 hover:bg-raised hover:text-ink", className)}>
      {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function SuiteBadge({ suite }: { suite: string | null | undefined }) {
  if (!suite) return <span className="text-ink-3">–</span>;
  const ml = suite === "mlkem512";
  return (
    <span className={clsx("inline-flex items-center gap-1.5 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset",
      ml ? "bg-mlkem/10 text-[#f6a27a] ring-mlkem/40" : "bg-classical/10 text-[#8cbcf5] ring-classical/40")}>
      <span className={clsx("size-1.5 rounded-full", ml ? "bg-mlkem" : "bg-classical")} aria-hidden />
      {SUITE_LABEL[suite] ?? suite}
    </span>
  );
}

type Tone = "good" | "warning" | "serious" | "critical" | "info" | "neutral";
const TONE: Record<Tone, { cls: string; Icon: typeof Info }> = {
  good: { cls: "text-good-text", Icon: CheckCircle2 },
  warning: { cls: "text-warning", Icon: AlertTriangle },
  serious: { cls: "text-serious", Icon: AlertTriangle },
  critical: { cls: "text-[#ff7b7b]", Icon: OctagonAlert },
  info: { cls: "text-accent", Icon: Info },
  neutral: { cls: "text-ink-2", Icon: Info },
};
/** State is never colour alone: icon + label. */
export function Status({ tone, children }: { tone: Tone; children: ReactNode }) {
  const { cls, Icon } = TONE[tone];
  return <span className={clsx("inline-flex items-center gap-1 text-xs font-medium", cls)}><Icon className="size-3.5" aria-hidden />{children}</span>;
}

export function levelTone(level: string): Tone {
  return level === "error" ? "critical" : level === "warning" ? "warning" : level === "debug" ? "neutral" : "info";
}

export function Notice({ tone = "info", title, children }: { tone?: Tone; title?: ReactNode; children?: ReactNode }) {
  const { cls, Icon } = TONE[tone];
  return (
    <div className="flex gap-3 rounded-md border border-line bg-raised px-3 py-2.5 text-sm">
      <Icon className={clsx("mt-0.5 size-4 shrink-0", cls)} aria-hidden />
      <div>{title && <div className="font-medium">{title}</div>}{children && <div className="text-ink-2">{children}</div>}</div>
    </div>
  );
}

export function ErrorText({ error }: { error: string | null | undefined }) {
  if (!error) return null;
  return <p role="alert" className="mt-2 flex items-center gap-1.5 text-sm text-[#ff8a8a]"><XCircle className="size-4" aria-hidden />{error}</p>;
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: Tone }) {
  return (
    <div className="rounded-lg border border-line bg-card px-4 py-3">
      <div className="text-xs text-ink-2">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular">{value}</div>
      {sub && <div className="mt-1">{tone ? <Status tone={tone}>{sub}</Status> : <span className="text-xs text-ink-2">{sub}</span>}</div>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-4 py-8 text-center text-sm text-ink-3">{children}</div>;
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={clsx("font-mono text-[12px]", className)}>{children}</span>;
}

export function Table({ head, children, className }: { head: ReactNode[]; children: ReactNode; className?: string }) {
  return (
    <div className={clsx("overflow-x-auto", className)}>
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-ink-2">
          <tr className="border-b border-line">{head.map((h, i) => <th key={i} className="whitespace-nowrap px-3 py-2 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-line/70">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, className, mono }: { children: ReactNode; className?: string; mono?: boolean }) {
  return <td className={clsx("whitespace-nowrap px-3 py-2 align-top", mono && "font-mono text-[12px]", className)}>{children}</td>;
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: ReactNode }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="mb-4 flex flex-wrap gap-1 border-b border-line">
      {tabs.map(t => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={clsx("-mb-px border-b-2 px-3 py-2 text-sm", value === t.id ? "border-accent text-ink" : "border-transparent text-ink-2 hover:text-ink")}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block text-sm">
      <span className="text-ink-2">{label}</span>
      <div className="mt-1">{children}</div>
      {hint && <span className="mt-1 block text-xs text-ink-3">{hint}</span>}
    </label>
  );
}

export const inputBase = "rounded-md border border-line bg-panel px-2.5 py-1.5 text-sm text-ink placeholder:text-ink-3 focus:border-accent focus:outline-none";
export const inputCls = `${inputBase} w-full`;

export function Select({ value, onChange, options, className, ariaLabel }: {
  value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; className?: string; ariaLabel?: string;
}) {
  return (
    <select aria-label={ariaLabel} value={value} onChange={e => onChange(e.target.value)} className={clsx(inputBase, className ?? "w-auto")}>
      {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

/** Modal used for every confirmation (flash, switch, block, provision...). */
export function Dialog({ open, title, children, onClose, footer, wide }: {
  open: boolean; title: string; children: ReactNode; onClose: () => void; footer?: ReactNode; wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" onMouseDown={onClose}>
      <div role="dialog" aria-modal="true" aria-label={title} onMouseDown={e => e.stopPropagation()}
        className={clsx("max-h-[90vh] w-full overflow-auto rounded-lg border border-line bg-card shadow-2xl", wide ? "max-w-3xl" : "max-w-lg")}>
        <header className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold">{title}</h2>
          <button aria-label="Close" onClick={onClose} className="text-ink-2 hover:text-ink"><X className="size-4" /></button>
        </header>
        <div className="px-4 py-4 text-sm">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-line px-4 py-3">{footer}</footer>}
      </div>
    </div>
  );
}

export function Confirm({ open, title, children, confirmLabel, danger, onConfirm, onClose }: {
  open: boolean; title: string; children: ReactNode; confirmLabel: string; danger?: boolean;
  onConfirm: () => Promise<unknown> | void; onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { if (open) setError(null); }, [open]);
  const go = async () => {
    setBusy(true); setError(null);
    try { await onConfirm(); onClose(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <Dialog open={open} title={title} onClose={onClose} footer={<>
      <Button variant="ghost" onClick={onClose}>Cancel</Button>
      <Button variant={danger ? "danger" : "primary"} busy={busy} onClick={go}>{confirmLabel}</Button>
    </>}>
      {children}
      <ErrorText error={error} />
    </Dialog>
  );
}

export function KeyValue({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([k, v], i) => <div key={i} className="contents"><dt className="text-ink-2">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}
    </dl>
  );
}

export function JobProgress({ job }: { job: Job | null }) {
  if (!job) return null;
  const p = job.progress as { stage?: string; percent?: number | null; message?: string; step?: string; current?: { stage?: string; percent?: number; message?: string } };
  const cur = p.current ?? p;
  const pct = typeof cur.percent === "number" ? cur.percent : null;
  return (
    <div className="space-y-2 rounded-md border border-line bg-raised p-3 text-sm">
      <div className="flex items-center justify-between">
        <span className="font-medium">{job.title}</span>
        {job.state === "running" ? <Status tone="info">{p.step ?? cur.stage ?? "running"}</Status>
          : job.state === "done" ? <Status tone="good">done</Status>
          : <Status tone="critical">{job.state}</Status>}
      </div>
      {job.state === "running" && (
        <div className="h-1.5 overflow-hidden rounded-full bg-line" role="progressbar" aria-valuenow={pct ?? undefined}>
          <div className={clsx("h-full rounded-full bg-accent transition-all", pct === null && "w-1/3 animate-pulse")} style={pct !== null ? { width: `${pct}%` } : undefined} />
        </div>
      )}
      {cur.message && <div className="truncate font-mono text-xs text-ink-2">{cur.message}</div>}
      {job.error && <ErrorText error={job.error} />}
    </div>
  );
}
