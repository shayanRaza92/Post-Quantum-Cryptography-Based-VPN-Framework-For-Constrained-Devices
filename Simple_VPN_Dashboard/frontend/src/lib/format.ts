export function num(x: number | null | undefined, digits?: number): string {
  if (x === null || x === undefined || Number.isNaN(x)) return "–";
  if (x === 0) return "0";
  if (digits === undefined && Number.isInteger(x)) return x.toLocaleString("en-GB");
  const a = Math.abs(x);
  const d = digits ?? (a >= 1000 ? 0 : a >= 100 ? 1 : a >= 10 ? 2 : a >= 1 ? 2 : 3);
  return x.toLocaleString("en-GB", { minimumFractionDigits: d, maximumFractionDigits: d });
}

/** Axis ticks: no trailing zeros (0, 0.25, 20, 1,400). */
export function tick(x: number): string {
  return x.toLocaleString("en-GB", { maximumFractionDigits: Math.abs(x) >= 10 ? 0 : 2 });
}

export function withUnit(x: number | null | undefined, unit?: string | null, digits?: number): string {
  if (x === null || x === undefined) return "–";
  return unit ? `${num(x, digits)} ${unit}` : num(x, digits);
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function time(ts: number | null | undefined): string {
  if (!ts) return "–";
  return new Date(ts * 1000).toLocaleTimeString("en-GB", { hour12: false });
}

export function dateTime(ts: number | null | undefined): string {
  if (!ts) return "–";
  return new Date(ts * 1000).toLocaleString("en-GB", { hour12: false });
}

export function ago(ts: number | null | undefined): string {
  if (!ts) return "–";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function duration(sinceTs: number | null | undefined): string {
  if (!sinceTs) return "–";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - sinceTs));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  return h ? `${h} h ${m} min` : m ? `${m} min ${sec} s` : `${sec} s`;
}

export const SUITE_LABEL: Record<string, string> = { classical: "Classical", mlkem512: "ML-KEM-512" };

/** One line per mode, for people who do not know the algorithm names. */
export const SUITE_HELP: Record<string, string> = {
  classical: "Ed25519 + X25519 key agreement. Small and fast; can be broken by a future quantum computer.",
  mlkem512: "Ed25519 + ML-KEM-512 key agreement (NIST FIPS 203). Recorded traffic stays private even against a future quantum computer.",
};
