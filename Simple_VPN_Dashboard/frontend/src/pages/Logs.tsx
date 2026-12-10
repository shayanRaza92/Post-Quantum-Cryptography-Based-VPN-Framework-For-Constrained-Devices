import clsx from "clsx";
import { useMemo, useState } from "react";
import { Card, Empty, ErrorText, Mono, PageHeader, Select, Status, Table, Tabs, Td, inputBase, levelTone } from "../components/ui";
import { qs } from "../lib/api";
import { dateTime, num, time } from "../lib/format";
import { useApi } from "../lib/hooks";
import { useLive } from "../lib/live";
import type { VpnEvent } from "../lib/types";

// Plain-language groups of the protocol phases (sequence diagram phases 0-5 + dashboard events)
const GROUPS: { value: string; label: string; phases: string[] }[] = [
  { value: "", label: "Everything", phases: [] },
  { value: "connect", label: "Connections & handshakes", phases: ["connection", "authentication", "key_exchange", "handshake", "security_association"] },
  { value: "data", label: "Data & key changes", phases: ["data_tunnel", "rekeying"] },
  { value: "close", label: "Disconnections", phases: ["teardown"] },
  { value: "system", label: "VPN, boards & settings", phases: ["gateway", "devices", "board", "config", "audit"] },
];
const RANK: Record<string, number> = { debug: 10, info: 20, warning: 30, error: 40 };

interface AuditEntry { id: number; ts: number; actor: string; action: string; device: string | null; ok: boolean; message: string; details: Record<string, unknown> }

export default function Logs() {
  const [tab, setTab] = useState<"events" | "audit">("events");
  return (
    <>
      <PageHeader title="Logs" subtitle="What the VPN, the boards and the dashboard did, live. Keys never appear here: only their fingerprints. Click a line for details." />
      <Tabs tabs={[{ id: "events", label: "Activity" }, { id: "audit", label: "Admin actions" }]} value={tab} onChange={setTab} />
      {tab === "events" ? <Events /> : <Audit />}
    </>
  );
}

function Events() {
  const [group, setGroup] = useState("");
  const [level, setLevel] = useState("info");
  const [device, setDevice] = useState("");
  const [text, setText] = useState("");
  const [livePaused, setLivePaused] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const live = useLive();
  const phases = GROUPS.find(g => g.value === group)?.phases ?? [];
  const path = `/events${qs({ phase: phases.join(","), level, device, text, limit: 500 })}`;
  const { data, error, reload } = useApi<{ events: VpnEvent[]; last_id: number }>(path);

  const events = useMemo(() => {
    const base = data?.events ?? [];
    if (livePaused) return base;
    const last = base.length ? base[base.length - 1].id : (data?.last_id ?? 0);
    const extra = live.events.filter(e => e.id > last && (!phases.length || phases.includes(e.phase)) && RANK[e.level] >= RANK[level || "debug"]
      && (!device || e.device === device) && (!text || e.message.toLowerCase().includes(text.toLowerCase())));
    return [...base, ...extra].slice(-1500);
  }, [data, live.events, group, level, device, text, livePaused]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Select ariaLabel="Category" value={group} onChange={setGroup} options={GROUPS.map(g => ({ value: g.value, label: g.label }))} />
        <Select ariaLabel="Detail" value={level} onChange={setLevel} options={[{ value: "info", label: "Normal" },
          { value: "debug", label: "Every message (very detailed)" }, { value: "warning", label: "Problems only" }]} />
        <input className={`${inputBase} w-36`} placeholder="Device, e.g. esp32-01" value={device} onChange={e => setDevice(e.target.value)} aria-label="Device" />
        <input className={`${inputBase} w-56`} placeholder="Search text…" value={text} onChange={e => setText(e.target.value)} aria-label="Search" />
        <button className="text-sm text-ink-2 hover:text-ink" onClick={() => setLivePaused(p => !p)}>{livePaused ? "Resume live" : "Pause live"}</button>
        <button className="text-sm text-ink-2 hover:text-ink" onClick={reload}>Reload</button>
      </div>
      <ErrorText error={error} />
      <Card pad={false}>
        {events.length ? (
          <Table head={["Time", "Level", "Device", "What happened", "Took", "Bytes"]}>
            {[...events].reverse().map(e => (
              <FragmentRow key={e.id} e={e} open={open === e.id} toggle={() => setOpen(open === e.id ? null : e.id)} />
            ))}
          </Table>
        ) : <Empty>No events match.</Empty>}
      </Card>
    </>
  );
}

function FragmentRow({ e, open, toggle }: { e: VpnEvent; open: boolean; toggle: () => void }) {
  return (
    <>
      <tr onClick={toggle} className={clsx("cursor-pointer hover:bg-raised", open && "bg-raised")}>
        <Td className="tabular">{time(e.ts)}</Td>
        <Td><Status tone={levelTone(e.level)}>{e.level}</Status></Td>
        <Td>{e.device ?? "–"}</Td>
        <Td className="max-w-[640px] truncate">{e.message}</Td>
        <Td className="tabular">{e.duration_ms != null ? `${num(e.duration_ms, 3)} ms` : ""}</Td><Td className="tabular">{e.bytes ?? ""}</Td>
      </tr>
      {open && (
        <tr className="bg-raised"><td colSpan={6} className="px-3 pb-3">
          <div className="whitespace-pre-wrap text-sm">{e.message}</div>
          <pre className="mt-2 overflow-auto rounded bg-page p-2 font-mono text-xs text-ink-2">{JSON.stringify({ time: dateTime(e.ts), phase: e.phase, session: e.session_id, status: e.status, algorithm: e.algorithm, ...e.details }, null, 2)}</pre>
          {e.raw && <pre className="mt-2 max-h-80 overflow-auto rounded bg-page p-2 font-mono text-xs text-ink-2">{e.raw}</pre>}
        </td></tr>
      )}
    </>
  );
}


function Audit() {
  const { data, error } = useApi<{ entries: AuditEntry[] }>("/audit?limit=1000", 5000);
  return (
    <>
      <ErrorText error={error} />
      <Card pad={false}>
        {data?.entries.length ? (
          <Table head={["When", "Who", "Action", "Device", "Result", "What", "Details"]}>
            {[...data.entries].reverse().map(a => (
              <tr key={a.id}>
                <Td className="tabular">{dateTime(a.ts)}</Td><Td mono>{a.actor}</Td><Td mono>{a.action}</Td><Td>{a.device ?? "–"}</Td>
                <Td>{a.ok ? <Status tone="good">ok</Status> : <Status tone="critical">failed</Status>}</Td>
                <Td className="whitespace-normal">{a.message}</Td>
                <Td><details><summary className="cursor-pointer text-xs text-ink-3">show</summary>
                  <Mono className="block max-w-md whitespace-pre-wrap break-all text-ink-2">{JSON.stringify(a.details, null, 1)}</Mono></details></Td>
              </tr>
            ))}
          </Table>
        ) : <Empty>No admin actions recorded yet (starting / stopping the VPN, flashing, registering, blocking…).</Empty>}
      </Card>
    </>
  );
}
