import clsx from "clsx";
import { ArrowDown, ArrowUp, Lock, LockOpen, Play, Send, Square, TerminalSquare } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Button, Card, Confirm, Empty, ErrorText, Mono, Notice, PageHeader, Select, Stat, Status, SuiteBadge, Table, Td, inputCls, levelTone } from "../components/ui";
import { api } from "../lib/api";
import { bytes, duration, num, time } from "../lib/format";
import { useApi } from "../lib/hooks";
import { useLive } from "../lib/live";
import type { Board, DeviceRow, TrafficItem, VpnEvent } from "../lib/types";
import { SUITE_HELP } from "../lib/format";

interface OverviewData { wifi_configured: boolean; recent_warnings: VpnEvent[] }

export default function Overview() {
  const live = useLive();
  const gw = live.gateway;
  const sessions = live.sessions;
  const { data: ov } = useApi<OverviewData>("/overview", 10000);
  const frames = sessions.reduce((n, s) => n + s.frames_in + s.frames_out, 0);
  const data = sessions.reduce((n, s) => n + s.bytes_in + s.bytes_out, 0);
  const rekeys = sessions.reduce((n, s) => n + s.rekeys, 0);

  return (
    <>
      <PageHeader title="Overview" subtitle="Is the VPN running, which ESP32s are connected, what their data looks like with and without the VPN, and what the gateway and boards are printing." />
      <GatewayCard />
      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Devices online" value={sessions.length} />
        <Stat label="Messages through the VPN" value={num(frames)} sub="this session, both directions" />
        <Stat label="Data protected" value={bytes(data)} sub="encrypted bytes, both directions" />
        <Stat label="Key changes (rekeys)" value={num(rekeys)} sub="fresh keys while connected" />
      </div>
      <MessageCard running={!!gw?.running} />
      <TrafficCard running={!!gw?.running} />
      <TerminalsCard />
      <DevicesCard />
      {ov && (!ov.wifi_configured || ov.recent_warnings.length > 0) && (
        <Card title="Needs attention" className="mt-6">
          <div className="space-y-2">
            {!ov.wifi_configured && <Notice tone="warning" title="Wi-Fi for the boards is not set">
              Needed to flash boards from this dashboard. <Link className="text-accent hover:underline" to="/settings">Open Settings</Link>.</Notice>}
            {ov.recent_warnings.slice(0, 5).map(e => (
              <div key={e.id} className="flex items-start gap-3 text-sm">
                <span className="tabular text-ink-3">{time(e.ts)}</span><Status tone={levelTone(e.level)}>{e.level}</Status>
                <span className="text-ink-2">{e.device ? `${e.device}: ` : ""}{e.message}</span>
              </div>
            ))}
            {ov.recent_warnings.length > 0 && <Link className="text-xs text-accent hover:underline" to="/logs">All logs →</Link>}
          </div>
        </Card>
      )}
    </>
  );
}

// ============================================================================ gateway
function GatewayCard() {
  const gw = useLive().gateway;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [askStop, setAskStop] = useState(false);
  const act = async (action: "start" | "stop") => {
    setBusy(true); setError(null);
    try { await api.post(`/gateway/${action}`); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const suite = gw?.suite?.key;
  return (
    <section className={clsx("mb-6 rounded-lg border p-5", gw?.running ? "border-good/40 bg-good/5" : "border-critical/40 bg-critical/5")}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          {gw?.running ? <Lock className="size-9 text-good-text" aria-hidden /> : <LockOpen className="size-9 text-[#ff7b7b]" aria-hidden />}
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold">{gw ? (gw.running ? "VPN is running" : "VPN is stopped") : "Connecting…"}</h2>
              <SuiteBadge suite={suite} />
            </div>
            <p className="mt-0.5 max-w-2xl text-sm text-ink-2">
              {suite ? SUITE_HELP[suite] : ""}{" "}
              <Link to="/settings" className="text-accent hover:underline">Change mode</Link>
            </p>
            {gw?.running && <p className="mt-1 text-sm text-ink-2">Boards connect to <Mono className="text-ink">{gw.lan_ip}:{gw.port}</Mono></p>}
          </div>
        </div>
        {gw && (gw.running
          ? <Button variant="danger" busy={busy} onClick={() => setAskStop(true)}><Square className="size-4" />Stop VPN</Button>
          : <Button variant="primary" busy={busy} onClick={() => act("start")}><Play className="size-4" />Start VPN</Button>)}
      </div>
      {gw?.error && !gw.running && <ErrorText error={gw.error} />}
      <ErrorText error={error} />
      <Confirm open={askStop} title="Stop the VPN?" confirmLabel="Stop VPN" danger onClose={() => setAskStop(false)}
        onConfirm={() => act("stop")}>
        Every tunnel closes. The boards keep retrying and reconnect by themselves when the VPN is started again.
      </Confirm>
    </section>
  );
}

// ============================================================================ send a message
function MessageCard({ running }: { running: boolean }) {
  const live = useLive();
  const { data } = useApi<{ devices: DeviceRow[] }>("/devices", 3000);
  const { data: boards } = useApi<{ boards: Board[] }>("/boards", 3000);
  const usbPorts = (boards?.boards ?? []).map(b => b.port);
  const [pickedPort, setPickedPort] = useState("");
  const online = (data?.devices ?? []).filter(d => d.online);
  const [device, setDevice] = useState("");
  const [from, setFrom] = useState<"laptop" | "board">("laptop");
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const target = online.find(d => d.device_id === device) ?? online[0];
  useEffect(() => { if (target && target.device_id !== device) setDevice(target.device_id); }, [target, device]);
  // The board's USB port: known once the board printed its ID on the terminal (or after Identify);
  // otherwise the user picks it.
  const usb = target?.usb_port ?? (usbPorts.includes(pickedPort) ? pickedPort : null);
  const send = async () => {
    if (!target || !text.trim()) return;
    setBusy(true); setError(null); setNote(null);
    try {
      if (from === "laptop") {
        await api.post("/traffic/send", { device: target.device_id, text });
        setNote(`Sent. ${target.device_id} receives it within about a second and prints it on its terminal.`);
      } else {
        await api.post("/boards/monitor", { port: usb, on: true });
        await api.post("/boards/serial/write", { port: usb, text });
        setNote(`Typed into ${target.device_id} over USB. The board sends it through the VPN; watch the table below.`);
      }
      setText("");
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <Card title="Send a message through the VPN" className="mb-6"
      subtitle="Type your own text and see exactly what happens to it: readable before the tunnel, encrypted on the Wi-Fi, readable again on the other side.">
      {!running || !live.sessions.length || !target
        ? <Empty>{running ? "No ESP32 is connected right now. Messages can be sent once a board's tunnel is up." : "Start the VPN first."}</Empty>
        : <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-ink-2">From</span>
            <div className="inline-flex rounded-md border border-line p-0.5">
              {(["laptop", "board"] as const).map(f => (
                <button key={f} onClick={() => setFrom(f)}
                  className={clsx("rounded px-2.5 py-1 text-xs", from === f ? "bg-raised text-ink" : "text-ink-3 hover:text-ink")}>
                  {f === "laptop" ? "this laptop → ESP32" : "ESP32 → this laptop"}</button>))}
            </div>
            <span className="text-ink-2">device</span>
            <Select ariaLabel="Device" value={target.device_id} onChange={setDevice}
              options={online.map(d => ({ value: d.device_id, label: d.device_id }))} />
          </div>
          {from === "board" && !usb
            ? (usbPorts.length
              ? <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="text-ink-2">Which USB port is {target.device_id} on?</span>
                  <Select ariaLabel="USB port" value={pickedPort} onChange={setPickedPort}
                    options={[{ value: "", label: "choose…" }, ...usbPorts.map(p => ({ value: p, label: p }))]} />
                </div>
              : <Notice tone="warning" title={`${target.device_id} is not on this laptop's USB`}>
                  To type on the board, plug it into this laptop with a USB cable. (Or type in the Arduino IDE serial monitor with "Newline" selected.)</Notice>)
            : <form className="flex gap-2" onSubmit={e => { e.preventDefault(); send(); }}>
                <input className={inputCls} value={text} maxLength={200} onChange={e => setText(e.target.value)}
                  placeholder={from === "laptop" ? "e.g. Turn on the fan" : "e.g. Temperature is 24 C"} />
                <Button variant="primary" busy={busy} disabled={!text.trim()} type="submit"><Send className="size-4" />Send</Button>
              </form>}
          {from === "board" && usb && <p className="text-xs text-ink-3">Needs the updated firmware (it reads lines typed on its serial input). Flash it again from Settings if the board does not react.</p>}
          {note && <p className="text-sm text-good-text">{note}</p>}
          <ErrorText error={error} />
        </div>}
    </Card>
  );
}

// ============================================================================ with / without VPN
const KEEP = 60;
const KIND_LABEL: Record<TrafficItem["kind"], string> = {
  heartbeat: "automatic ping", message: "typed on the ESP32", reply: "gateway's reply", dashboard: "typed on this dashboard",
};

function TrafficCard({ running }: { running: boolean }) {
  const [items, setItems] = useState<TrafficItem[]>([]);
  const [device, setDevice] = useState("");
  const [paused, setPaused] = useState(false);
  const [pings, setPings] = useState(false);
  const last = useRef(0);

  useEffect(() => {
    if (paused) return;
    let stop = false;
    const tick = async () => {
      try {
        let r = await api.get<{ items: TrafficItem[]; latest_id: number }>(`/traffic?after=${last.current}&limit=100`);
        if (stop) return;
        if (r.latest_id < last.current) {                 // the gateway restarted: ids start again from 1
          last.current = 0; setItems([]);
          r = await api.get(`/traffic?after=0&limit=100`);
          if (stop) return;
        }
        if (r.items.length) {
          last.current = r.items[r.items.length - 1].id;
          setItems(prev => [...prev, ...r.items].slice(-400));
        }
      } catch { /* shown by the live status in the sidebar */ }
    };
    tick();
    const t = window.setInterval(tick, 1000);
    return () => { stop = true; window.clearInterval(t); };
  }, [paused]);

  const devices = [...new Set(items.map(i => i.device).filter(Boolean))] as string[];
  const shown = items.filter(i => (!device || i.device === device) && (pings || i.kind !== "heartbeat")).slice(-KEEP);
  const latest = shown[shown.length - 1];
  const pingCount = items.filter(i => i.kind === "heartbeat").length;

  return (
    <Card title="Your data: without VPN vs with VPN" className="mb-6"
      subtitle="Each message shown twice: as anyone on the Wi-Fi would read it WITHOUT the VPN, and as it actually travels WITH the VPN (AES-256-GCM)."
      actions={<>
        <label className="flex items-center gap-1.5 text-xs text-ink-2" title="Boards with automatic pings on send &quot;STATUS_PING #n&quot; regularly; the gateway answers each one. Turn them off in Settings → Advanced.">
          <input type="checkbox" checked={pings} onChange={e => setPings(e.target.checked)} />Show automatic pings</label>
        <Select ariaLabel="Device" value={device} onChange={setDevice} options={[{ value: "", label: "All devices" }, ...devices.map(d => ({ value: d, label: d }))]} />
        <Button variant="ghost" onClick={() => setPaused(p => !p)}>{paused ? "Resume" : "Pause"}</Button>
      </>}>
      {latest ? (
        <>
          <p className="mb-3 text-sm text-ink-2">
            Latest: <b className="text-ink">{KIND_LABEL[latest.kind]}</b>, {latest.direction === "to_gateway" ? `from ${latest.device} to this laptop` : `from this laptop to ${latest.device}`}, at {time(latest.ts)}
          </p>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-md border border-critical/50 bg-critical/10 p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-medium text-[#ff9a9a]"><LockOpen className="size-4" aria-hidden />Without VPN: anyone can read it</div>
              <div className="break-words font-mono text-base text-ink">{latest.plaintext}</div>
              <div className="mt-2 text-xs text-ink-2">{latest.plaintext_bytes} bytes of readable text</div>
            </div>
            <div className="rounded-md border border-good/50 bg-good/10 p-4">
              <div className="mb-2 flex items-center gap-2 text-sm font-medium text-good-text"><Lock className="size-4" aria-hidden />With VPN: what is actually sent</div>
              <div className="break-all font-mono text-[13px] leading-relaxed text-ink">{latest.encrypted}</div>
              <div className="mt-2 text-xs text-ink-2">{latest.encrypted_bytes} bytes on the wire (+{latest.encrypted_bytes - latest.plaintext_bytes} B header, type byte and integrity tag) · <SuiteBadge suite={latest.suite} /> key #{latest.epoch}</div>
            </div>
          </div>
          <div className="mt-4 max-h-96 overflow-y-auto">
            <Table head={["Time", "Device", "Direction", "What", "Without VPN (readable)", "With VPN (encrypted bytes)", "Size"]}>
              {[...shown].reverse().map(i => (
                <tr key={i.id} className={clsx(i.kind === "heartbeat" && "opacity-60")}>
                  <Td className="tabular">{time(i.ts)}</Td>
                  <Td>{i.device ?? "–"}</Td>
                  <Td>{i.direction === "to_gateway"
                    ? <span className="inline-flex items-center gap-1 text-xs text-ink-2"><ArrowUp className="size-3.5" />ESP32 → laptop</span>
                    : <span className="inline-flex items-center gap-1 text-xs text-ink-2"><ArrowDown className="size-3.5" />laptop → ESP32</span>}</Td>
                  <Td className="whitespace-nowrap text-xs text-ink-2">{KIND_LABEL[i.kind]}</Td>
                  <Td className="max-w-[300px] truncate font-mono text-[12px] text-[#ff9a9a]">{i.plaintext}</Td>
                  <Td className="max-w-[340px] truncate font-mono text-[12px] text-good-text">{i.encrypted}</Td>
                  <Td className="tabular text-xs text-ink-2">{i.plaintext_bytes} → {i.encrypted_bytes} B</Td>
                </tr>
              ))}
            </Table>
          </div>
        </>
      ) : <Empty>{!running ? "Start the VPN to see live data."
        : pingCount ? <>Only automatic pings so far ({pingCount}). Send a message above, or tick <b>Show automatic pings</b>.</>
        : "No messages yet. Type one in \"Send a message through the VPN\" above."}</Empty>}
    </Card>
  );
}

// ============================================================================ terminals
function Terminal({ title, lines, children, actions }: {
  title: ReactNode; lines: { key: string | number; text: ReactNode; tone?: string }[]; children?: ReactNode; actions?: ReactNode;
}) {
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  useEffect(() => { if (stick.current && box.current) box.current.scrollTop = box.current.scrollHeight; }, [lines]);
  return (
    <div className="flex min-w-0 flex-col overflow-hidden rounded-md border border-line bg-[#0b0d12]">
      <div className="flex items-center justify-between gap-2 border-b border-line bg-[#141821] px-3 py-1.5">
        <span className="flex items-center gap-2 text-xs font-medium text-ink-2"><TerminalSquare className="size-3.5" />{title}</span>
        <span className="flex items-center gap-1">{actions}</span>
      </div>
      <div ref={box} onScroll={e => { const el = e.currentTarget; stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 30; }}
        className="h-80 overflow-y-auto px-3 py-2 font-mono text-[12px] leading-[1.45]">
        {lines.length ? lines.map(l => <div key={l.key} className={clsx("whitespace-pre-wrap break-all", l.tone ?? "text-[#c9d1d9]")}>{l.text}</div>)
          : <div className="text-ink-3">(nothing yet)</div>}
      </div>
      {children}
    </div>
  );
}

const PHASE_TAG: Record<string, string> = {
  connection: "CONNECT", handshake: "HANDSHAKE", authentication: "AUTH", key_exchange: "KEY-EXCHANGE",
  security_association: "SA", data_tunnel: "TUNNEL", rekeying: "REKEY", teardown: "CLOSE", gateway: "GATEWAY",
  devices: "DEVICES", config: "CONFIG", audit: "ADMIN",
};
const levelColor = (level: string) => level === "error" ? "text-[#ff7b7b]" : level === "warning" ? "text-[#f0c36b]" : level === "debug" ? "text-[#8b949e]" : "text-[#c9d1d9]";

function TerminalsCard() {
  const live = useLive();
  const [everyMessage, setEveryMessage] = useState(false);
  const gwLines = live.events
    .filter(e => e.phase !== "board" && (everyMessage || e.level !== "debug"))
    .slice(-300)
    .map(e => ({ key: e.id, tone: levelColor(e.level),
      text: `${time(e.ts)} [${PHASE_TAG[e.phase] ?? e.phase.toUpperCase()}]${e.device ? ` ${e.device}:` : ""} ${e.message}` }));
  return (
    <Card title="Terminals" className="mb-6"
      subtitle="Left: what the VPN gateway on this laptop is doing. Right: the serial output of an ESP32 plugged into this laptop's USB (key material is hidden).">
      <div className="grid gap-4 xl:grid-cols-2">
        <Terminal title="VPN gateway (this laptop)" lines={gwLines}
          actions={<label className="flex items-center gap-1 text-[11px] text-ink-3"><input type="checkbox" checked={everyMessage} onChange={e => setEveryMessage(e.target.checked)} />every message</label>} />
        <BoardTerminal />
      </div>
    </Card>
  );
}

interface SerialLine { seq: number; ts: number; text: string; typed?: boolean }

function BoardTerminal() {
  const { data: boards } = useApi<{ boards: Board[] }>("/boards", 3000);
  const list = boards?.boards ?? [];
  const [port, setPort] = useState("");
  const [lines, setLines] = useState<SerialLine[]>([]);
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const last = useRef(0);
  const current = list.find(b => b.port === port) ?? list[0];
  useEffect(() => { if (current && current.port !== port) setPort(current.port); }, [current, port]);

  useEffect(() => {                                   // poll the chosen port's output
    if (!port) return;
    last.current = 0; setLines([]);
    let stop = false;
    const tick = async () => {
      try {
        const r = await api.get<{ lines: SerialLine[]; monitoring: boolean }>(`/boards/serial?port=${encodeURIComponent(port)}&after=${last.current}`);
        if (stop) return;
        setOpen(r.monitoring);
        if (r.lines.length) {
          last.current = r.lines[r.lines.length - 1].seq;
          setLines(prev => [...prev, ...r.lines].slice(-500));
        }
      } catch { /* board unplugged */ }
    };
    tick();
    const t = window.setInterval(tick, 1000);
    return () => { stop = true; window.clearInterval(t); };
  }, [port]);

  const toggle = async () => {
    setError(null);
    try { await api.post("/boards/monitor", { port, on: !open }); setOpen(!open); } catch (e) { setError((e as Error).message); }
  };
  const type = async () => {
    if (!text.trim()) return;
    setError(null);
    try { await api.post("/boards/serial/write", { port, text }); setText(""); } catch (e) { setError((e as Error).message); }
  };
  const tone = (l: SerialLine) => l.typed ? "text-[#79c0ff]"
    : /RECEIVED|decrypted/.test(l.text) ? "text-good-text"
    : /SENT|message\s*:/.test(l.text) ? "text-[#d2a8ff]"
    : /ERROR|failed|FAILED|lost/.test(l.text) ? "text-[#ff7b7b]" : undefined;

  if (!list.length) return (
    <Terminal title="ESP32 (USB)" lines={[]}>
      <p className="border-t border-line px-3 py-2 text-xs text-ink-3">No ESP32 on this laptop's USB. Plug one in to see its output here.</p>
    </Terminal>);
  return (
    <Terminal title={<>ESP32 {current?.device_id ?? current?.seen_device_id ?? ""} <span className="text-ink-3">({port})</span></>}
      lines={lines.map(l => ({ key: l.seq, text: l.text, tone: tone(l) }))}
      actions={<>
        {list.length > 1 && <Select ariaLabel="Board" value={port} onChange={setPort} className="py-0.5 text-xs"
          options={list.map(b => ({ value: b.port, label: b.device_id ?? b.seen_device_id ?? b.port }))} />}
        <Button variant="ghost" className="px-2 py-0.5 text-[11px]" onClick={toggle}>{open ? "Close" : "Open terminal"}</Button>
      </>}>
      <form className="flex items-center gap-2 border-t border-line px-3 py-2" onSubmit={e => { e.preventDefault(); type(); }}>
        <span className="font-mono text-xs text-[#79c0ff]">&gt;</span>
        <input className="flex-1 bg-transparent font-mono text-xs text-ink placeholder:text-ink-3 focus:outline-none" value={text} maxLength={200}
          disabled={!open} onChange={e => setText(e.target.value)}
          placeholder={open ? "Type a line and press Enter: the board sends it through the VPN" : "Open the terminal to see the board's output and type to it"} />
      </form>
      {error && <div className="px-3 pb-2"><ErrorText error={error} /></div>}
    </Terminal>
  );
}

// ============================================================================ devices
function DevicesCard() {
  const { data, error, reload } = useApi<{ devices: DeviceRow[] }>("/devices", 3000);
  const [confirm, setConfirm] = useState<{ kind: "disconnect" | "block"; device: string } | null>(null);
  const rows = data?.devices ?? [];
  return (
    <Card title="Devices" pad={false}
      subtitle="Every registered ESP32. Online = it has a live encrypted tunnel right now.">
      <ErrorText error={error} />
      {rows.length ? (
        <Table head={["Device", "Status", "Mode", "IP address", "Connected for", "Received / sent", "Key changes", ""]}>
          {rows.map(d => (
            <tr key={d.device_id}>
              <Td className="font-medium">{d.device_id}</Td>
              <Td>{d.blocked ? <Status tone="critical">blocked</Status> : d.online ? <Status tone="good">online</Status> : <Status tone="neutral">offline</Status>}</Td>
              <Td><SuiteBadge suite={d.suite} /></Td>
              <Td mono>{d.ip ?? "–"}</Td>
              <Td>{d.online ? duration(d.connected_since) : "–"}</Td>
              <Td className="tabular">{d.online ? `${bytes(d.bytes_in)} / ${bytes(d.bytes_out)}` : "–"}</Td>
              <Td className="tabular">{d.rekeys ?? "–"}</Td>
              <Td>
                <div className="flex justify-end gap-1">
                  {d.online && <Button variant="ghost" className="px-2 text-xs" onClick={() => setConfirm({ kind: "disconnect", device: d.device_id })}>Disconnect</Button>}
                  {d.blocked
                    ? <Button variant="ghost" className="px-2 text-xs" onClick={async () => { await api.post(`/devices/${d.device_id}/unblock`); reload(); }}>Unblock</Button>
                    : <Button variant="ghost" className="px-2 text-xs text-[#ff9a9a]" onClick={() => setConfirm({ kind: "block", device: d.device_id })}>Block</Button>}
                </div>
              </Td>
            </tr>
          ))}
        </Table>
      ) : <Empty>No devices yet. Register a board on the Settings page.</Empty>}
      <Confirm open={!!confirm} danger title={confirm?.kind === "block" ? `Block ${confirm?.device}?` : `Disconnect ${confirm?.device}?`}
        confirmLabel={confirm?.kind === "block" ? "Block" : "Disconnect"} onClose={() => setConfirm(null)}
        onConfirm={async () => {
          await api.post(`/devices/${confirm!.device}/${confirm!.kind}`, confirm!.kind === "block" ? { reason: "blocked from the Overview page" } : {});
          reload();
        }}>
        {confirm?.kind === "block"
          ? "Its tunnel closes now and it cannot connect again until you unblock it. Its registered key is kept."
          : "Its tunnel closes now. The board reconnects by itself a few seconds later."}
      </Confirm>
    </Card>
  );
}
