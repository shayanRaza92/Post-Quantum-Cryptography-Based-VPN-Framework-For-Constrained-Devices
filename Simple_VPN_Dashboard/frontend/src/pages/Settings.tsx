import clsx from "clsx";
import { Cpu, Fingerprint, Plus, ScanSearch, Usb } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Button, Card, Confirm, Dialog, Empty, ErrorText, Field, JobProgress, KeyValue, Mono, Notice, PageHeader, Status, SuiteBadge, Table, Td, inputCls } from "../components/ui";
import { api } from "../lib/api";
import { SUITE_HELP, SUITE_LABEL, dateTime, num } from "../lib/format";
import { useApi, useJob } from "../lib/hooks";
import { useLive } from "../lib/live";
import type { Board, DeviceRow, FlashPlan, Job, Suite } from "../lib/types";

interface SettingsData {
  gateway: Record<string, number | string | Record<string, number>>; active_suite: Suite;
  wifi: { wifi_configured: boolean; wifi_ssid: string | null; wifi_password: string | null };
  admin: { created: number; changed: number } | null; data_dir: string; allowlists: Record<string, string>;
}

const SUITES: Suite[] = ["classical", "mlkem512"];
const HANDSHAKE: Record<Suite, string> = { classical: "346 B handshake", mlkem512: "1,850 B handshake" };

export default function SettingsPage() {
  const { data, reload, error } = useApi<SettingsData>("/settings");
  const boards = useApi<{ boards: Board[]; toolchain: Record<string, string | null> }>("/boards", 3000);
  return (
    <>
      <PageHeader title="Settings" subtitle="Choose the VPN mode, set up the ESP32 boards, and adjust the VPN." />
      <ErrorText error={error} />
      {data && <div className="space-y-6">
        <ModeCard data={data} reload={reload} boards={boards.data?.boards ?? []} />
        <DevicesCard />
        <BoardsCard active={data.active_suite} boards={boards.data?.boards ?? null} toolchain={boards.data?.toolchain ?? {}} reload={boards.reload} />
        <div className="max-w-2xl"><WifiForm data={data} reload={reload} /></div>
        <details className="rounded-lg border border-line bg-card">
          <summary className="cursor-pointer px-4 py-3 text-sm font-semibold">Advanced: VPN gateway parameters and admin password</summary>
          <div className="space-y-6 border-t border-line p-4">
            <GatewayForm data={data} reload={reload} />
            <PasswordForm data={data} />
            <KeyValue rows={[["Dashboard data", <Mono>{data.data_dir}</Mono>],
              ...Object.entries(data.allowlists).map(([k, p]) => [`${SUITE_LABEL[k] ?? k} allowlist`, <Mono>{p}</Mono>] as [string, ReactNode])]} />
          </div>
        </details>
      </div>}
    </>
  );
}

// ============================================================================ mode
interface SwitchPlan { from: Suite; to: Suite | null; plans: FlashPlan[]; unidentified: string[] }

function ModeCard({ data, reload, boards }: { data: SettingsData; reload: () => void; boards: Board[] }) {
  const live = useLive();
  const active = live.gateway?.suite?.key ?? data.active_suite;
  const [plan, setPlan] = useState<SwitchPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJob(jobId, () => reload());
  const choose = async (suite: Suite) => {
    setError(null);
    try { setPlan(await api.post<SwitchPlan>("/mode", { suite })); } catch (e) { setError((e as Error).message); }
  };
  const cancel = async () => { setPlan(null); try { await api.del("/crypto/pending"); } catch { /* nothing pending */ } };
  const ports = (data.gateway.ports ?? {}) as Record<string, number>;
  return (
    <Card title="VPN mode" subtitle="Both modes sign with Ed25519 and encrypt with AES-256-GCM; they differ in how the secret key is agreed. Each board runs one mode's firmware, so switching re-flashes the boards on USB.">
      <div className="grid gap-4 md:grid-cols-2">
        {SUITES.map(s => (
          <div key={s} className={clsx("rounded-lg border p-4", s === active ? "border-accent bg-raised" : "border-line")}>
            <div className="flex items-center justify-between gap-2">
              <SuiteBadge suite={s} />
              {s === active ? <Status tone="good">active</Status>
                : <Button variant="primary" disabled={!!job && job.state === "running"} onClick={() => choose(s)}>Switch to {SUITE_LABEL[s]}…</Button>}
            </div>
            <p className="mt-2 text-sm text-ink-2">{SUITE_HELP[s]}</p>
            <p className="mt-2 text-xs text-ink-3">{HANDSHAKE[s]} · port {ports[s] ?? "–"} · firmware {s === "classical" ? "Non_PQC_VPN" : "MLKEM512_VPN"}/esp32_client</p>
          </div>
        ))}
      </div>
      <ErrorText error={error} />
      {job && <div className="mt-4"><JobProgress job={job} />
        {job.state === "done" && (job.result as { switched?: boolean })?.switched === false &&
          <Notice tone="critical" title="Switch stopped">A board failed to flash, so the VPN stays in the current mode. See Logs.</Notice>}</div>}
      <Confirm open={!!plan?.to} title={`Switch to ${plan?.to ? SUITE_LABEL[plan.to] : ""}?`} confirmLabel="Switch now" danger
        onClose={cancel} onConfirm={async () => {
          const j = await api.post<Job>("/crypto/switch", { tokens: plan!.plans.map(p => p.token), confirm: true });
          setPlan(null); setJobId(j.id);
        }}>
        {plan && <>
          {plan.plans.length > 0 ? <>
            <p>These boards on USB will be flashed with the {SUITE_LABEL[plan.to!]} firmware, one at a time (a few minutes each):</p>
            <ul className="my-2 list-disc pl-5">{plan.plans.map(p => <li key={p.token}><b>{p.device_id}</b> on <Mono>{p.port}</Mono> → gateway <Mono>{p.gateway_ip}:{p.gateway_port}</Mono></li>)}</ul>
          </> : <p>No identified board is on USB, so nothing is flashed. Boards still running the old firmware will not connect until they get the {SUITE_LABEL[plan.to!]} firmware.</p>}
          {plan.unidentified.length > 0 && <p className="mt-2 text-ink-2">Not identified yet (skipped): {plan.unidentified.join(", ")}. Identify them under "ESP32 boards on USB" first.</p>}
          <p className="mt-2 text-ink-2">Then the VPN restarts in the new mode. Live tunnels close and the boards reconnect by themselves. If a flash fails, the VPN stays in the current mode.</p>
          {boards.length === 0 && <p className="mt-2 text-xs text-ink-3">Tip: plug the boards in by USB before switching.</p>}
        </>}
      </Confirm>
    </Card>
  );
}

// ============================================================================ boards on USB
interface RegisterPlan { port: string; device_id: string; ip: string | null; fingerprint: string; allowed: boolean; needs_replace: boolean;
  plans: { suite: string; action: string; previous_fingerprint: string | null; duplicate_of: string[] }[] }

function BoardsCard({ active, boards, toolchain, reload }: { active: Suite; boards: Board[] | null; toolchain: Record<string, string | null>; reload: () => void }) {
  const live = useLive();
  const mode = live.gateway?.suite?.key ?? active;
  const [busyPort, setBusyPort] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [plan, setPlan] = useState<FlashPlan | null>(null);
  const [reg, setReg] = useState<RegisterPlan | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJob(jobId, reload);
  const toolchainOk = !!toolchain.arduino_cli && !!toolchain.esptool;
  const call = async (port: string, fn: () => Promise<unknown>) => {
    setBusyPort(port); setError(null);
    try { await fn(); } catch (e) { setError((e as Error).message); } finally { setBusyPort(null); reload(); }
  };
  return (
    <Card title="ESP32 boards on USB" pad={false}
      subtitle={<>Set up a board in three steps: <b>1. Identify</b> (reads its MAC, gives it an ID) → <b>2. Flash</b> (installs the {SUITE_LABEL[mode]} firmware) → <b>3. Register key</b> (allows it to connect, in both modes).</>}>
      {boards && !toolchainOk && <div className="p-4"><Notice tone="warning" title="arduino-cli or esptool not found">Install the Arduino IDE 2 (or run setup.sh) to flash boards from here.</Notice></div>}
      {boards?.length ? (
        <Table head={["USB port", "Device", "Firmware running", "Key seen", "Wi-Fi", "Progress", ""]}>
          {boards.map(b => (
            <tr key={b.port}>
              <Td mono><Usb className="mr-1 inline size-3.5 text-ink-3" aria-hidden />{b.port}</Td>
              <Td>{b.device_id ? <b>{b.device_id}</b> : <span className="text-ink-3">not identified</span>}</Td>
              <Td>{b.serial?.firmware ? <SuiteBadge suite={b.serial.firmware} /> : "–"}</Td>
              <Td>{b.serial?.public_key_fingerprint ? <Mono className="text-ink-2">{b.serial.public_key_fingerprint}</Mono> : "–"}</Td>
              <Td>{b.serial?.wifi_connected ? <><Status tone="good">connected</Status> <Mono>{b.serial.ip}</Mono></> : "–"}</Td>
              <Td className="max-w-56 truncate text-xs text-ink-2">{b.job ? `${b.job.stage}${b.job.percent != null ? ` ${num(b.job.percent, 0)}%` : ""}` : "–"}</Td>
              <Td>
                <div className="flex flex-wrap justify-end gap-1">
                  <Button variant="ghost" className="px-2 text-xs" busy={busyPort === b.port}
                    onClick={() => call(b.port, () => api.post("/boards/identify", { port: b.port }))}><ScanSearch className="size-3.5" />1. Identify</Button>
                  <Button variant="ghost" className="px-2 text-xs" disabled={!b.mac || !toolchainOk}
                    onClick={() => call(b.port, async () => setPlan(await api.post<FlashPlan>("/boards/flash/plan", { port: b.port, suite: mode })))}>
                    <Cpu className="size-3.5" />2. Flash…</Button>
                  <Button variant="ghost" className="px-2 text-xs" disabled={!b.serial?.public_key_fingerprint}
                    onClick={() => call(b.port, async () => setReg(await api.post<RegisterPlan>("/boards/register/plan", { port: b.port })))}>
                    <Fingerprint className="size-3.5" />3. Register key…</Button>
                </div>
              </Td>
            </tr>
          ))}
        </Table>
      ) : <Empty>{boards ? "No ESP32 on USB. Plug a board into this laptop with a data cable." : "Looking for boards…"}</Empty>}
      {(error || job) && <div className="border-t border-line p-4"><ErrorText error={error} />{job && <JobProgress job={job} />}
        {job?.state === "done" && <p className="mt-2 text-sm text-ink-2">When the board has restarted and its key shows up above, click <b>3. Register key</b>.</p>}</div>}

      <Confirm open={!!plan} title={`Flash ${plan?.device_id}?`} confirmLabel="Flash now" danger onClose={() => setPlan(null)}
        onConfirm={async () => { const j = await api.post<Job>("/boards/flash", { tokens: [plan!.token] }); setJobId(j.id); }}>
        {plan && <>
          <KeyValue rows={[["Board", <><b>{plan.device_id}</b> on <Mono>{plan.port}</Mono> ({plan.chip}, {plan.mac})</>],
            ["Firmware", <><SuiteBadge suite={plan.suite} /> <Mono className="text-ink-3">{plan.sketch}</Mono></>],
            ["Connects to", <Mono>{plan.gateway_ip}:{plan.gateway_port}</Mono>], ["Wi-Fi", plan.wifi_ssid]]} />
          <p className="mt-3 text-ink-2">Built from a temporary copy (your sketch and config.h stay unchanged). The current firmware is backed up first and the board keeps its identity key. Takes a few minutes; nothing is retried if it fails.</p>
        </>}
      </Confirm>

      <Confirm open={!!reg} title={`Register ${reg?.device_id}?`} confirmLabel={reg?.needs_replace ? "Replace key" : "Register"}
        danger={reg?.needs_replace} onClose={() => setReg(null)}
        onConfirm={async () => {
          if (!reg!.allowed) throw new Error("Refused: another device already has this key.");
          await api.post("/boards/register", { port: reg!.port, fingerprint: reg!.fingerprint, replace: reg!.needs_replace });
          reload();
        }}>
        {reg && <>
          <KeyValue rows={[["Device", <b>{reg.device_id}</b>], ["Key fingerprint", <Mono>{reg.fingerprint}</Mono>], ["Board IP", <Mono>{reg.ip ?? "–"}</Mono>],
            ...reg.plans.map(p => [`${SUITE_LABEL[p.suite] ?? p.suite} allowlist`, p.action === "unchanged" ? "already registered" : p.action === "add" ? "will be added" : "key will be REPLACED"] as [string, ReactNode])]} />
          {!reg.allowed && <div className="mt-3"><Notice tone="critical" title={`Refused: the same key is registered for ${reg.plans.flatMap(p => p.duplicate_of).join(", ")}`}>Two devices never share a key.</Notice></div>}
          <p className="mt-3 text-ink-2">Both modes use this board's one Ed25519 key, so it is added to both allowlists. The files are backed up first.</p>
        </>}
      </Confirm>
    </Card>
  );
}

// ============================================================================ devices (manage)
interface ManualPlan {
  device_id: string; fingerprint: string; allowed: boolean; needs_replace: boolean; unchanged: boolean;
  plans: { suite: Suite; action: "add" | "replace" | "unchanged"; previous_fingerprint: string | null; duplicate_of: string[] }[];
}
const ACTION_TEXT = { add: "will be added", replace: "key will be replaced", unchanged: "already registered with this key" };

function DevicesCard() {
  const { data, reload, error } = useApi<{ devices: DeviceRow[] }>("/devices", 3000);
  const [register, setRegister] = useState<{ id: string; fixedId: boolean } | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "remove" | "block" | "disconnect"; id: string } | null>(null);
  const rows = data?.devices ?? [];
  const isRegistered = (d: DeviceRow) => Object.keys(d.registered).length > 0;
  const small = "px-2 text-xs";
  return (
    <Card title="Devices" pad={false}
      subtitle="Every device the VPN knows. Register a device by its ID and public key, change its key, block it, or remove it."
      actions={<Button variant="primary" onClick={() => setRegister({ id: "", fixedId: false })}><Plus className="size-4" />Register a device</Button>}>
      {error && <div className="px-4 pt-3"><ErrorText error={error} /></div>}
      {rows.length ? <Table head={["Device", "Status", "Registered for", "Key fingerprint", ""]}>
        {rows.map(d => {
          const fp = d.registered.classical ?? d.registered.mlkem512;
          const id = encodeURIComponent(d.device_id);
          return (
            <tr key={d.device_id}>
              <Td className="font-medium">{d.device_id}</Td>
              <Td>{d.blocked ? <Status tone="critical">blocked</Status>
                : d.online ? <Status tone="good">online{d.ip ? ` · ${d.ip}` : ""}</Status>
                : <Status tone="neutral">offline</Status>}</Td>
              <Td>{isRegistered(d)
                ? <span className="inline-flex gap-1">{SUITES.map(s => d.registered[s] ? <SuiteBadge key={s} suite={s} /> : null)}</span>
                : <span className="text-ink-3">not registered</span>}
                {d.shares_key_with.length > 0 && <span className="ml-2"><Status tone="warning">same key as {d.shares_key_with.join(", ")}</Status></span>}</Td>
              <Td mono className="max-w-[16rem] truncate text-ink-3">{fp ?? "—"}</Td>
              <Td className="whitespace-nowrap text-right">
                <Button variant="ghost" className={small} onClick={() => setRegister({ id: d.device_id, fixedId: true })}>
                  {isRegistered(d) ? "Change key" : "Register"}</Button>
                {d.online && <Button variant="ghost" className={small} onClick={() => setConfirm({ kind: "disconnect", id: d.device_id })}>Disconnect</Button>}
                {d.blocked
                  ? <Button variant="ghost" className={small} onClick={async () => { await api.post(`/devices/${id}/unblock`); reload(); }}>Unblock</Button>
                  : <Button variant="ghost" className={clsx(small, "text-[#ff9a9a]")} onClick={() => setConfirm({ kind: "block", id: d.device_id })}>Block</Button>}
                {isRegistered(d) && <Button variant="ghost" className={clsx(small, "text-[#ff9a9a]")} onClick={() => setConfirm({ kind: "remove", id: d.device_id })}>Remove</Button>}
              </Td>
            </tr>);
        })}
      </Table> : <div className="p-4"><Empty>No devices yet. Click <b>Register a device</b> and paste its ID and public key.</Empty></div>}

      {register && <RegisterDialog initialId={register.id} fixedId={register.fixedId}
        onClose={() => setRegister(null)} onDone={() => { setRegister(null); reload(); }} />}

      <Confirm open={!!confirm} danger onClose={() => setConfirm(null)}
        title={confirm ? { remove: `Remove ${confirm.id}?`, block: `Block ${confirm.id}?`, disconnect: `Disconnect ${confirm.id}?` }[confirm.kind] : ""}
        confirmLabel={confirm ? { remove: "Remove", block: "Block", disconnect: "Disconnect" }[confirm.kind] : ""}
        onConfirm={async () => {
          const id = encodeURIComponent(confirm!.id);
          if (confirm!.kind === "remove") await api.del(`/registered/${id}`);
          else await api.post(`/devices/${id}/${confirm!.kind}`, confirm!.kind === "block" ? { reason: "blocked from the Settings page" } : {});
          reload();
        }}>
        {confirm?.kind === "remove" && <>Its key is removed from both modes' allowlists (they are backed up first), so <b>{confirm.id}</b> can no longer connect. If it is connected now, its tunnel closes.</>}
        {confirm?.kind === "block" && <>Its tunnel closes now and it cannot connect until you unblock it. Its registered key is kept.</>}
        {confirm?.kind === "disconnect" && <>Its tunnel closes now. The board reconnects by itself a few seconds later.</>}
      </Confirm>
    </Card>
  );
}

function RegisterDialog({ initialId, fixedId, onClose, onDone }: { initialId: string; fixedId: boolean; onClose: () => void; onDone: () => void }) {
  const [deviceId, setDeviceId] = useState(initialId);
  const [publicKey, setPublicKey] = useState("");
  const [plan, setPlan] = useState<ManualPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const body = { device_id: deviceId.trim(), public_key: publicKey.trim() };
  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError(null);
    try { await fn(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const review = () => run(async () => setPlan(await api.post<ManualPlan>("/registered/plan", body)));
  const save = () => run(async () => {
    await api.post("/registered", { ...body, fingerprint: plan!.fingerprint, replace: plan!.needs_replace });
    onDone();
  });
  const others = plan ? [...new Set(plan.plans.flatMap(p => p.duplicate_of))] : [];
  return (
    <Dialog open title={fixedId ? `Register a key for ${initialId}` : "Register a device"} onClose={onClose} wide footer={<>
      <Button variant="ghost" onClick={plan ? () => { setPlan(null); setError(null); } : onClose}>{plan ? "Back" : "Cancel"}</Button>
      {!plan
        ? <Button variant="primary" busy={busy} disabled={!body.device_id || !body.public_key} onClick={review}>Review</Button>
        : <Button variant={plan.needs_replace ? "danger" : "primary"} busy={busy} disabled={!plan.allowed || plan.unchanged} onClick={save}>
            {plan.needs_replace ? "Replace key" : "Register"}</Button>}
    </>}>
      {!plan ? <div className="space-y-3">
        <Field label="Device ID" hint="As in the board's config.h (DEVICE_ID), e.g. esp32-01. 1–16 letters, digits, '-' or '_'.">
          <input className={inputCls} value={deviceId} disabled={fixedId} onChange={e => setDeviceId(e.target.value)} placeholder="esp32-01" autoFocus={!fixedId} />
        </Field>
        <Field label="Public key" hint={<>The board prints it on the serial monitor after every restart: <Mono>Device Public Key : …</Mono> (64 hex characters). You can paste the whole line.</>}>
          <textarea className={clsx(inputCls, "h-20 font-mono text-xs")} value={publicKey} onChange={e => setPublicKey(e.target.value)}
            placeholder="Device Public Key : 3f9c…" autoFocus={fixedId} spellCheck={false} />
        </Field>
      </div> : <div className="space-y-3">
        <KeyValue rows={[["Device", <b>{plan.device_id}</b>], ["Key fingerprint", <Mono>{plan.fingerprint}</Mono>]]} />
        <ul className="space-y-1">{plan.plans.map(p => (
          <li key={p.suite} className="flex items-center gap-2"><SuiteBadge suite={p.suite} />
            <span>{p.duplicate_of.length ? "refused" : ACTION_TEXT[p.action]}</span>
            {p.previous_fingerprint && p.action === "replace" && <Mono className="text-ink-3">old: {p.previous_fingerprint}</Mono>}</li>))}</ul>
        {!plan.allowed && <Notice tone="critical" title={`This key is already registered for ${others.join(", ")}`}>Two devices never share a key. Remove the other device first, or check that you pasted the right key.</Notice>}
        {plan.allowed && plan.needs_replace && <Notice tone="warning" title="Replacing a key">The old key stops working at once and a live tunnel of {plan.device_id} is closed. The board must have the new key, or it can no longer connect.</Notice>}
        {plan.unchanged && <Notice tone="info" title="Nothing to change">This device is already registered with this key in both modes.</Notice>}
        {plan.allowed && !plan.unchanged && <p className="text-ink-2">Both modes use the same Ed25519 key, so the device is registered for both. The allowlist files are backed up first.</p>}
      </div>}
      <ErrorText error={error} />
    </Dialog>
  );
}

// ============================================================================ advanced
const GATEWAY_FIELDS: [string, string, string][] = [
  ["board_ping_interval", "Automatic ping from the boards (s)", "0 = off: boards send only what you type. Otherwise a STATUS_PING every N s (the firmware used to send one every 1.5 s). Applied the next time boards are flashed."],
  ["tunnel_idle_timeout", "Idle timeout (s)", "Close a tunnel when nothing arrives for this long. With pings off the gateway waits at least 360 s (boards change keys every 300 s)."],
  ["max_concurrent_handshakes", "Handshakes at once", "All boards together."],
  ["max_handshakes_per_ip", "Handshakes at once per IP", ""],
  ["rate_limit_max_per_ip", "New connections per IP", "Within the rate-limit window."],
  ["rate_limit_window_sec", "Rate-limit window (s)", ""],
  ["allowlist_recheck_interval", "Revocation check (s)", "How often live tunnels are checked against the allowlist and block list."],
  ["rekey_max_messages", "Rekey limit: messages", "Must stay above the firmware's 1,000."],
  ["rekey_max_seconds", "Rekey limit: seconds", "Must stay above the firmware's 300 s."],
  ["rekey_min_interval", "Minimum time between rekeys (s)", "Must stay below the firmware's 6 s."],
  ["tunnel_poll_interval", "Tunnel poll interval (s)", ""],
];

function GatewayForm({ data, reload }: { data: SettingsData; reload: () => void }) {
  const g = data.gateway;
  const ports = g.ports as Record<string, number>;
  const timeouts = g.handshake_timeout as Record<string, number>;
  const [values, setValues] = useState<Record<string, string>>({});
  const [ok, setOk] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [restart, setRestart] = useState(false);
  const perMode = (prefix: string, m: Record<string, number>) => Object.fromEntries(SUITES.map(s => [`${prefix}_${s}`, String(m[s])]));
  useEffect(() => {
    setValues({ ...Object.fromEntries(GATEWAY_FIELDS.map(([k]) => [k, String(g[k])])), ...perMode("port", ports), ...perMode("to", timeouts) });
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const save = async () => {
    setOk(null); setError(null);
    const changes: Record<string, unknown> = {};
    for (const [k] of GATEWAY_FIELDS) if (values[k] !== String(g[k])) changes[k] = Number(values[k]);
    if (SUITES.some(s => values[`port_${s}`] !== String(ports[s]))) changes.ports = Object.fromEntries(SUITES.map(s => [s, Number(values[`port_${s}`])]));
    if (SUITES.some(s => values[`to_${s}`] !== String(timeouts[s]))) changes.handshake_timeout = Object.fromEntries(SUITES.map(s => [s, Number(values[`to_${s}`])]));
    if (!Object.keys(changes).length) return setOk("Nothing changed.");
    try { await api.put("/settings/gateway", changes); setOk("Saved. Restart the VPN to apply."); reload(); } catch (e) { setError((e as Error).message); }
  };
  const field = (k: string, label: string, hint?: string) => (
    <Field key={k} label={label} hint={hint}><input className={inputCls} inputMode="decimal" value={values[k] ?? ""} onChange={e => setValues({ ...values, [k]: e.target.value })} /></Field>
  );
  return (
    <Card title="VPN gateway" subtitle="Defaults are the original gateways' config.py values. Every change is checked against the ESP32 firmware before it is saved."
      actions={<><Button variant="primary" onClick={save}>Save</Button><Button onClick={() => setRestart(true)}>Restart VPN</Button></>}>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {SUITES.map(s => field(`port_${s}`, `Port, ${SUITE_LABEL[s]}`, "Must match the firmware's GATEWAY_PORT (re-flash after changing it)."))}
        {SUITES.map(s => field(`to_${s}`, `Handshake timeout, ${SUITE_LABEL[s]} (s)`))}
        {GATEWAY_FIELDS.map(([k, l, h]) => field(k, l, h || undefined))}
      </div>
      {ok && <div className="mt-3"><Status tone="good">{ok}</Status></div>}
      <ErrorText error={error} />
      <Confirm open={restart} title="Restart the VPN?" confirmLabel="Restart" onClose={() => setRestart(false)}
        onConfirm={() => api.post("/gateway/restart")}>Live tunnels close; the boards reconnect by themselves.</Confirm>
    </Card>
  );
}

function WifiForm({ data, reload }: { data: SettingsData; reload: () => void }) {
  const [ssid, setSsid] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [clear, setClear] = useState(false);
  const save = async () => {
    setError(null);
    try { await api.put("/settings/wifi", { ssid, password }); setSsid(""); setPassword(""); reload(); } catch (e) { setError((e as Error).message); }
  };
  return (
    <Card title="Wi-Fi for the boards" subtitle="Used only when building firmware. Stored on this laptop (git-ignored) and never shown again in full.">
      <div className="mb-4">{data.wifi.wifi_configured
        ? <KeyValue rows={[["Network", data.wifi.wifi_ssid], ["Password", data.wifi.wifi_password]]} />
        : <Notice tone="warning" title="Not set">Boards cannot be flashed until the Wi-Fi is set.</Notice>}</div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Network name (2.4 GHz)"><input className={inputCls} value={ssid} onChange={e => setSsid(e.target.value)} autoComplete="off" /></Field>
        <Field label="Password (8–63 characters)"><input type="password" className={inputCls} value={password} onChange={e => setPassword(e.target.value)} autoComplete="new-password" /></Field>
      </div>
      <div className="mt-3 flex gap-2">
        <Button variant="primary" onClick={save} disabled={!ssid || !password}>{data.wifi.wifi_configured ? "Replace" : "Save"}</Button>
        {data.wifi.wifi_configured && <Button variant="ghost" onClick={() => setClear(true)}>Remove</Button>}
      </div>
      <ErrorText error={error} />
      <p className="mt-3 text-xs text-ink-3">Boards already flashed keep the Wi-Fi they were built with; re-flash them to change it.</p>
      <Confirm open={clear} title="Remove the stored Wi-Fi?" confirmLabel="Remove" danger onClose={() => setClear(false)}
        onConfirm={async () => { await api.del("/settings/wifi"); reload(); }}>Boards keep working; flashing needs the Wi-Fi again.</Confirm>
    </Card>
  );
}


function PasswordForm({ data }: { data: SettingsData }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [error, setError] = useState<string | null>(null);
  const change = async () => {
    setError(null);
    if (next.length < 12) return setError("Use at least 12 characters.");
    try { await api.post("/auth/password", { current, new: next }); window.location.reload(); } catch (e) { setError((e as Error).message); }
  };
  return (
    <Card title="Admin password" subtitle={data.admin ? `Set ${dateTime(data.admin.created)} · last changed ${dateTime(data.admin.changed)}` : undefined}>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Current password"><input type="password" className={inputCls} value={current} onChange={e => setCurrent(e.target.value)} autoComplete="current-password" /></Field>
        <Field label="New password (12+ characters)"><input type="password" className={inputCls} value={next} onChange={e => setNext(e.target.value)} autoComplete="new-password" /></Field>
      </div>
      <div className="mt-3"><Button onClick={change} disabled={!current || !next}>Change password</Button></div>
      <ErrorText error={error} />
      <p className="mt-2 text-xs text-ink-3">Changing it logs out every session, including this one.</p>
    </Card>
  );
}
