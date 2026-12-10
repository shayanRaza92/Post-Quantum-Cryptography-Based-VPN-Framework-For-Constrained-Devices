// One WebSocket per page load: every event of the backend, plus a status snapshot every 2 s.
// Reconnects with backoff; a 4401 close (session ended) sends the user back to the login screen.
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { GatewayStatus, Job, SessionStats, VpnEvent } from "./types";

interface Status { gateway: GatewayStatus | null; sessions: SessionStats[]; jobs: Job[]; dropped: number }
interface Live extends Status { events: VpnEvent[]; connected: boolean; lastEventId: number }

const LiveContext = createContext<Live>({ gateway: null, sessions: [], jobs: [], dropped: 0, events: [],
  connected: false, lastEventId: 0 });
const KEEP = 3000;

export function LiveProvider({ children, onLoggedOut }: { children: ReactNode; onLoggedOut: () => void }) {
  const [state, setState] = useState<Live>({ gateway: null, sessions: [], jobs: [], dropped: 0, events: [],
    connected: false, lastEventId: 0 });
  const lastId = useRef(0);
  const buffer = useRef<VpnEvent[]>([]);

  useEffect(() => {
    let ws: WebSocket | null = null, stopped = false, retry = 1000, timer: number | undefined;
    const flush = window.setInterval(() => {
      if (!buffer.current.length) return;
      const add = buffer.current; buffer.current = [];
      setState(s => ({ ...s, events: [...s.events, ...add].slice(-KEEP), lastEventId: lastId.current }));
    }, 250);
    const connect = () => {
      const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/ws`
        + (lastId.current ? `?after_id=${lastId.current}` : "");
      ws = new WebSocket(url);
      ws.onopen = () => { retry = 1000; setState(s => ({ ...s, connected: true })); };
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data);
        if (msg.type === "event") {
          if (msg.event.id > lastId.current) { lastId.current = msg.event.id; buffer.current.push(msg.event); }
        } else if (msg.type === "status") {
          setState(s => ({ ...s, gateway: msg.gateway, sessions: msg.sessions, jobs: msg.jobs, dropped: msg.dropped }));
        }
      };
      ws.onclose = (e) => {
        setState(s => ({ ...s, connected: false }));
        if (e.code === 4401) { onLoggedOut(); return; }
        if (!stopped) { timer = window.setTimeout(connect, retry); retry = Math.min(retry * 2, 15000); }
      };
    };
    connect();
    return () => { stopped = true; window.clearTimeout(timer); window.clearInterval(flush); ws?.close(); };
  }, [onLoggedOut]);

  return <LiveContext.Provider value={state}>{children}</LiveContext.Provider>;
}

export const useLive = () => useContext(LiveContext);
