export type Suite = "classical" | "mlkem512";

export interface VpnEvent {
  id: number; ts: number; time?: string; phase: string; diagram_phase?: number | null; level: string;
  status: string; device: string | null; session_id: string | null; algorithm: string | null;
  duration_ms: number | null; bytes: number | null; message: string; details: Record<string, unknown>;
  raw: string | null;
}

export interface SessionStats {
  session_id: string; ip: string; port: number; suite: string; device: string | null; state: string;
  connected_since: number | null; handshake_ms: number | null; handshake_gateway_ms: number | null;
  spi: string | null; epoch: number; bytes_in: number; bytes_out: number; frames_in: number; frames_out: number;
  last_processing_ms: number | null; avg_processing_ms: number | null; rekeys: number;
  last_rekey_at: number | null; last_rekey_ms: number | null; close_reason: string | null;
}

export interface SuiteInfo { id: number; id_hex: string; key: Suite; name: string; authentication: string; key_exchange: string; description: string }

export interface GatewayStatus {
  running: boolean; suite: SuiteInfo; host?: string; port?: number;
  lan_ip?: string; started_at?: number | null; gateway_public_key_fingerprint?: string; tunnels?: number;
  active_handshakes?: number; error?: string | null; message_sizes?: Record<string, number>;
}

export interface Job {
  id: string; kind: string; title: string; state: "running" | "done" | "failed" | "cancelled";
  progress: Record<string, unknown>; result: unknown; error: string | null; created: number; finished: number | null;
}

export interface FlashPlan {
  token: string; port: string; mac: string; chip: string; device_id: string; suite: Suite; suite_name: string;
  sketch: string; gateway_ip: string; gateway_port: number; wifi_ssid: string; gateway_key_fingerprint: string;
}

/** One message through the tunnel, shown both ways: readable (without VPN) and encrypted (with VPN). */
export interface TrafficItem {
  id: number; ts: number; device: string | null; session_id: string; suite: Suite;
  direction: "to_gateway" | "to_device"; seq: number; epoch: number;
  kind: "heartbeat" | "message" | "reply" | "dashboard";
  plaintext: string; plaintext_bytes: number; encrypted: string; encrypted_bytes: number;
}

export interface DeviceRow {
  device_id: string; online: boolean; ip: string | null; usb_port: string | null; mac: string | null;
  session_id: string | null; suite: string | null; connected_since: number | null;
  bytes_in: number | null; bytes_out: number | null; rekeys: number | null; processing_ms_avg: number | null;
  registered: Record<string, string>; shares_key_with: string[]; blocked: boolean;
}

export interface Board {
  port: string; bridge: string; mac: string | null; device_id: string | null; seen_device_id?: string | null;
  serial: { firmware: string | null; public_key_fingerprint: string | null; wifi_connected: boolean; ip: string | null; tunnel: string | null } | null;
  job: { stage: string; percent: number | null } | null;
}
