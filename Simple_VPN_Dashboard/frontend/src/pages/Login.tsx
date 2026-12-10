import { Activity } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button, ErrorText, Field, inputCls } from "../components/ui";
import { api } from "../lib/api";

export default function Login({ configured, onDone }: { configured: boolean; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!configured) {
      if (password.length < 12) return setError("Use at least 12 characters.");
      if (password !== repeat) return setError("The two passwords are different.");
    }
    setBusy(true);
    try {
      await api.post(configured ? "/auth/login" : "/auth/setup", { password });
      setPassword(""); setRepeat("");
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border border-line bg-card p-6">
        <div className="flex items-center gap-2">
          <Activity className="size-5 text-accent" aria-hidden />
          <h1 className="text-base font-semibold">VPN Dashboard</h1>
        </div>
        <p className="text-sm text-ink-2">
          {configured ? "Log in with the admin password."
            : "First start: create the admin password (at least 12 characters). Only a hash of it is stored on this laptop."}
        </p>
        <Field label={configured ? "Password" : "New admin password"}>
          <input type="password" autoFocus autoComplete={configured ? "current-password" : "new-password"}
            className={inputCls} value={password} onChange={e => setPassword(e.target.value)} />
        </Field>
        {!configured && (
          <Field label="Repeat the password">
            <input type="password" autoComplete="new-password" className={inputCls} value={repeat} onChange={e => setRepeat(e.target.value)} />
          </Field>
        )}
        <ErrorText error={error} />
        <Button type="submit" variant="primary" busy={busy} className="w-full justify-center">
          {configured ? "Log in" : "Create password and log in"}
        </Button>
        {configured && <p className="text-xs text-ink-3">Forgot it? Stop the dashboard and run <code>./run.sh --reset-password</code>.</p>}
      </form>
    </div>
  );
}
