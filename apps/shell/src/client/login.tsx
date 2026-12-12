import { useState } from "react";
import { type Locale, messages } from "./i18n.ts";
import type { CurrentSession } from "./session.tsx";

export function Login({ locale, onLogin }: { locale: Locale; onLogin(session: CurrentSession): void }) {
  const t = messages[locale];
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const submit = async () => {
    setBusy(true);
    setFailed(false);
    try {
      const response = await fetch("/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json", "x-patrol-request": "1" },
        body: JSON.stringify({ username, password }),
      });
      if (!response.ok) throw new Error("sign in failed");
      const me = await fetch("/auth/me", { credentials: "same-origin" });
      if (!me.ok) throw new Error("session unavailable");
      onLogin((await me.json()) as CurrentSession);
    } catch {
      setFailed(true);
    } finally {
      setPassword("");
      setBusy(false);
    }
  };
  return (
    <main className="panel">
      <form
        className="panel-body"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <h1>{t.login}</h1>
        <label>
          {t.username}
          <input
            autoComplete="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            required
          />
        </label>
        <label>
          {t.password}
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        {failed && <p role="alert">{t.loginError}</p>}
        <button className="primary" type="submit" disabled={busy}>
          {t.login}
        </button>
      </form>
    </main>
  );
}
