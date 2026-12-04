import { useState, type FormEvent } from "react";

export default function Delegation({ csrfToken }: { csrfToken: string }) {
  const [token, setToken] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setToken("");
    setNotice("");
    setBusy(true);
    try {
      const response = await fetch("/v1/auth/delegation", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: JSON.stringify({ agent_id: data.get("agent-id") }),
      });
      if (response.status === 404) throw new Error("Агент с таким ID недоступен.");
      if (response.status === 503) throw new Error("Выдача токенов не настроена.");
      if (!response.ok) throw new Error("Не удалось выдать токен.");
      const result = await response.json() as { access_token: string; expires_in: number };
      setToken(result.access_token);
      setNotice(`Срок действия: ${Math.ceil(result.expires_in / 60)} мин.`);
    } catch (failure) {
      setNotice(failure instanceof Error ? failure.message : "Ошибка выдачи токена.");
    } finally {
      setBusy(false);
    }
  }

  return <article><details onToggle={(event) => {
    if (!event.currentTarget.open) { setToken(""); setNotice(""); }
  }}>
    <summary>Подключение внешнего приложения</summary>
    <p>Токен действует от имени текущего пользователя. Агент передаёт его вместе со своим API-ключом.</p>
    <form onSubmit={(event) => void issue(event)}>
      <label htmlFor="agent-id">ID агента</label>
      <input id="agent-id" name="agent-id" maxLength={128} required disabled={busy} />
      <button disabled={busy}>Выдать токен</button>
    </form>
    {notice && <p role="status">{notice}</p>}
    {token && <textarea aria-label="Токен пользователя" readOnly value={token} />}
  </details></article>;
}

