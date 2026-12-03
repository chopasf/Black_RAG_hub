import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

const Admin = lazy(() => import("./Admin"));

type User = "alice" | "bob";
type Source = { id: string; name: string; kind: string };
type Citation = { chunk_id: string; url: string; locator: string; text: string };
type Answer = { request_id: string; status: string; answer: string; provider: string | null; citations: Citation[] };
type Document = { title: string; fragments: { chunk_id: string; text: string; line: number }[] };

async function request<T>(path: string, user: User, init: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      "X-Agent-Key": "demo-agent-local",
      "Authorization": `Bearer demo-${user}-local`,
      "Content-Type": "application/json",
    },
  });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    throw new Error(data?.detail?.status ?? `HTTP ${response.status}`);
  }
  return response.json();
}

function App() {
  const [showAdmin, setShowAdmin] = useState(false);
  const [user, setUser] = useState<User>("alice");
  const [query, setQuery] = useState("Что сказано в OPS-208 о резервном узле Orion?");
  const [sources, setSources] = useState<Source[]>([]);
  const [sourceError, setSourceError] = useState("");
  const [answer, setAnswer] = useState<Answer>();
  const [document, setDocument] = useState<Document>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    request<Source[]>("/v1/sources", user, { signal: controller.signal })
      .then(setSources)
      .catch(() => {
        if (!controller.signal.aborted) setSourceError("Каталог пока недоступен.");
      });
    return () => controller.abort();
  }, [user]);

  function switchUser(next: User) {
    if (user === next) return;
    pending.current?.abort();
    setUser(next);
    setSources([]);
    setSourceError("");
    setAnswer(undefined);
    setDocument(undefined);
    setError("");
    setBusy(false);
  }

  async function run<T>(path: string, apply: (result: T) => void, init: RequestInit = {}) {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setError("");
    setBusy(true);
    try {
      const result = await request<T>(path, user, { ...init, signal: controller.signal });
      if (!controller.signal.aborted) apply(result);
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : "Ошибка запроса");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    setAnswer(undefined);
    setDocument(undefined);
    void run("/v1/answer", setAnswer, { method: "POST", body: JSON.stringify({ query }) });
  }

  return (
    <main>
      <header><h1>RAG Hub</h1><nav>
        <a href="/docs">OpenAPI ↗</a>
        <button onClick={() => setShowAdmin(!showAdmin)}>{showAdmin ? "Демо-чат" : "Администрирование"}</button>
      </nav></header>
      {showAdmin ? <Suspense fallback={<p role="status">Загрузка…</p>}><Admin /></Suspense> : <div className="layout">
        <aside>
          <label htmlFor="identity">Демо-аккаунт</label>
          <select id="identity" value={user} onChange={(event) => switchUser(event.target.value as User)}>
            <option value="alice">Алиса</option><option value="bob">Боб</option>
          </select>
          <h2>Доступные источники</h2>
          {sourceError && <p role="status">{sourceError}</p>}
          {!sourceError && !sources.length && <p>Пока нет опубликованных источников.</p>}
          <ul>{sources.map((source) => <li key={source.id}>{source.name}</li>)}</ul>
        </aside>
        <section>
          <form onSubmit={submit}>
            <label htmlFor="question">Вопрос по базе знаний</label>
            <textarea id="question" value={query} onChange={(event) => setQuery(event.target.value)} maxLength={4000} required />
            <button disabled={busy || !query.trim()}>Получить ответ</button>
          </form>
          {busy && <p role="status">Выполняется запрос…</p>}
          {error && <p role="alert">Ошибка запроса · {error}</p>}
          {answer && (
            <article>
              <h2>Ответ{answer.provider ? ` · ${answer.provider}` : ""}</h2>
              <p className="excerpt">{answer.answer}</p>
              <small>Запрос {answer.request_id}</small>
              {answer.citations.length > 0 && <h3>Цитаты</h3>}
              {answer.citations.map((citation) => (
                <div className="citation" key={citation.chunk_id}>
                  <p>{citation.text}</p>
                  <button disabled={busy} onClick={() => void run(citation.url, setDocument)}>Открыть фрагмент · {citation.locator}</button>
                </div>
              ))}
            </article>
          )}
          {document && <article><h2>{document.title}</h2>
            {document.fragments.map((fragment) => <p className="excerpt" key={fragment.chunk_id}>{fragment.text}</p>)}
          </article>}
        </section>
      </div>}
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
