import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

const Admin = lazy(() => import("./Admin"));
const Monitoring = lazy(() => import("./Monitoring"));

type User = "alice" | "bob";
type Source = { id: string; name: string; kind: string };
type Citation = { chunk_id: string; url: string; locator: string; text: string };
type Answer = { request_id: string; status: string; answer: string; provider: string | null; citations: Citation[] };
type Document = { title: string; fragments: { chunk_id: string; text: string; line: number }[] };

type Session = {
  demo: boolean;
  user: string | null;
  operator_role: string | null;
  group_name: string | null;
  csrf_token: string | null;
};

async function request<T>(path: string, demoUser: User | null, csrf: string | null, init: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      ...(demoUser ? { "X-Agent-Key": "demo-agent-local", Authorization: `Bearer demo-${demoUser}-local` } : {}),
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
      "Content-Type": "application/json",
    },
  });
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    throw new Error(data?.detail?.status ?? `HTTP ${response.status}`);
  }
  return response.json();
}

function Delegation({ csrfToken }: { csrfToken: string }) {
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

  return <details onToggle={(event) => {
    if (!event.currentTarget.open) { setToken(""); setNotice(""); }
  }}>
    <summary>Токен для внешнего агента</summary>
    <form onSubmit={(event) => void issue(event)}>
      <label htmlFor="agent-id">ID агента</label>
      <input id="agent-id" name="agent-id" maxLength={128} required disabled={busy} />
      <button disabled={busy}>Выдать токен</button>
    </form>
    {notice && <p role="status">{notice}</p>}
    {token && <textarea aria-label="Токен пользователя" readOnly value={token} />}
  </details>;
}

function FeedbackForm({ send }: { send: (helpful: boolean, comment: string) => Promise<unknown> }) {
  const [rating, setRating] = useState<boolean>();
  const [comment, setComment] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (rating === undefined) return;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      await send(rating, comment.trim());
      setNotice("Оценка сохранена.");
    } catch {
      setError("Не удалось сохранить оценку.");
    } finally {
      setSaving(false);
    }
  }

  return <form className="feedback-form" onSubmit={(event) => void submit(event)}>
    <fieldset disabled={saving}><legend>Был ли полезен ответ?</legend>
      <div className="feedback-choices">
        <button className="secondary-button" type="button" aria-pressed={rating === true} onClick={() => setRating(true)}>Полезно</button>
        <button className="secondary-button" type="button" aria-pressed={rating === false} onClick={() => setRating(false)}>Не полезно</button>
      </div>
      {rating !== undefined && <>
        <label htmlFor="feedback-comment">Комментарий · необязательно</label>
        <textarea id="feedback-comment" value={comment} maxLength={1000} onChange={(event) => setComment(event.target.value)} />
        <button type="submit">Сохранить оценку</button>
      </>}
      {notice && <small role="status">{notice}</small>}
      {error && <small role="alert">{error}</small>}
    </fieldset>
  </form>;
}

function initialTheme() {
  try {
    return localStorage.getItem("rag-theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

function App() {
  const [view, setView] = useState<"chat" | "admin" | "monitoring">("chat");
  const [theme, setTheme] = useState(initialTheme);
  const [session, setSession] = useState<Session>();
  const [loginScreen, setLoginScreen] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [user, setUser] = useState<User>("alice");
  const [query, setQuery] = useState("Что сказано в OPS-208 о резервном узле Orion?");
  const [sources, setSources] = useState<Source[]>([]);
  const [sourceError, setSourceError] = useState("");
  const [answer, setAnswer] = useState<Answer>();
  const [document, setDocument] = useState<Document>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);

  const demoUser = session?.demo && !session.user && !loginScreen ? user : null;
  const signedIn = Boolean(session?.user || demoUser);
  const canAdmin = Boolean(session?.operator_role || demoUser);
  const canMonitor = Boolean(demoUser || session?.operator_role === "platform_admin" || session?.operator_role === "security");

  useEffect(() => {
    window.document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("rag-theme", theme);
    } catch {
      // The selected theme still applies for this page.
    }
  }, [theme]);

  useEffect(() => {
    const controller = new AbortController();
    request<Session>("/v1/auth/me", null, null, { signal: controller.signal })
      .then(setSession)
      .catch(() => {
        if (!controller.signal.aborted) setAuthError("Сервис входа недоступен. Обновите страницу.");
      });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!signedIn) return;
    const controller = new AbortController();
    request<Source[]>("/v1/sources", demoUser, null, { signal: controller.signal })
      .then(setSources)
      .catch(() => {
        if (!controller.signal.aborted) setSourceError("Каталог пока недоступен.");
      });
    return () => controller.abort();
  }, [demoUser, session?.user, signedIn]);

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

  function clearChat() {
    pending.current?.abort();
    setSources([]);
    setSourceError("");
    setAnswer(undefined);
    setDocument(undefined);
    setError("");
    setBusy(false);
    setView("chat");
  }

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setAuthBusy(true);
    setAuthError("");
    try {
      const response = await fetch("/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: data.get("username"), password: data.get("password") }),
      });
      if (response.status === 401) throw new Error("Неверный логин или пароль.");
      if (response.status === 429) throw new Error("Слишком много попыток. Попробуйте через несколько минут.");
      if (!response.ok) throw new Error("Сервис входа недоступен.");
      const next = await response.json() as Session;
      form.reset();
      clearChat();
      setSession(next);
      setLoginScreen(false);
    } catch (failure) {
      setAuthError(failure instanceof Error ? failure.message : "Ошибка входа.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function logout() {
    if (!session?.csrf_token) return;
    setAuthBusy(true);
    setAuthError("");
    try {
      const response = await fetch("/v1/auth/logout", {
        method: "POST", headers: { "X-CSRF-Token": session.csrf_token },
      });
      if (!response.ok) throw new Error("Не удалось завершить сеанс.");
      clearChat();
      setSession({ demo: session.demo, user: null, operator_role: null, group_name: null, csrf_token: null });
    } catch (failure) {
      setAuthError(failure instanceof Error ? failure.message : "Ошибка выхода.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function run<T>(path: string, apply: (result: T) => void, init: RequestInit = {}) {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setError("");
    setBusy(true);
    try {
      const result = await request<T>(path, demoUser, session?.csrf_token ?? null, { ...init, signal: controller.signal });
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
        {signedIn && view !== "chat" && <button onClick={() => setView("chat")}>Чат</button>}
        {canAdmin && <button aria-pressed={view === "admin"} onClick={() => setView("admin")}>Администрирование</button>}
        {canMonitor && <button aria-pressed={view === "monitoring"} onClick={() => setView("monitoring")}>Мониторинг</button>}
        <button type="button" className="theme-toggle" aria-pressed={theme === "dark"}
          aria-label={theme === "light" ? "Включить тёмную тему" : "Включить светлую тему"}
          title={theme === "light" ? "Тёмная тема" : "Светлая тема"}
          onClick={() => setTheme(theme === "light" ? "dark" : "light")}><span aria-hidden="true">{theme === "light" ? "☾" : "☀"}</span></button>
        {session?.user && <button type="button" disabled={authBusy} onClick={() => void logout()}>Выйти</button>}
        {demoUser && <button type="button" onClick={() => { clearChat(); setLoginScreen(true); }}>Войти</button>}
      </nav></header>
      {authError && <p className="auth-alert" role="alert">{authError}</p>}
      {!session && !authError && <p className="auth-alert" role="status">Загрузка…</p>}
      {session && !signedIn && <section>
        <form className="login-form" onSubmit={(event) => void login(event)}>
          <h2>Вход в RAG Hub</h2>
          <label htmlFor="login-name">Логин</label>
          <input id="login-name" name="username" autoComplete="username" maxLength={128} required disabled={authBusy} />
          <label htmlFor="login-password">Пароль</label>
          <input id="login-password" name="password" type="password" autoComplete="current-password"
            maxLength={256} required disabled={authBusy} />
          <button type="submit" disabled={authBusy}>Войти</button>
          {session.demo && <button type="button" disabled={authBusy} onClick={() => {
            setAuthError("");
            setLoginScreen(false);
          }}>Вернуться в деморежим</button>}
        </form>
      </section>}
      {signedIn && (view === "monitoring" && canMonitor ? <Suspense fallback={<p role="status">Загрузка…</p>}>
        <Monitoring browserSession={Boolean(session?.user)} />
      </Suspense> : view === "admin" && canAdmin ? <Suspense fallback={<p role="status">Загрузка…</p>}>
        <Admin csrfToken={session?.csrf_token ?? null} />
      </Suspense> : <div className="layout">
        <aside>
          {session?.user ? <div><p>Пользователь: <strong>{session.user}</strong></p>
            <p>Группа: <strong>{session.group_name ?? "Без группы"}</strong></p></div> : <>
            <label htmlFor="identity">Демо-аккаунт</label>
            <select id="identity" value={user} onChange={(event) => switchUser(event.target.value as User)}>
              <option value="alice">Алиса</option><option value="bob">Боб</option>
            </select>
          </>}
          <h2>Доступные источники</h2>
          {sourceError && <p role="status">{sourceError}</p>}
          {!sourceError && !sources.length && <p>Пока нет опубликованных источников.</p>}
          <ul>{sources.map((source) => <li key={source.id}>{source.name}</li>)}</ul>
          {session?.user && session.csrf_token && <Delegation csrfToken={session.csrf_token} />}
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
              <FeedbackForm key={answer.request_id} send={(helpful, comment) =>
                request(`/v1/answers/${answer.request_id}/feedback`, demoUser, session?.csrf_token ?? null, {
                  method: "PUT", body: JSON.stringify({ helpful, comment }),
                })} />
            </article>
          )}
          {document && <article><h2>{document.title}</h2>
            {document.fragments.map((fragment) => <p className="excerpt" key={fragment.chunk_id}>{fragment.text}</p>)}
          </article>}
        </section>
      </div>)}
    </main>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
