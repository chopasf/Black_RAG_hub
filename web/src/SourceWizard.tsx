import { useEffect, useState, type FormEvent } from "react";

type Load = <T>(path: string, method?: string, body?: unknown, signal?: AbortSignal) => Promise<T | undefined>;
type Connection = {
  connector: "github" | "google_docs"; name: string; repository: string; ref: string; paths: string;
  folder_id: string; doc_ids: string; credential: string; schedule: string;
};
type ImportStatus = { id: string; status: string | null; attempts: number | null; processed_documents?: number; last_error?: string };

const initial: Connection = {
  connector: "github", name: "", repository: "", ref: "", paths: "",
  folder_id: "", doc_ids: "", credential: "", schedule: "manual",
};
const steps = ["Тип источника", "Авторизация", "Документы", "Расписание", "Проверка", "Импорт"];

function splitList(value: string) {
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}

export default function SourceWizard({ load, onConnected }: { load: Load; onConnected: () => Promise<void> }) {
  const [step, setStep] = useState(0);
  const [form, setForm] = useState(initial);
  const [verified, setVerified] = useState<number>();
  const [sourceId, setSourceId] = useState("");
  const [status, setStatus] = useState<ImportStatus>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const github = form.connector === "github";

  function change<K extends keyof Connection>(field: K, value: Connection[K]) {
    setForm((current) => ({ ...current, [field]: value }));
    setVerified(undefined);
    setError("");
  }

  useEffect(() => {
    if (!sourceId) return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function poll() {
      try {
        const rows = await load<ImportStatus[]>("sources", "GET", undefined, controller.signal);
        if (controller.signal.aborted) return;
        const current = rows?.find((row) => row.id === sourceId);
        if (!current) {
          setError("Источник отсутствует в списке.");
          return;
        }
        setStatus(current);
        setError("");
        if (current.status === "pending") timer = window.setTimeout(poll, 3000);
      } catch {
        if (!controller.signal.aborted) {
          setError("Не удалось обновить статус импорта. Повторяем проверку.");
          timer = window.setTimeout(poll, 5000);
        }
      }
    }
    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [sourceId, load]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (step < 4) {
      if (step === 2 && !github && Boolean(form.folder_id.trim()) === Boolean(splitList(form.doc_ids).length)) {
        setError("Укажи ID папки или список документов.");
        return;
      }
      setStep(step + 1);
      return;
    }
    const payload = { ...form, paths: splitList(form.paths), doc_ids: splitList(form.doc_ids) };
    setBusy(true);
    try {
      if (verified === undefined) {
        const result = await load<{ documents: number }>("sources/preview", "POST", payload);
        if (result) setVerified(result.documents);
      } else {
        const result = await load<{ source_id: string }>("sources", "POST", payload);
        if (result) {
          setSourceId(result.source_id);
          setForm((current) => ({ ...current, credential: "" }));
          setStep(5);
          await onConnected();
        }
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Ошибка подключения.");
    } finally {
      setBusy(false);
    }
  }

  return <article>
    <h2>Подключение источника</h2>
    <ol className="source-steps">
      {steps.map((label, index) => <li key={label} aria-current={index === step ? "step" : undefined}>{label}</li>)}
    </ol>
    {error && <p role="alert">{error}</p>}
    {step < 5 ? <form onSubmit={(event) => void submit(event)}>
      <fieldset disabled={busy}>
        <legend>{steps[step]}</legend>
        {step === 0 && <>
          <label htmlFor="connect-connector">Тип</label>
          <select id="connect-connector" value={form.connector} onChange={(event) => {
            setForm({ ...initial, connector: event.target.value as Connection["connector"], name: form.name });
            setVerified(undefined);
          }}>
            <option value="github">Репозиторий GitHub</option>
            <option value="google_docs">Google Drive · папка или документы</option>
          </select>
          <label htmlFor="connect-name">Название</label>
          <input id="connect-name" required maxLength={200} value={form.name} onChange={(event) => change("name", event.target.value)} />
        </>}
        {step === 1 && <>
          <label htmlFor="connect-credential">{github
            ? "Токен GitHub только на чтение · пусто для публичного репозитория"
            : "OAuth2 authorized-user JSON с refresh token"}</label>
          <input id="connect-credential" type="password" required={!github} autoComplete="off" spellCheck={false}
            value={form.credential} onChange={(event) => change("credential", event.target.value)} />
        </>}
        {step === 2 && (github ? <>
          <label htmlFor="connect-repository">Репозиторий · owner/name</label>
          <input id="connect-repository" required value={form.repository} placeholder="synthetic/atlas"
            onChange={(event) => change("repository", event.target.value)} />
          <label htmlFor="connect-ref">Ветка, тег или SHA · пусто для ветки по умолчанию</label>
          <input id="connect-ref" value={form.ref} onChange={(event) => change("ref", event.target.value)} />
          <label htmlFor="connect-paths">Пути через запятую · README и docs/ входят по умолчанию</label>
          <input id="connect-paths" value={form.paths} placeholder="docs/, adr/"
            onChange={(event) => change("paths", event.target.value)} />
        </> : <>
          <label htmlFor="connect-folder">ID папки Drive · включая подпапки</label>
          <input id="connect-folder" value={form.folder_id} onChange={(event) => change("folder_id", event.target.value)} />
          <label htmlFor="connect-docs">ID документов через запятую · вместо папки</label>
          <input id="connect-docs" value={form.doc_ids} onChange={(event) => change("doc_ids", event.target.value)} />
        </>)}
        {step === 3 && <>
          <label htmlFor="connect-schedule">Расписание синхронизации</label>
          <select id="connect-schedule" value={form.schedule} onChange={(event) => change("schedule", event.target.value)}>
            <option value="manual">Вручную</option>
            <option value="15m">Каждые 15 минут</option>
            <option value="60m">Каждый час</option>
            <option value="24h">Раз в сутки</option>
          </select>
        </>}
        {step === 4 && <>
          <p>{form.name} · {github ? form.repository : form.folder_id || form.doc_ids}</p>
          {verified !== undefined && <p role="status">Доступ проверен. Подходящих документов: {verified}.</p>}
        </>}
        <div className="upload-actions">
          {step > 0 && <button type="button" onClick={() => { setError(""); setStep(step - 1); }}>Назад</button>}
          <button type="submit">{step < 4 ? "Далее" : verified === undefined ? "Проверить подключение" : "Подключить и запустить импорт"}</button>
        </div>
      </fieldset>
    </form> : <>
      <p role="status">{status?.status === "published" ? `Опубликовано документов: ${status.processed_documents ?? 0}.`
        : status?.status === "failed" ? `Импорт завершился ошибкой: ${status.last_error ?? "неизвестная ошибка"}.`
        : status?.status === "disabled" ? "Источник отключён."
        : `Импорт в очереди или выполняется${status?.attempts ? ` · завершено попыток: ${status.attempts}` : ""}.`}</p>
      {status?.status === "published" && <p>Выдай доступ агенту и группе в разделе «Доступ к источникам».</p>}
      <button type="button" onClick={() => {
        setForm(initial); setVerified(undefined); setStatus(undefined); setSourceId(""); setStep(0); setError("");
      }}>Подключить другой источник</button>
    </>}
  </article>;
}
