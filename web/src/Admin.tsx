import { useState, type FormEvent } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

type Source = { id: string; name: string; kind: string; status: string | null; attempts: number | null };
type Grant = { principal_id: string; source_id: string };
type Matrix = { subjects: { id: string; kind: string }[]; sources: string[]; grants: Grant[] };
type Audit = {
  id: number;
  request_id: string;
  operation: string;
  status: string;
  agent: string | null;
  user_id: string | null;
  details: { source_id?: string; hits?: { source_id: string }[] };
};
type Rule = { id: string; pattern: string; action: string };
type Count = { name: string; count: number };

export default function Admin() {
  const [key, setKey] = useState("");
  const [sources, setSources] = useState<Source[]>();
  const [matrix, setMatrix] = useState<Matrix>();
  const [events, setEvents] = useState<Audit[]>();
  const [rules, setRules] = useState<Rule[]>();
  const [sample, setSample] = useState("");
  const [masked, setMasked] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [uploadNotice, setUploadNotice] = useState("");
  const [dimension, setDimension] = useState("agent");

  async function load<T>(path: string, method = "GET", body?: unknown): Promise<T | undefined> {
    const response = await fetch(`/v1/admin/${path}`, {
      method,
      headers: { "X-Operator-Key": key, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 403 && method === "GET") return undefined;
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  }

  async function operate(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Ошибка запроса");
    } finally {
      setBusy(false);
    }
  }

  function open(event: FormEvent) {
    event.preventDefault();
    void operate(async () => {
      const [nextSources, nextMatrix, nextEvents, nextRules] = await Promise.all([
        load<Source[]>("sources"), load<Matrix>("grants"), load<Audit[]>("audit"), load<Rule[]>("rules"),
      ]);
      setSources(nextSources);
      setMatrix(nextMatrix);
      setEvents(nextEvents);
      setRules(nextRules);
      if (!nextSources && !nextMatrix) setError("Ключ не даёт доступа к администрированию.");
    });
  }

  async function refreshSources() {
    const [nextSources, nextMatrix] = await Promise.all([
      load<Source[]>("sources"), load<Matrix>("grants"),
    ]);
    setSources(nextSources);
    setMatrix(nextMatrix);
  }

  function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = new FormData(form).get("document");
    if (!(file instanceof File) || !file.size) {
      setError("Выберите непустой файл.");
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setError("Файл превышает 10 МБ.");
      return;
    }
    setUploadNotice("");
    void operate(async () => {
      const response = await fetch("/v1/admin/uploads", {
        method: "POST",
        headers: {
          "X-Operator-Key": key,
          "X-Upload-Filename": encodeURIComponent(file.name),
          "Content-Type": "application/octet-stream",
        },
        body: file,
      });
      if (response.status === 413) throw new Error("Файл превышает 10 МБ.");
      if (response.status === 415) throw new Error("Этот формат не поддерживается.");
      if (!response.ok) throw new Error(`Загрузка не удалась · HTTP ${response.status}`);
      form.reset();
      setUploadNotice("Файл принят. После индексации обновите статус и выдайте доступ агенту и пользователю.");
      await refreshSources();
    });
  }

  const counts = new Map<string, number>();
  for (const event of events ?? []) {
    const groups = dimension === "source"
      ? [...new Set([event.details.source_id, ...(event.details.hits ?? []).map((hit) => hit.source_id)].filter(Boolean))]
      : [dimension === "agent" ? event.agent : event.user_id];
    for (const group of groups) if (group) counts.set(group, (counts.get(group) ?? 0) + 1);
  }
  const chart: Count[] = [...counts].map(([name, count]) => ({ name, count }));

  return (
    <section>
      <form onSubmit={open}>
        <label htmlFor="operator">Ключ оператора</label>
        <input id="operator" type="password" autoComplete="off" disabled={busy} value={key} onChange={(event) => {
          setKey(event.target.value);
          setSources(undefined);
          setMatrix(undefined);
          setEvents(undefined);
          setRules(undefined);
          setSample("");
          setMasked("");
          setError("");
          setUploadNotice("");
        }} />
        <button disabled={!key || busy}>Загрузить данные</button>
      </form>
      {error && <p role="alert">{error}</p>}
      {sources && <article>
        <h2>Загрузка файла</h2>
        <form onSubmit={upload}>
          <label htmlFor="document-upload">Документ · TXT, PDF, DOCX, Markdown или HTML · до 10 МБ</label>
          <input id="document-upload" name="document" type="file" accept=".txt,.pdf,.docx,.md,.html" required disabled={busy} />
          <button type="submit" disabled={busy}>Загрузить файл</button>
        </form>
        {uploadNotice && <p role="status">{uploadNotice}</p>}
      </article>}
      {sources && <article><h2>Синхронизация</h2>
        <button type="button" disabled={busy} onClick={() => void operate(refreshSources)}>Обновить статус</button>
        <table><thead><tr><th>Источник</th><th>Тип</th><th>Статус</th><th>Попытки</th></tr></thead>
          <tbody>{sources.map((source) => <tr key={source.id}><td title={source.id}>{source.name}</td><td>{source.kind}</td>
            <td>{source.status ?? "—"}</td><td>{source.attempts ?? 0}</td></tr>)}</tbody></table>
      </article>}
      {matrix && <article><h2>Доступ к источникам</h2>
        <div className="scroll"><table><thead><tr><th>Принципал</th>
          {matrix.sources.map((source) => <th key={source} title={source}>{sources?.find((item) => item.id === source)?.name ?? source}</th>)}</tr></thead>
          <tbody>{matrix.subjects.map((subject) => <tr key={subject.id}><td>{subject.id} · {subject.kind}</td>
            {matrix.sources.map((source) => <td key={source}><input type="checkbox" disabled={busy}
              aria-label={`Доступ ${subject.id} к ${source}`}
              checked={matrix.grants.some((grant) => grant.principal_id === subject.id && grant.source_id === source)}
              onChange={(event) => {
                const allowed = event.target.checked;
                void operate(async () => {
                  await load("grants", "PUT", { subject: subject.id, source, allowed });
                  setMatrix(await load<Matrix>("grants"));
                });
              }} /></td>)}</tr>)}</tbody></table></div>
      </article>}
      {rules && <article><h2>Проверка правил маскирования</h2>
        <form onSubmit={(event) => {
          event.preventDefault();
          void operate(async () => {
            const result = await load<{ text: string }>("rules/test", "POST", { text: sample });
            setMasked(result?.text ?? "");
          });
        }}>
          <label htmlFor="sample">До</label>
          <textarea id="sample" value={sample} maxLength={10000} onChange={(event) => {
            setSample(event.target.value);
            setMasked("");
          }} />
          <button disabled={busy || !sample}>Проверить</button>
        </form>
        {masked && <div><h3>После</h3><p className="excerpt">{masked}</p></div>}
        <details><summary>Предустановленные правила</summary>
          <ul>{rules.map((rule) => <li className="excerpt" key={rule.id}><strong>{rule.id}</strong> · <code>{rule.pattern}</code></li>)}</ul>
        </details>
      </article>}
      {events && <article><h2>Аудит</h2>
        <label htmlFor="dimension">Группировать события</label>
        <select id="dimension" value={dimension} onChange={(event) => setDimension(event.target.value)}>
          <option value="agent">По агенту</option><option value="user">По пользователю</option>
          <option value="source">По источнику</option>
        </select>
        {chart.length > 0 && <div style={{ height: 220 }}><ResponsiveContainer>
          <BarChart data={chart}><CartesianGrid stroke="#d5deeb" /><XAxis dataKey="name" /><YAxis allowDecimals={false} />
            <Tooltip /><Bar dataKey="count" name="События" fill="#234da8" /></BarChart>
        </ResponsiveContainer></div>}
        <div className="scroll"><table><thead><tr><th>Запрос</th><th>Операция</th><th>Статус</th></tr></thead>
          <tbody>{events.map((event) => <tr key={event.id}><td>{event.request_id}</td>
            <td>{event.operation}</td><td>{event.status}</td></tr>)}</tbody></table></div>
      </article>}
    </section>
  );
}
