import { Fragment } from "react";
import { useEffect, useState, type FormEvent } from "react";
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

type Ranked = { id: string; name: string; count: number };
type Overview = {
  volume: { requests: number; agents: number; users: number; documents: number; chunks: number };
  security: { denied: number; deny_rate: number | null; blocked_documents: number; masking_matches: number; reasons: Ranked[]; rules: Ranked[] };
  quality: { answers: number; cited: number; citation_rate: number | null; unanswered: number; unanswered_rate: number | null;
    feedback: number; helpful: number; helpful_rate: number | null; average_ms: number | null;
    scores: { type: string; average: number; count: number }[] };
  series: { date: string; requests: number; denied: number; unanswered: number }[];
  top: Record<"agents" | "users" | "sources" | "documents" | "topics" | "unanswered", Ranked[]>;
};
type AuditEntry = {
  id: number; request_id: string; time: string; operation: string; status: string;
  agent: string | null; user_id: string | null; duration_ms: number | null;
  feedback: { helpful: boolean; comment: string } | null;
  details: {
    query?: string; role?: string; client?: string; client_id?: string; document_id?: string; source_id?: string;
    model?: string; tokens?: Record<string, number>; provider_cost_usd?: number; generation_ms?: number;
    policy?: { decision: string; reason: string; rule: string; allowed_versions?: number };
    retrieval?: { strategy: string; rerank: string | null; score_type: string; candidates: number; after_threshold: number };
    hits?: { document_id?: string; version_id: string; chunk_id: string; score: number; source_id: string; score_type?: string; rrf_score?: number }[];
    citations?: string[];
    masking?: { rule_id: string; location: string; action: string; count: number }[];
  };
};
type EventPage = { items: AuditEntry[]; total: number };

const operationNames: Record<string, string> = {
  search: "Поиск", answer: "Ответ", sources: "Каталог", document: "Документ", feedback: "Отзыв",
  upload: "Загрузка", import: "Импорт", change_grant: "Права источника",
  change_document_policy: "Права документа", save_mask_rule: "Правило маскирования",
};
const statusNames: Record<string, string> = {
  allow: "Разрешено", insufficient_evidence: "Недостаточно данных", invalid_credentials: "Ошибка входа",
  document_unavailable: "Документ недоступен", provider_error: "Ошибка провайдера", published: "Опубликовано",
  failed: "Сбой", queued: "В очереди", deny: "Отказано", document_forbidden: "Закрытый документ",
  login_required: "Вход обязателен", invalid_csrf_token: "Ошибка CSRF", no_visible_documents: "Нет доступных документов",
  visible_documents: "Есть документы по ACL", document_visible: "Документ доступен", access_changed: "Доступ изменился",
  authenticated_request: "Учётные данные проверены", document_not_published: "Документ не опубликован",
  agent_and_group_source_and_document_acl: "Права агента и группы", agent_and_user_credentials: "Проверка учётных данных",
};
const number = new Intl.NumberFormat("ru");
const percent = (value: number | null) => value === null ? "—" : `${number.format(value)}%`;
const milliseconds = (value: number | null | undefined) => value == null ? "—" : `${number.format(Math.round(value))} мс`;
const named = (value: string) => statusNames[value] ?? value;
const day = (date: Date) => date.toISOString().slice(0, 10);
const initialRange = () => {
  const end = new Date();
  const start = new Date(end.getTime() - 6 * 86400000);
  return { start: day(start), end: day(end) };
};
const emptyFilters = { operation: "", status: "", agent: "", user: "" };
const PAGE_SIZE = 25;

function Stat({ label, value, note }: { label: string; value: string | number; note?: string }) {
  return <div className="metric-stat"><span>{label}</span>
    <strong>{typeof value === "number" ? number.format(value) : value}</strong>
    {note && <small>{note}</small>}
  </div>;
}

function Ranking({ title, items, translate = false }: { title: string; items: Ranked[]; translate?: boolean }) {
  return <div className="metric-ranking"><h3>{title}</h3>
    {items.length > 0 ? <ol>{items.map((item) => <li key={item.id}>
      <div><span>{translate ? named(item.name) : item.name}</span><strong>{number.format(item.count)}</strong></div>
      <meter min={0} max={items[0].count} value={item.count} aria-label={item.name} />
    </li>)}</ol> : <p className="metric-empty">Нет данных за период</p>}
  </div>;
}

function EventDetails({ event }: { event: AuditEntry }) {
  const data = event.details ?? {};
  return <div className="event-details">
    <dl>
      <dt>Запрос</dt><dd><code>{event.request_id}</code></dd>
      <dt>Клиент и роль</dt><dd>{[data.client === "web" ? "Встроенный чат" : data.client === "agent_api" ? "Агентский API" : data.client,
        data.client_id, data.role].filter(Boolean).join(" · ") || "—"}</dd>
      <dt>Решение политики</dt><dd>{data.policy ? [named(data.policy.decision), named(data.policy.reason), named(data.policy.rule)].join(" · ") : "—"}</dd>
      <dt>Поиск</dt><dd>{data.retrieval ? `${data.retrieval.strategy} · ${data.retrieval.rerank ?? data.retrieval.score_type} · ${data.retrieval.candidates} кандидатов` : "—"}</dd>
      <dt>Модель</dt><dd>{data.model ?? "—"}</dd>
      <dt>Генерация</dt><dd>{milliseconds(data.generation_ms)}</dd>
      <dt>Токены</dt><dd>{data.tokens ? Object.entries(data.tokens).map(([name, count]) => `${name}: ${count}`).join(" · ") || "—" : "—"}</dd>
      {data.provider_cost_usd !== undefined && <><dt>Стоимость</dt><dd>${data.provider_cost_usd.toFixed(7)}</dd></>}
      {data.document_id && <><dt>Документ</dt><dd><code>{data.document_id}</code></dd></>}
    </dl>
    {data.query && <div><h3>Очищенный вопрос</h3><p className="excerpt">{data.query}</p></div>}
    {!!data.hits?.length && <div><h3>Результаты поиска</h3><ul>{data.hits.map((hit) => <li key={hit.chunk_id}>
      <strong>{hit.source_id}</strong> · {hit.score_type ?? "score"} {hit.score.toFixed(4)}
      {hit.rrf_score != null && hit.score_type !== "rrf" && ` · RRF ${hit.rrf_score.toFixed(4)}`}
      <small>Документ {hit.document_id ?? "—"} · версия {hit.version_id} · фрагмент {hit.chunk_id}</small>
    </li>)}</ul></div>}
    {!!data.citations?.length && <div><h3>Цитаты</h3><p className="excerpt">{data.citations.join("\n")}</p></div>}
    {!!data.masking?.length && <div><h3>Маскирование</h3><ul>{data.masking.map((item, index) => <li key={index}>
      {item.rule_id} · {item.location} · {item.action} × {item.count}
    </li>)}</ul></div>}
    {event.feedback && <div><h3>Отзыв</h3><p>{event.feedback.helpful ? "Полезно" : "Не полезно"}</p>
      {event.feedback.comment && <p className="excerpt">{event.feedback.comment}</p>}
    </div>}
  </div>;
}

export default function Monitoring({ browserSession }: { browserSession: boolean }) {
  const [key, setKey] = useState("");
  const [rangeForm, setRangeForm] = useState(initialRange);
  const [range, setRange] = useState(initialRange);
  const [filterForm, setFilterForm] = useState(emptyFilters);
  const [filters, setFilters] = useState(emptyFilters);
  const [page, setPage] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [summary, setSummary] = useState<Overview>();
  const [log, setLog] = useState<EventPage>();
  const [selected, setSelected] = useState<number>();
  const [summaryError, setSummaryError] = useState("");
  const [logError, setLogError] = useState("");
  const allowed = browserSession || Boolean(key);

  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    setSummary(undefined);
    setSummaryError("");
    const query = new URLSearchParams(range);
    fetch(`/v1/admin/monitoring/dashboard?${query}`, {
      signal: controller.signal, headers: key ? { "X-Operator-Key": key } : undefined,
    }).then((response) => {
      if (!response.ok) throw new Error(`Не удалось загрузить показатели · HTTP ${response.status}`);
      return response.json();
    }).then(setSummary).catch((error: Error) => {
      if (!controller.signal.aborted) setSummaryError(error.message);
    });
    return () => controller.abort();
  }, [range, refresh, key, allowed]);

  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    setLog(undefined);
    setSelected(undefined);
    setLogError("");
    const query = new URLSearchParams({ ...range, offset: String(page * PAGE_SIZE), limit: String(PAGE_SIZE) });
    for (const [name, value] of Object.entries(filters)) if (value.trim()) query.set(name, value.trim());
    fetch(`/v1/admin/monitoring/events?${query}`, {
      signal: controller.signal, headers: key ? { "X-Operator-Key": key } : undefined,
    }).then((response) => {
      if (!response.ok) throw new Error(`Не удалось загрузить журнал · HTTP ${response.status}`);
      return response.json();
    }).then(setLog).catch((error: Error) => {
      if (!controller.signal.aborted) setLogError(error.message);
    });
    return () => controller.abort();
  }, [range, filters, refresh, page, key, allowed]);

  function applyPeriod(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPage(0);
    setRange(rangeForm);
    setRefresh((old) => old + 1);
  }

  return <section className="monitoring">
    <div className="monitoring-header">
      <div><h1>Мониторинг знаний</h1><p>Запросы, безопасность и качество ответов RAG Hub</p></div>
      {allowed && <button type="button" className="secondary-button" onClick={() => setRefresh((old) => old + 1)}>Обновить</button>}
    </div>
    {!browserSession && <form className="admin-key-form" onSubmit={(event) => {
      event.preventDefault();
      setKey(String(new FormData(event.currentTarget).get("key") ?? ""));
      setRefresh((old) => old + 1);
    }}>
      <label htmlFor="monitor-key">Ключ оператора</label>
      <input id="monitor-key" name="key" type="password" autoComplete="off" required />
      <button>Открыть мониторинг</button>
    </form>}
    {allowed && <>
      <form className="monitoring-filters" onSubmit={applyPeriod}>
        <label>С даты <input type="date" required value={rangeForm.start} max={rangeForm.end}
          onChange={(event) => setRangeForm({ ...rangeForm, start: event.target.value })} /></label>
        <label>По дату <input type="date" required value={rangeForm.end} min={rangeForm.start} max={day(new Date())}
          onChange={(event) => setRangeForm({ ...rangeForm, end: event.target.value })} /></label>
        <button>Применить период</button>
        <small>UTC · до 90 дней</small>
      </form>
      {summaryError && <p role="alert">{summaryError}</p>}
      {!summary && !summaryError && <p role="status">Загрузка показателей…</p>}
      {summary && <>
        <div className="metric-grid" aria-label="Объём использования">
          <Stat label="Запросы" value={summary.volume.requests} />
          <Stat label="Уникальные агенты" value={summary.volume.agents} />
          <Stat label="Уникальные пользователи" value={summary.volume.users} />
          <Stat label="Документы" value={summary.volume.documents} note="Опубликованы сейчас" />
          <Stat label="Фрагменты" value={summary.volume.chunks} note="В опубликованных версиях" />
        </div>
        <article className="metric-panel"><h2>Запросы по дням</h2>
          <div className="metric-chart"><ResponsiveContainer>
            <AreaChart data={summary.series} margin={{ left: 0, right: 12, top: 8, bottom: 0 }}>
              <CartesianGrid stroke="var(--line)" strokeDasharray="4 4" vertical={false} />
              <XAxis dataKey="date" tickFormatter={(value: string) => value.slice(5)} tick={{ fill: "var(--muted)" }} />
              <YAxis allowDecimals={false} width={34} tick={{ fill: "var(--muted)" }} />
              <Tooltip contentStyle={{ background: "var(--panel)", borderColor: "var(--line)", borderRadius: 10 }}
                labelStyle={{ color: "var(--text)" }} />
              <Legend />
              <Area type="monotone" dataKey="requests" name="Все запросы" stroke="var(--accent-strong)" fill="var(--accent)" fillOpacity={0.24} strokeWidth={2} />
              <Area type="monotone" dataKey="denied" name="Отказы" stroke="var(--danger)" fill="var(--danger)" fillOpacity={0.08} strokeWidth={2} />
              <Area type="monotone" dataKey="unanswered" name="Без ответа" stroke="var(--chart-alt)" fill="var(--chart-alt)" fillOpacity={0.08} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer></div>
        </article>
        <div className="monitoring-columns">
          <article className="metric-panel"><h2>Безопасность</h2>
            <div className="metric-grid compact">
              <Stat label="Доля отказов" value={percent(summary.security.deny_rate)} note={`${summary.security.denied} отказов`} />
              <Stat label="Закрытые документы" value={summary.security.blocked_documents} note="Попытки доступа" />
              <Stat label="Маскирование" value={summary.security.masking_matches} note="Совпадения" />
            </div>
            <Ranking title="Причины отказов" items={summary.security.reasons} translate />
            <Ranking title="Срабатывания правил" items={summary.security.rules} />
          </article>
          <article className="metric-panel"><h2>Качество ответов</h2>
            <div className="metric-grid compact">
              <Stat label="С цитатами" value={percent(summary.quality.citation_rate)} note={`${summary.quality.cited} из ${summary.quality.answers}`} />
              <Stat label="Без ответа" value={percent(summary.quality.unanswered_rate)} note={`${summary.quality.unanswered} запросов`} />
              <Stat label="Полезно" value={percent(summary.quality.helpful_rate)} note={`${summary.quality.helpful} из ${summary.quality.feedback} оценок`} />
              <Stat label="Средняя задержка" value={milliseconds(summary.quality.average_ms)} note="По всем запросам" />
            </div>
            <h3 className="metric-subheading">Оценки релевантности фрагментов</h3>
            {summary.quality.scores.length > 0 ? <dl className="metric-scores">{summary.quality.scores.map((score) => <div key={score.type}>
              <dt>{score.type === "historical" ? "Исторические · тип не записан" : score.type}</dt>
              <dd>{score.average} · {score.count} оценок</dd>
            </div>)}</dl> : <p className="metric-empty">Нет результатов поиска за период</p>}
          </article>
        </div>
        <article className="metric-panel"><h2>Использование знаний</h2>
          <div className="ranking-grid">
            <Ranking title="Агенты" items={summary.top.agents} />
            <Ranking title="Пользователи" items={summary.top.users} />
            <Ranking title="Источники" items={summary.top.sources} />
            <Ranking title="Документы" items={summary.top.documents} />
            <Ranking title="Частые слова в вопросах" items={summary.top.topics} />
            <Ranking title="Вопросы без ответа" items={summary.top.unanswered} />
          </div>
        </article>
      </>}
      <article className="metric-panel"><h2>Журнал аудита</h2>
        <form className="monitoring-filters" onSubmit={(event) => {
          event.preventDefault(); setPage(0); setFilters({ ...filterForm });
        }}>
          <label>Операция <select value={filterForm.operation} onChange={(event) => setFilterForm({ ...filterForm, operation: event.target.value })}>
            <option value="">Все операции</option>
            {Object.entries(operationNames).map(([id, name]) => <option value={id} key={id}>{name}</option>)}
          </select></label>
          <label>Статус <select value={filterForm.status} onChange={(event) => setFilterForm({ ...filterForm, status: event.target.value })}>
            <option value="">Все статусы</option>
            {["allow", "insufficient_evidence", "document_unavailable", "invalid_credentials", "provider_error", "published", "failed", "queued"]
              .map((status) => <option value={status} key={status}>{named(status)}</option>)}
          </select></label>
          <label>Агент <input value={filterForm.agent} maxLength={128}
            onChange={(event) => setFilterForm({ ...filterForm, agent: event.target.value })} placeholder="ID агента" /></label>
          <label>Пользователь <input value={filterForm.user} maxLength={128}
            onChange={(event) => setFilterForm({ ...filterForm, user: event.target.value })} placeholder="Логин" /></label>
          <button>Фильтровать</button>
        </form>
        {logError && <p role="alert">{logError}</p>}
        {!log && !logError && <p role="status">Загрузка журнала…</p>}
        {log && (log.items.length > 0 ? <>
          <div className="scroll"><table className="audit-table">
            <thead><tr><th>Время</th><th>Операция</th><th>Агент / пользователь</th><th>Статус</th><th>Задержка</th><th>Детали</th></tr></thead>
            <tbody>{log.items.map((row) => <Fragment key={row.id}><tr>
              <td><time dateTime={row.time}>{new Date(row.time).toLocaleString("ru-RU")}</time></td>
              <td>{operationNames[row.operation] ?? row.operation}</td>
              <td>{row.agent ?? "—"} / {row.user_id ?? "—"}</td>
              <td><span className="audit-status" data-status={row.status}>{named(row.status)}</span></td>
              <td>{milliseconds(row.duration_ms)}</td>
              <td><button className="secondary-button" type="button" aria-expanded={selected === row.id}
                onClick={() => setSelected(selected === row.id ? undefined : row.id)}>{selected === row.id ? "Скрыть" : "Открыть"}</button></td>
            </tr>
            {selected === row.id && <tr className="audit-details-row">
              <td colSpan={6}><EventDetails event={row} /></td>
            </tr>}
            </Fragment>)}</tbody>
          </table></div>
        </> : <p className="metric-empty">Записей по этим фильтрам нет</p>)}
        {log && log.total > 0 && <div className="audit-pagination">
          <button className="secondary-button" type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Назад</button>
          <span>{page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, log.total)} из {log.total}</span>
          <button className="secondary-button" type="button" disabled={(page + 1) * PAGE_SIZE >= log.total}
            onClick={() => setPage(page + 1)}>Далее</button>
        </div>}
      </article>
    </>}
  </section>;
}
