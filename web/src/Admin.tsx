import { useState, type FormEvent } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

type Source = { id: string; name: string; kind: string; status: string | null; attempts: number | null };
type Upload = { job_id: string; document_id: string; name: string; status: string; attempts: number };
type Grant = { principal_id: string; source_id: string };
type Matrix = { subjects: { id: string; name: string; kind: string }[]; sources: string[]; grants: Grant[] };
type AccessGroup = { id: string; name: string; member_count: number };
type Account = { id: string; role: string; group_id: string | null; has_login: boolean };
const roleLabels = {
  user: "Пользователь",
  platform_admin: "Администратор платформы",
  knowledge_owner: "Владелец знаний",
  security: "ИБ-специалист",
};
type DocumentPolicy = { id: string; title: string; restricted: boolean; principals: string[] };
type Audit = {
  id: number;
  request_id: string;
  operation: string;
  status: string;
  agent: string | null;
  user_id: string | null;
  details: { source_id?: string; hits?: { source_id: string }[] };
};
type Rule = {
  id: string; pattern: string; flags: string; priority: number; exclusions: string[];
  action: "replace" | "remove" | "tail" | "hmac"; scope: "both" | "index" | "delivery";
  enabled: boolean; tail: number;
};
const newRule: Rule = {
  id: "", pattern: "", flags: "", priority: 100, exclusions: [], action: "replace",
  scope: "both", enabled: true, tail: 4,
};
type Count = { name: string; count: number };

export default function Admin({ csrfToken }: { csrfToken: string | null }) {
  const [key, setKey] = useState("");
  const [sources, setSources] = useState<Source[]>();
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [matrix, setMatrix] = useState<Matrix>();
  const [groups, setGroups] = useState<AccessGroup[]>();
  const [accounts, setAccounts] = useState<Account[]>();
  const [accountNotice, setAccountNotice] = useState("");
  const [documentSource, setDocumentSource] = useState("");
  const [documents, setDocuments] = useState<DocumentPolicy[]>([]);
  const [documentPolicy, setDocumentPolicy] = useState<DocumentPolicy>();
  const [policyNotice, setPolicyNotice] = useState("");
  const [events, setEvents] = useState<Audit[]>();
  const [rules, setRules] = useState<Rule[]>();
  const [draft, setDraft] = useState<Rule>();
  const [exclusions, setExclusions] = useState("");
  const [ruleNotice, setRuleNotice] = useState("");
  const [testScope, setTestScope] = useState<"delivery" | "index">("delivery");
  const [sample, setSample] = useState("");
  const [masked, setMasked] = useState<string>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [uploadNotice, setUploadNotice] = useState("");
  const [dimension, setDimension] = useState("agent");

  const authorization: Record<string, string> = csrfToken
    ? { "X-CSRF-Token": csrfToken }
    : { "X-Operator-Key": key };

  async function load<T>(path: string, method = "GET", body?: unknown): Promise<T | undefined> {
    const response = await fetch(`/v1/admin/${path}`, {
      method,
      headers: { ...authorization, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 403 && method === "GET") return undefined;
    if (!response.ok) {
      const error = await response.json().catch(() => undefined);
      const messages: Record<string, string> = {
        invalid_regex: "Некорректное регулярное выражение.",
        empty_match: "Выражение совпадает с пустой строкой.",
        mask_timeout: "Превышено время выполнения регулярного выражения.",
        group_has_members: "Сначала переведите участников в другую группу.",
        group_already_exists: "Группа с таким названием уже существует.",
        user_already_exists: "Этот логин уже занят.",
        group_not_found: "Группа больше не существует.",
        hmac_key_required: "Для HMAC задайте MASK_HMAC_KEY на сервере.",
      };
      throw new Error(messages[error?.detail] ?? `HTTP ${response.status}`);
    }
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
      const [nextSources, nextMatrix, nextEvents, nextRules, nextUploads, nextGroups, nextAccounts] = await Promise.all([
        load<Source[]>("sources"), load<Matrix>("grants"), load<Audit[]>("audit"), load<Rule[]>("rules"), load<Upload[]>("uploads"), load<AccessGroup[]>("groups"), load<Account[]>("users"),
      ]);
      setSources(nextSources);
      setMatrix(nextMatrix);
      setEvents(nextEvents);
      setRules(nextRules);
      setUploads(nextUploads ?? []);
      setGroups(nextGroups);
      setAccounts(nextAccounts);
      if (!nextSources && !nextMatrix) setError("Ключ не даёт доступа к администрированию.");
    });
  }

  async function refreshAccounts() {
    const [nextGroups, nextAccounts, nextMatrix] = await Promise.all([
      load<AccessGroup[]>("groups"), load<Account[]>("users"), load<Matrix>("grants"),
    ]);
    setGroups(nextGroups);
    setAccounts(nextAccounts);
    setMatrix(nextMatrix);
    setDocumentPolicy(undefined);
  }

  function createGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    void operate(async () => {
      await load("groups", "POST", { name: values.get("group-name") });
      form.reset();
      await refreshAccounts();
      setAccountNotice("Группа создана.");
    });
  }

  function createAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    void operate(async () => {
      await load("users", "POST", {
        username: values.get("new-user"), password: values.get("new-password"),
        group_id: values.get("new-group"), role: values.get("new-role"),
      });
      form.reset();
      await refreshAccounts();
      setAccountNotice("Учётная запись создана.");
    });
  }

  async function refreshSources() {
    const [nextSources, nextMatrix, nextUploads] = await Promise.all([
      load<Source[]>("sources"), load<Matrix>("grants"), load<Upload[]>("uploads"),
    ]);
    setSources(nextSources);
    setMatrix(nextMatrix);
    setUploads(nextUploads ?? []);
    if (documentSource) {
      const updated = await load<DocumentPolicy[]>(`documents?source_id=${encodeURIComponent(documentSource)}`) ?? [];
      setDocuments(updated);
      setDocumentPolicy((current) => updated.find((doc) => doc.id === current?.id));
    }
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
          ...authorization,
          "X-Upload-Filename": encodeURIComponent(file.name),
          "Content-Type": "application/octet-stream",
        },
        body: file,
      });
      if (response.status === 413) throw new Error("Файл превышает 10 МБ.");
      if (response.status === 415) throw new Error("Этот формат не поддерживается.");
      if (!response.ok) throw new Error(`Загрузка не удалась · HTTP ${response.status}`);
      form.reset();
      setUploadNotice("Файл принят. После индексации обновите статус и откройте «Загруженные файлы» в разделе доступа к документам.");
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
      <form className="admin-key-form" onSubmit={open}>
        {!csrfToken && <><label htmlFor="operator">Ключ оператора</label>
        <input id="operator" type="password" autoComplete="off" disabled={busy} value={key} onChange={(event) => {
          setKey(event.target.value);
          setSources(undefined);
          setUploads([]);
          setMatrix(undefined);
          setGroups(undefined);
          setAccounts(undefined);
          setAccountNotice("");
          setDocumentSource("");
          setDocuments([]);
          setDocumentPolicy(undefined);
          setPolicyNotice("");
          setEvents(undefined);
          setRules(undefined);
          setDraft(undefined);
          setExclusions("");
          setRuleNotice("");
          setSample("");
          setMasked(undefined);
          setError("");
          setUploadNotice("");
        }} /></>}
        <button disabled={(!csrfToken && !key) || busy}>Загрузить данные</button>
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
        {uploads.length > 0 && <>
          <button type="button" disabled={busy} onClick={() => void operate(refreshSources)}>Обновить статус загрузок</button>
          <table><thead><tr><th>Файл</th><th>Статус</th><th>Попытки</th></tr></thead>
            <tbody>{uploads.map((file) => <tr key={file.job_id}><td>{file.name}</td>
              <td>{file.status}</td><td>{file.attempts}</td></tr>)}</tbody></table>
        </>}
      </article>}
      {sources && <article><h2>Синхронизация</h2>
        <button type="button" disabled={busy} onClick={() => void operate(refreshSources)}>Обновить статус</button>
        <table><thead><tr><th>Источник</th><th>Тип</th><th>Статус</th><th>Попытки</th></tr></thead>
          <tbody>{sources.filter((source) => source.id !== "uploads").map((source) => <tr key={source.id}><td title={source.id}>{source.name}</td><td>{source.kind}</td>
            <td>{source.status ?? "—"}</td><td>{source.attempts ?? 0}</td></tr>)}</tbody></table>
      </article>}
      {groups && accounts && <>
        <article>
          <h2>Группы доступа</h2>
          <form onSubmit={createGroup}>
            <label htmlFor="group-name">Название группы</label>
            <input id="group-name" name="group-name" maxLength={128} required disabled={busy} />
            <button type="submit" disabled={busy}>Создать группу</button>
          </form>
          <div className="scroll"><table>
            <thead><tr><th>Группа</th><th>Участники</th><th>Действие</th></tr></thead>
            <tbody>{groups.map((group) => <tr key={group.id}>
              <td>{group.name}</td><td>{group.member_count}</td>
              <td><button type="button" disabled={busy || group.member_count > 0}
                title={group.member_count ? "Сначала переведите участников в другую группу" : undefined}
                onClick={() => void operate(async () => {
                  await load(`groups/${group.id}`, "DELETE");
                  await refreshAccounts();
                  setAccountNotice("Группа удалена.");
                })}>Удалить</button></td>
            </tr>)}</tbody>
          </table></div>
        </article>
        <article>
          <h2>Пользователи</h2>
          <form onSubmit={createAccount}>
            <label htmlFor="new-user">Логин</label>
            <input id="new-user" name="new-user" pattern={"[a-zA-Z0-9_.\\-]{1,128}"} maxLength={128}
              autoComplete="off" disabled={busy} required />
            <label htmlFor="new-password">Пароль · от 12 символов</label>
            <input id="new-password" name="new-password" type="password" autoComplete="new-password"
              minLength={12} maxLength={256} disabled={busy} required />
            <label htmlFor="new-group">Группа</label>
            <select id="new-group" name="new-group" defaultValue="" required disabled={busy}>
              <option value="">Выберите группу</option>
              {groups.map((group) => <option value={group.id} key={group.id}>{group.name}</option>)}
            </select>
            <label htmlFor="new-role">Роль</label>
            <select id="new-role" name="new-role" defaultValue="user" disabled={busy}>
              {Object.entries(roleLabels).map(([role, label]) => <option value={role} key={role}>{label}</option>)}
            </select>
            <button type="submit" disabled={busy || groups.length === 0}>Создать пользователя</button>
          </form>
          {accountNotice && <p role="status">{accountNotice}</p>}
          <div className="scroll"><table>
            <thead><tr><th>Логин</th><th>Роль</th><th>Группа</th></tr></thead>
            <tbody>{accounts.map((account) => <tr key={account.id}>
              <td>{account.id}{!account.has_login && " · без пароля"}</td>
              <td>{roleLabels[account.role as keyof typeof roleLabels] ?? account.role}</td>
              <td><select value={account.group_id ?? ""} disabled={busy} aria-label={`Группа пользователя ${account.id}`}
                onChange={(event) => {
                  const group_id = event.target.value;
                  void operate(async () => {
                    await load(`users/${encodeURIComponent(account.id)}/group`, "PUT", { group_id });
                    await refreshAccounts();
                    setAccountNotice("Группа пользователя изменена.");
                  });
                }}>
                <option value="" disabled>Без группы</option>
                {groups.map((group) => <option value={group.id} key={group.id}>{group.name}</option>)}
              </select></td>
            </tr>)}</tbody>
          </table></div>
        </article>
      </>}
      {matrix && <article><h2>Доступ к источникам</h2>
        <div className="scroll"><table><thead><tr><th>Группа или агент</th>
          {matrix.sources.map((source) => <th key={source} title={source}>{sources?.find((item) => item.id === source)?.name ?? (source === "uploads" ? "Загруженные файлы" : source)}</th>)}</tr></thead>
          <tbody>{matrix.subjects.map((subject) => <tr key={subject.id}><td>{subject.name} · {subject.kind === "group" ? "группа" : "агент"}</td>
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
      {matrix && <article><h2>Доступ к документам</h2>
        <label htmlFor="document-source">Источник</label>
        <select id="document-source" disabled={busy} value={documentSource} onChange={(event) => {
          const value = event.target.value;
          setDocumentSource(value);
          setDocuments([]);
          setDocumentPolicy(undefined);
          setPolicyNotice("");
          if (value) void operate(async () => {
            setDocuments(await load<DocumentPolicy[]>(`documents?source_id=${encodeURIComponent(value)}`) ?? []);
          });
        }}>
          <option value="">Выберите источник</option>
          {matrix.sources.map((source) => <option value={source} key={source}>
            {sources?.find((item) => item.id === source)?.name ?? (source === "uploads" ? "Загруженные файлы" : source)}
          </option>)}
        </select>
        {documentSource && <><label htmlFor="policy-document">Документ</label>
          <select id="policy-document" disabled={busy} value={documentPolicy?.id ?? ""} onChange={(event) => {
            setDocumentPolicy(documents.find((doc) => doc.id === event.target.value));
            setPolicyNotice("");
          }}>
            <option value="">{documents.length ? "Выберите документ" : "Нет опубликованных документов"}</option>
            {documents.map((doc) => <option value={doc.id} key={doc.id}>{doc.title}</option>)}
          </select>
        </>}
        {documentPolicy && <form onSubmit={(event) => {
          event.preventDefault();
          void operate(async () => {
            await load(`documents/${documentPolicy.id}/access`, "PUT", {
              restricted: documentPolicy.restricted, principals: documentPolicy.principals,
            });
            const updated = await load<DocumentPolicy[]>(`documents?source_id=${encodeURIComponent(documentSource)}`) ?? [];
            setDocuments(updated);
            setDocumentPolicy(updated.find((doc) => doc.id === documentPolicy.id));
            setPolicyNotice("Права документа сохранены.");
          });
        }}>
          <label><input type="checkbox" checked={documentPolicy.restricted} disabled={busy}
            onChange={(event) => setDocumentPolicy({ ...documentPolicy, restricted: event.target.checked })} />
            {" "}Ограничить доступ к документу</label>
          {documentPolicy.restricted && <fieldset disabled={busy}>
            <legend>Разрешённые агенты и группы</legend>
            <p>Для чтения нужны права и на источник, и на этот документ.</p>
            {matrix.subjects.map((subject) => <label key={subject.id}>
              <input type="checkbox" checked={documentPolicy.principals.includes(subject.id)}
                onChange={(event) => {
                  const principals = event.target.checked
                    ? [...documentPolicy.principals, subject.id]
                    : documentPolicy.principals.filter((id) => id !== subject.id);
                  setDocumentPolicy({ ...documentPolicy, principals });
                }} />
              {" "}{subject.name} · {subject.kind === "group" ? "группа" : "агент"}
            </label>)}
          </fieldset>}
          <button type="submit" disabled={busy}>Сохранить доступ</button>
        </form>}
        {policyNotice && <p role="status">{policyNotice}</p>}
      </article>}
      {rules && <article><h2>Правила маскирования</h2>
        <label htmlFor="edit-rule">Выберите правило</label>
        <select id="edit-rule" value={draft?.id && rules.some((rule) => rule.id === draft.id) ? draft.id : draft ? "__new" : ""}
          disabled={busy} onChange={(event) => {
            const value = event.target.value;
            const selected = value === "__new" ? { ...newRule } : rules.find((rule) => rule.id === value);
            setDraft(selected);
            setExclusions(selected?.exclusions.join("\n") ?? "");
            setRuleNotice("");
            setMasked(undefined);
          }}>
          <option value="">Проверить текущий набор</option>
          <option value="__new">Добавить правило</option>
          {rules.map((rule) => <option value={rule.id} key={rule.id}>{rule.id}{rule.enabled ? "" : " · отключено"}</option>)}
        </select>
        {draft && <form onSubmit={(event) => {
          event.preventDefault();
          void operate(async () => {
            const result = await load<{ requeued: number; missing_originals: string[] }>(
              "rules", "PUT", { ...draft, exclusions: exclusions.split("\n").filter(Boolean) },
            );
            setRules(await load<Rule[]>("rules"));
            await refreshSources();
            if (result) {
              setRuleNotice(
                `Правило сохранено. Источников в очереди переиндексации: ${result.requeued}.` +
                (result.missing_originals.length ? ` Нужна повторная загрузка файлов без оригинала: ${result.missing_originals.length}.` : ""),
              );
            }
          });
        }}>
          <fieldset disabled={busy}>
            <label htmlFor="rule-id">Идентификатор</label>
            <input id="rule-id" required pattern="[A-Z][A-Z0-9_]{0,47}" maxLength={48} value={draft.id}
              readOnly={rules.some((rule) => rule.id === draft.id)}
              onChange={(event) => setDraft({ ...draft, id: event.target.value })} />
            <label htmlFor="rule-pattern">Регулярное выражение</label>
            <textarea id="rule-pattern" required maxLength={1000} value={draft.pattern}
              onChange={(event) => setDraft({ ...draft, pattern: event.target.value })} />
            <label htmlFor="rule-flags">Флаги i, m, s</label>
            <input id="rule-flags" pattern="[ims]{0,3}" maxLength={3} value={draft.flags}
              onChange={(event) => setDraft({ ...draft, flags: event.target.value })} />
            <label htmlFor="rule-priority">Приоритет · меньшие значения срабатывают раньше</label>
            <input id="rule-priority" type="number" min={0} max={10000} required value={draft.priority}
              onChange={(event) => setDraft({ ...draft, priority: Number(event.target.value) })} />
            <label htmlFor="rule-scope">Область применения</label>
            <select id="rule-scope" value={draft.scope}
              onChange={(event) => setDraft({ ...draft, scope: event.target.value as Rule["scope"] })}>
              <option value="both">Индексация и выдача</option>
              <option value="delivery">Только выдача</option>
              <option value="index">Только индексация</option>
            </select>
            <label htmlFor="rule-action">Действие</label>
            <select id="rule-action" value={draft.action}
              onChange={(event) => setDraft({ ...draft, action: event.target.value as Rule["action"] })}>
              <option value="replace">Заменить меткой</option>
              <option value="remove">Удалить совпадение</option>
              <option value="tail">Оставить хвост</option>
              <option value="hmac">Заменить HMAC</option>
            </select>
            {draft.action === "tail" && <label>Символов в хвосте <input type="number" min={1} max={12} required
              value={draft.tail} onChange={(event) => setDraft({ ...draft, tail: Number(event.target.value) })} /></label>}
            <label htmlFor="rule-exclusions">Исключения · по одному точному совпадению на строку</label>
            <textarea id="rule-exclusions" value={exclusions} onChange={(event) => setExclusions(event.target.value)} />
            <label><input type="checkbox" checked={draft.enabled}
              onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /> Правило включено</label>
            <button type="submit">Сохранить правило</button>
          </fieldset>
        </form>}
        {ruleNotice && <p role="status">{ruleNotice}</p>}
        <h3>Тестер</h3>
        <form onSubmit={(event) => {
          event.preventDefault();
          void operate(async () => {
            const rule = draft ? { ...draft, exclusions: exclusions.split("\n").filter(Boolean) } : undefined;
            const result = await load<{ text: string }>("rules/test", "POST", { text: sample, scope: testScope, rule });
            setMasked(result?.text ?? "");
          });
        }}>
          <label htmlFor="test-scope">Проверить обработку</label>
          <select id="test-scope" value={testScope}
            onChange={(event) => setTestScope(event.target.value as "index" | "delivery")}>
            <option value="delivery">При выдаче</option>
            <option value="index">При индексации</option>
          </select>
          <label htmlFor="sample">До</label>
          <textarea id="sample" value={sample} maxLength={10000} onChange={(event) => {
            setSample(event.target.value);
            setMasked(undefined);
          }} />
          <button disabled={busy || !sample || Boolean(draft && (!draft.id || !draft.pattern))}>Проверить</button>
        </form>
        {masked !== undefined && <div><h3>После</h3><p className="excerpt">{masked || "Пустой текст"}</p></div>}
      </article>}
      {events && <article><h2>Аудит</h2>
        <label htmlFor="dimension">Группировать события</label>
        <select id="dimension" value={dimension} onChange={(event) => setDimension(event.target.value)}>
          <option value="agent">По агенту</option><option value="user">По пользователю</option>
          <option value="source">По источнику</option>
        </select>
        {chart.length > 0 && <div style={{ height: 220 }}><ResponsiveContainer>
          <BarChart data={chart}><CartesianGrid stroke="#30333c" /><XAxis dataKey="name" tick={{ fill: "#b6bac5" }} /><YAxis allowDecimals={false} tick={{ fill: "#b6bac5" }} />
            <Tooltip contentStyle={{ background: "#1d2027", borderColor: "#49415f" }} labelStyle={{ color: "#e8eaf0" }} /><Bar dataKey="count" name="События" fill="#9278f5" /></BarChart>
        </ResponsiveContainer></div>}
        <div className="scroll"><table><thead><tr><th>Запрос</th><th>Операция</th><th>Статус</th></tr></thead>
          <tbody>{events.map((event) => <tr key={event.id}><td>{event.request_id}</td>
            <td>{event.operation}</td><td>{event.status}</td></tr>)}</tbody></table></div>
      </article>}
    </section>
  );
}
