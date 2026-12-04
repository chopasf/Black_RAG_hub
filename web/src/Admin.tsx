import { Fragment, useCallback, useEffect, useState, type FormEvent } from "react";
import { groupSources, type Source as SourceInfo } from "./sourceGroups";
import KnowledgeCatalog from "./KnowledgeCatalog";
import SourceWizard from "./SourceWizard";

type Source = SourceInfo & {
  status: string | null; attempts: number | null;
  connector?: string; enabled?: boolean; schedule?: string; processed_documents?: number;
  last_error?: string; last_sync_at?: string;
};
function matchesName(name: string, query: string) {
  const searchable = name.toLocaleLowerCase();
  return query.toLocaleLowerCase().trim().split(/\s+/).every((part) => searchable.includes(part));
}

function fileType(name: string) {
  const extension = name.match(/\.([a-z0-9]+)$/i)?.[1]?.toLowerCase();
  return extension && ["pdf", "docx", "txt", "md", "html"].includes(extension) ? extension : "other";
}

type Upload = { job_id: string; document_id: string; name: string; status: string; attempts: number };
type Grant = { principal_id: string; source_id: string };
type Matrix = {
  subjects: { id: string; name: string; kind: string }[];
  sources: string[];
  source_details?: SourceInfo[];
  grants: Grant[];
};
type AccessGroup = { id: string; name: string; member_count: number };
type Agent = { id: string; has_key: boolean; chat_groups: string[] };
type AgentKey = { id: string; api_key: string };
type Account = { id: string; username: string; role: string; group_id: string | null; has_login: boolean };
const roleLabels = {
  user: "Пользователь",
  platform_admin: "Администратор платформы",
  knowledge_owner: "Владелец знаний",
  security: "ИБ-специалист",
};
type DocumentPolicy = { id: string; title: string; restricted: boolean; principals: string[] };
type Rule = {
  id: string; pattern: string; flags: string; priority: number; exclusions: string[];
  action: "replace" | "remove" | "tail" | "hmac"; scope: "both" | "index" | "delivery";
  enabled: boolean; tail: number;
};
type MaskRange = [number, number];
type MaskPreview = {
  text: string;
  before_ranges: MaskRange[];
  after_ranges: MaskRange[];
  matches: { rule_id: string; count: number; action: Rule["action"] }[];
  warnings: { rule_id: string; code: keyof typeof maskWarnings }[];
};

const maskWarnings = {
  greedy_wildcard: "Жадный шаблон .* или .+ может захватить соседний текст.",
  task_id_match: "Правило затронуло идентификатор задачи. Проверьте, должно ли оно скрывать такие номера.",
  wide_match: "Одно совпадение захватило не менее половины текста на этом этапе проверки.",
};

function HighlightedSample({ text, ranges }: { text: string; ranges: MaskRange[] }) {
  // Python offsets count Unicode code points, including emoji.
  const chars = Array.from(text);
  let cursor = 0;
  return <p className="excerpt mask-preview-text">
    {ranges.map(([start, end]) => {
      const prefix = chars.slice(cursor, start).join("");
      cursor = end;
      return <Fragment key={start}>{prefix}<mark>{chars.slice(start, end).join("")}</mark></Fragment>;
    })}
    {chars.slice(cursor).join("") || (chars.length === 0 ? "Пустой текст" : "")}
  </p>;
}

const newRule: Rule = {
  id: "", pattern: "", flags: "", priority: 100, exclusions: [], action: "replace",
  scope: "both", enabled: true, tail: 4,
};

export default function Admin({ csrfToken }: { csrfToken: string | null }) {
  const [key, setKey] = useState("");
  const [connectNotice, setConnectNotice] = useState("");
  const [sources, setSources] = useState<Source[]>();
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [matrix, setMatrix] = useState<Matrix>();
  const [groups, setGroups] = useState<AccessGroup[]>();
  const [agents, setAgents] = useState<Agent[]>();
  const [issuedKey, setIssuedKey] = useState<AgentKey>();
  const [agentNotice, setAgentNotice] = useState("");
  const [accounts, setAccounts] = useState<Account[]>();
  const [accountNotice, setAccountNotice] = useState("");
  const [groupNotice, setGroupNotice] = useState("");
  const [editingGroup, setEditingGroup] = useState<AccessGroup>();
  const [editingAccount, setEditingAccount] = useState<Account>();
  const [documentSource, setDocumentSource] = useState("");
  const [documents, setDocuments] = useState<DocumentPolicy[]>([]);
  const [documentPolicy, setDocumentPolicy] = useState<DocumentPolicy>();
  const [policyNotice, setPolicyNotice] = useState("");
  const [rules, setRules] = useState<Rule[]>();
  const [draft, setDraft] = useState<Rule>();
  const [exclusions, setExclusions] = useState("");
  const [ruleNotice, setRuleNotice] = useState("");
  const [testScope, setTestScope] = useState<"delivery" | "index">("delivery");
  const [sample, setSample] = useState("");
  const [masked, setMasked] = useState<MaskPreview>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [uploadSearch, setUploadSearch] = useState("");
  const [uploadType, setUploadType] = useState("");
  const [groupSearch, setGroupSearch] = useState("");
  const [accountSearch, setAccountSearch] = useState("");
  const [accountGroup, setAccountGroup] = useState("");
  const [accountRole, setAccountRole] = useState("");
  const [uploadNotice, setUploadNotice] = useState("");
  const [replacement, setReplacement] = useState<Upload>();

  const authorization: Record<string, string> = csrfToken
    ? { "X-CSRF-Token": csrfToken }
    : { "X-Operator-Key": key };

  const load = useCallback(async <T,>(
    path: string, method = "GET", body?: unknown, signal?: AbortSignal,
  ): Promise<T | undefined> => {
    const response = await fetch(`/v1/admin/${path}`, {
      method,
      headers: {
        ...(csrfToken ? { "X-CSRF-Token": csrfToken } : { "X-Operator-Key": key }),
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
    if (response.status === 403 && method === "GET") return undefined;
    if (!response.ok) {
      const error = await response.json().catch(() => undefined);
      const messages: Record<string, string> = {
        source_sync_in_progress: "Дождитесь окончания синхронизации и повторите удаление.",
        invalid_github_repository: "Укажи репозиторий в формате owner/name.",
        invalid_drive_id: "Вставь ID папки или документа без полной ссылки.",
        invalid_google_credentials: "В JSON должны быть client_id, client_secret и refresh_token.",
        connection_failed: "Проверка подключения не прошла. Проверь доступ, токен и выбранный путь.",
        publication_changed: "Публикация уже изменилась. Обнови каталог и повтори действие.",
        version_rules_outdated: "Версия обработана по прежним правилам маскирования.",
        version_empty: "В этой версии нет фрагментов для поиска.",
        version_index_unavailable: "Не удалось восстановить фрагменты в индексе. Попробуй ещё раз.",
        source_disabled: "Источник отключён.",
        upload_in_progress: "Дождитесь окончания обработки файла и повторите удаление.",
        invalid_regex: "Некорректное регулярное выражение.",
        empty_match: "Выражение совпадает с пустой строкой.",
        mask_timeout: "Превышено время выполнения регулярного выражения.",
        group_has_members: "Сначала переведите участников в другую группу.",
        group_already_exists: "Группа с таким названием уже существует.",
        user_already_exists: "Этот логин уже занят.",
        group_not_found: "Группа больше не существует.",
        invalid_group_name: "Введите название группы.",
        agent_id_taken: "Этот ID уже занят.",
        agent_id_reserved: "Этот ID зарезервирован для встроенного агента.",
        agent_not_found: "Агент не найден.",
        user_not_found: "Учётная запись больше не существует.",
        hmac_key_required: "Для HMAC задайте MASK_HMAC_KEY на сервере.",
      };
      throw new Error(messages[error?.detail] ?? `HTTP ${response.status}`);
    }
    if (response.status === 204) return undefined;
    return response.json();
  }, [csrfToken, key]);

  const operate = useCallback(async (action: () => Promise<void>, signal?: AbortSignal) => {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (failure) {
      if (!signal?.aborted) setError(failure instanceof Error ? failure.message : "Ошибка запроса");
    } finally {
      if (!signal?.aborted) setBusy(false);
    }
  }, []);

  const openAdmin = useCallback(async (signal?: AbortSignal) => {
    await operate(async () => {
      const [nextSources, nextMatrix, nextRules, nextUploads, nextGroups, nextAccounts, nextAgents] = await Promise.all([
        load<Source[]>("sources", "GET", undefined, signal),
        load<Matrix>("grants", "GET", undefined, signal),
        load<Rule[]>("rules", "GET", undefined, signal),
        load<Upload[]>("uploads", "GET", undefined, signal),
        load<AccessGroup[]>("groups", "GET", undefined, signal),
        load<Account[]>("users", "GET", undefined, signal),
        load<Agent[]>("agents", "GET", undefined, signal),
      ]);
      if (signal?.aborted) return;
      setSources(nextSources);
      setMatrix(nextMatrix);
      setRules(nextRules);
      setUploads(nextUploads ?? []);
      setGroups(nextGroups);
      setAccounts(nextAccounts);
      setAgents(nextAgents);
      if (!nextSources && !nextMatrix && !nextRules) setError("Нет доступа к администрированию.");
    }, signal);
  }, [load, operate]);

  useEffect(() => {
    if (!csrfToken) return;
    const controller = new AbortController();
    void openAdmin(controller.signal);
    return () => controller.abort();
  }, [csrfToken, openAdmin]);

  async function refreshAccounts() {
    const [nextGroups, nextAccounts, nextMatrix] = await Promise.all([
      load<AccessGroup[]>("groups"), load<Account[]>("users"), load<Matrix>("grants"),
    ]);
    setGroups(nextGroups);
    setAccounts(nextAccounts);
    setMatrix(nextMatrix);
    setDocumentPolicy(undefined);
  }

  function createAgent(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const id = new FormData(form).get("agent-id");
    setAgentNotice("");
    void operate(async () => {
      setIssuedKey(await load<AgentKey>("agents", "POST", { id }));
      form.reset();
      await refreshAgents();
    });
  }

  async function refreshAgents() {
    const [nextAgents, nextMatrix] = await Promise.all([
      load<Agent[]>("agents"), load<Matrix>("grants"),
    ]);
    setAgents(nextAgents);
    setMatrix(nextMatrix);
    setDocumentPolicy(undefined);
  }

  function changeAgentKey(agent: Agent, revoke: boolean) {
    if (agent.has_key && !window.confirm(
      `${revoke ? "Отозвать" : "Перевыпустить"} API-ключ агента «${agent.id}»? Старый ключ перестанет работать.`,
    )) return;
    setAgentNotice("");
    void operate(async () => {
      const result = await load<AgentKey>(`agents/${encodeURIComponent(agent.id)}/key`, revoke ? "DELETE" : "POST");
      setIssuedKey(result);
      if (revoke) setAgentNotice(`Ключ агента «${agent.id}» отозван.`);
      await refreshAgents();
    });
  }

  function deleteAgent(agent: Agent) {
    if (!window.confirm(`Удалить агента «${agent.id}»? Его ключ и выданные права будут удалены.`)) return;
    setAgentNotice("");
    void operate(async () => {
      await load(`agents/${encodeURIComponent(agent.id)}`, "DELETE");
      if (issuedKey?.id === agent.id) setIssuedKey(undefined);
      setAgentNotice(`Агент «${agent.id}» удалён.`);
      await refreshAgents();
    });
  }

  function createGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    void operate(async () => {
      await load("groups", "POST", { name: values.get("group-name") });
      form.reset();
      await refreshAccounts();
      setGroupNotice("Группа создана.");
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

  function renameGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingGroup) return;
    const name = new FormData(event.currentTarget).get("group-name");
    void operate(async () => {
      await load(`groups/${encodeURIComponent(editingGroup.id)}`, "PUT", { name });
      setEditingGroup(undefined);
      await refreshAccounts();
      setGroupNotice("Название группы изменено.");
    });
  }

  function updateAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingAccount) return;
    const values = new FormData(event.currentTarget);
    const password = values.get("password");
    void operate(async () => {
      const result = await load<{ reload_session: boolean }>(
        `users/${encodeURIComponent(editingAccount.id)}`, "PUT", {
          username: values.get("username"), ...(password ? { password } : {}),
        },
      );
      if (result?.reload_session) {
        window.location.reload();
        return;
      }
      setEditingAccount(undefined);
      await refreshAccounts();
      setAccountNotice(password ? "Данные сохранены. Старые сеансы завершены." : "Логин сохранён.");
    });
  }

  async function refreshSources() {
    const [nextSources, nextMatrix, nextUploads] = await Promise.all([
      load<Source[]>("sources"), load<Matrix>("grants"), load<Upload[]>("uploads"),
    ]);
    setSources(nextSources);
    setMatrix(nextMatrix);
    setUploads(nextUploads ?? []);
    if (documentSource && nextMatrix && !nextMatrix.sources.includes(documentSource)) {
      setDocumentSource("");
      setDocuments([]);
      setDocumentPolicy(undefined);
      setPolicyNotice("");
    } else if (documentSource) {
      const updated = await load<DocumentPolicy[]>(`documents?source_id=${encodeURIComponent(documentSource)}`) ?? [];
      setDocuments(updated);
      setDocumentPolicy((current) => updated.find((doc) => doc.id === current?.id));
    }
  }

  function sourceAction(source: Source, action: "test" | "sync" | "disconnect" | "delete") {
    const sourceId = source.id;
    setConnectNotice("");
    void operate(async () => {
      if (action === "delete") {
        if (!window.confirm(`Удалить источник «${source.name}» и все его документы из RAG Hub?`)) return;
        await load(`sources/${sourceId}/connection`, "DELETE");
        await refreshSources();
        setConnectNotice(`Источник «${source.name}» удалён.`);
        return;
      }
      if (action === "disconnect") {
        if (!window.confirm("Отключить источник и снять его документы с выдачи?")) return;
        await load(`sources/${sourceId}`, "DELETE");
        await refreshSources();
        return;
      }
      if (action === "sync") {
        await load(`sources/${sourceId}/sync`, "POST", {});
        await refreshSources();
        setConnectNotice("Синхронизация поставлена в очередь. Через пару секунд обновите статус.");
        return;
      }
      const result = await load<{ documents: number }>(`sources/${sourceId}/test`, "POST", {});
      setConnectNotice(
        `Соединение проверено. Найдено документов: ${result?.documents ?? 0}.`,
      );
    });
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
    if (!replacement && uploads.some((upload) => upload.name === file.name) &&
      !window.confirm("Файл с таким именем уже есть. Создать отдельный документ? Чтобы обновить существующий, выбери «Новая версия» в его строке.")) return;
    setUploadNotice("");
    void operate(async () => {
      const path = replacement ? `/v1/admin/uploads/${encodeURIComponent(replacement.job_id)}` : "/v1/admin/uploads";
      const response = await fetch(path, {
        method: replacement ? "PUT" : "POST",
        headers: {
          ...authorization,
          "X-Upload-Filename": encodeURIComponent(file.name),
          "Content-Type": "application/octet-stream",
        },
        body: file,
      });
      if (response.status === 413) throw new Error("Файл превышает 10 МБ.");
      if (response.status === 415) throw new Error("Этот формат не поддерживается.");
      if (!response.ok) {
        const result = await response.json().catch(() => undefined);
        if (result?.detail === "upload_in_progress") throw new Error("Дождитесь окончания обработки файла.");
        if (result?.detail === "upload_target_withdrawn") throw new Error("Сначала восстановите публикацию документа в каталоге.");
        throw new Error(`Загрузка не удалась · HTTP ${response.status}`);
      }
      form.reset();
      setReplacement(undefined);
      setUploadNotice(replacement
        ? "Новая версия принята. Она станет текущей после индексации. Права документа сохраняются."
        : "Файл принят. После индексации обновите статус и откройте «Загруженные файлы» в разделе доступа к документам.");
      await refreshSources();
    });
  }

  function deleteUploads(file?: Upload) {
    const message = file ? `Удалить файл «${file.name}» и его версии из RAG Hub?`
      : "Удалить все загруженные файлы и их версии из RAG Hub?";
    if (!window.confirm(message)) return;
    setUploadNotice("");
    void operate(async () => {
      const path = file ? `uploads/${encodeURIComponent(file.job_id)}` : "uploads";
      await load(path, "DELETE");
      if (!file || replacement?.job_id === file.job_id) setReplacement(undefined);
      await refreshSources();
      setUploadNotice(file ? "Файл удалён." : "Все загруженные файлы удалены.");
    });
  }

  const uploadTypes = [...new Set(uploads.map((file) => fileType(file.name)))].sort();
  const shownUploads = uploads.filter((file) => matchesName(file.name, uploadSearch) &&
    (!uploadType || fileType(file.name) === uploadType));
  const shownGroups = groups?.filter((group) => matchesName(group.name, groupSearch));
  const shownAccounts = accounts?.filter((account) => matchesName(account.username, accountSearch) &&
    (!accountGroup || (accountGroup === "none" ? account.group_id === null : account.group_id === accountGroup)) &&
    (!accountRole || account.role === accountRole));
  const matrixGroups = groupSources(matrix?.source_details ?? matrix?.sources.map((id) =>
    sources?.find((source) => source.id === id) ?? {
      id, name: id === "uploads" ? "Загруженные файлы" : id, kind: "",
    }
  ) ?? []);
  const matrixSources = matrixGroups.flatMap((group) => group.sources);

  return (
    <section>
      {!csrfToken && <form className="admin-key-form" onSubmit={(event) => {
        event.preventDefault();
        if (key && !busy) void openAdmin();
      }}>
        <label htmlFor="operator">Ключ оператора</label>
        <input id="operator" type="password" autoComplete="off" disabled={busy} value={key} onChange={(event) => {
          setKey(event.target.value);
          setSources(undefined);
          setConnectNotice("");
          setUploads([]);
          setMatrix(undefined);
          setGroups(undefined);
          setAccounts(undefined);
          setAgents(undefined);
          setIssuedKey(undefined);
          setAgentNotice("");
          setAccountNotice("");
          setGroupNotice("");
          setEditingGroup(undefined);
          setEditingAccount(undefined);
          setDocumentSource("");
          setDocuments([]);
          setDocumentPolicy(undefined);
          setPolicyNotice("");
          setRules(undefined);
          setDraft(undefined);
          setExclusions("");
          setRuleNotice("");
          setSample("");
          setMasked(undefined);
          setError("");
          setUploadNotice("");
          setReplacement(undefined);
        }} />
        <button disabled={!key || busy}>Войти с ключом</button>
      </form>}
      {csrfToken && busy && !sources && !matrix && !rules && <p role="status">Загрузка администрирования…</p>}
      {error && <p role="alert">{error}</p>}
      {sources && <article>
        <h2>Загрузка файла</h2>
        <form onSubmit={upload}>
          {replacement && <p role="status">Новая версия для «{replacement.name}»</p>}
          <label htmlFor="document-upload">Документ · TXT, PDF, DOCX, Markdown или HTML · до 10 МБ</label>
          <input id="document-upload" name="document" type="file" accept=".txt,.pdf,.docx,.md,.html" required disabled={busy} />
          <div className="upload-actions upload-toolbar">
            <button type="submit" disabled={busy}>{replacement ? "Загрузить новую версию" : "Загрузить файл"}</button>
            {uploads.length > 0 && <>
              <button type="button" disabled={busy} onClick={() => void operate(refreshSources)}>Обновить статус</button>
              <button type="button" className="delete-action" disabled={busy}
                onClick={() => deleteUploads()}>Удалить все файлы</button>
            </>}
            {replacement && <button type="button" disabled={busy} onClick={() => setReplacement(undefined)}>Отменить</button>}
          </div>
        </form>
        {uploadNotice && <p role="status">{uploadNotice}</p>}
        {uploads.length > 0 && <>
          <div className="list-filters">
            <label>Поиск по названию
              <input type="search" value={uploadSearch} onChange={(event) => setUploadSearch(event.target.value)} />
            </label>
            <label>Тип файла
              <select value={uploadType} onChange={(event) => setUploadType(event.target.value)}>
                <option value="">Все типы</option>
                {uploadTypes.map((type) => <option value={type} key={type}>{type === "other" ? "Другие" : type.toUpperCase()}</option>)}
              </select>
            </label>
          </div>
          <div className="scroll admin-list upload-list" role="region" aria-label="Загруженные файлы" tabIndex={0}><table>
            <thead><tr><th>Файл</th><th>Статус</th><th>Попытки</th><th className="table-action-column">Действия</th></tr></thead>
            <tbody>{shownUploads.length === 0 && <tr><td colSpan={4}>Файлы не найдены.</td></tr>}
              {shownUploads.map((file) => <tr key={file.job_id}><td><span className="list-name" title={file.name}>{file.name}</span></td>
              <td>{file.status}</td><td>{file.attempts}</td>
              <td><div className="table-row-actions">
                <button type="button" disabled={busy || file.status === "pending"}
                  onClick={() => {
                    setReplacement(file);
                    setError("");
                    setUploadNotice("");
                    document.getElementById("document-upload")?.focus();
                  }}>Новая версия</button>
                <button type="button" className="delete-action" disabled={busy} aria-label={`Удалить файл ${file.name}`}
                  onClick={() => deleteUploads(file)}>Удалить</button>
              </div></td></tr>)}</tbody></table></div>
        </>}
      </article>}
      {sources && <SourceWizard load={load} onConnected={refreshSources} />}
      {sources && <article><h2>Синхронизация</h2>
        {connectNotice && <p role="status">{connectNotice}</p>}
        <button type="button" disabled={busy} onClick={() => void operate(refreshSources)}>Обновить статус</button>
        <div className="scroll"><table><thead><tr>
          <th>Источник</th><th>Тип</th><th>Расписание</th><th>Статус</th><th>Документов</th><th>Последний импорт</th><th>Действия</th>
        </tr></thead>
          {groupSources(sources.filter((source) => source.id !== "uploads")).map((group) => <tbody key={group.id}>
            <tr><th colSpan={7} scope="rowgroup" className="source-group-heading">{group.label}</th></tr>
            {group.sources.map((source) => <tr key={source.id}>
            <td title={source.id}>{source.name}</td>
            <td>{source.connector ?? source.kind}</td>
            <td>{source.schedule ?? "—"}</td>
            <td>{source.status ?? "—"}{source.last_error ? ` · ${source.last_error}` : ""}</td>
            <td>{source.processed_documents ?? "—"}</td>
            <td>{source.last_sync_at ? new Date(source.last_sync_at).toLocaleString("ru-RU") : "—"}</td>
            <td>
              {source.connector ? <div className="source-actions">
                {source.enabled && <>
                  <button type="button" disabled={busy} onClick={() => sourceAction(source, "test")}>Проверить</button>
                  <button type="button" disabled={busy} onClick={() => sourceAction(source, "sync")}>Синхронизировать</button>
                  <button type="button" disabled={busy} onClick={() => sourceAction(source, "disconnect")}>Отключить</button>
                </>}
                <button type="button" className="source-delete" disabled={busy}
                  aria-label={`Удалить источник ${source.name}`} onClick={() => sourceAction(source, "delete")}>Удалить</button>
              </div> : "—"}
            </td>
          </tr>)}</tbody>)}</table></div>
      </article>}
      {sources && <KnowledgeCatalog sources={sources} load={load} />}
      {agents && <article>
        <h2>Агенты</h2>
        <form onSubmit={createAgent}>
          <label htmlFor="create-agent-id">ID нового агента</label>
          <input id="create-agent-id" name="agent-id" pattern="[a-zA-Z0-9_.\-]+" maxLength={128}
            placeholder="external-agent" required disabled={busy} />
          <button disabled={busy}>Создать агента</button>
        </form>
        <p>Выдайте агенту права в матрице «Доступ к источникам».</p>
        {issuedKey && <div>
          <label htmlFor="issued-agent-key">API-ключ агента {issuedKey.id}</label>
          <p>Скопируйте ключ сейчас. Повторно посмотреть его нельзя.</p>
          <input id="issued-agent-key" readOnly value={issuedKey.api_key} onFocus={(event) => event.currentTarget.select()} />
          <button type="button" onClick={() => setIssuedKey(undefined)}>Скрыть ключ</button>
        </div>}
        {agentNotice && <p role="status">{agentNotice}</p>}
        <h3>Текущие агенты</h3>
        <div className="scroll admin-list" role="region" aria-label="Агенты" tabIndex={0}><table>
          <thead><tr><th>ID агента</th><th>API-ключ</th><th>Группы в чате</th><th>Действия</th></tr></thead>
          <tbody>{agents.length === 0 && <tr><td colSpan={4}>Внешних агентов пока нет.</td></tr>}
            {agents.map((agent) => <tr key={agent.id}>
              <td><span className="list-name" title={agent.id}>{agent.id}</span></td>
              <td>{agent.id === "agent" ? "Встроенный" : agent.has_key ? "Активен" : "Отозван"}</td>
              <td>{agent.id === "agent" ? "Все" : groups?.length ? <details>
                <summary>Назначено групп: {groups.filter((group) => agent.chat_groups.includes(group.id)).length}</summary>
                {groups.map((group) => <label key={group.id}>
                  <input type="checkbox" checked={agent.chat_groups.includes(group.id)} disabled={busy}
                    onChange={(event) => {
                      const allowed = event.target.checked;
                      void operate(async () => {
                        await load(`agents/${encodeURIComponent(agent.id)}/chat-groups/${encodeURIComponent(group.id)}`,
                          "PUT", { allowed });
                        await refreshAgents();
                      });
                    }} /> {group.name}
                </label>)}
              </details> : "Нет групп"}</td>
              <td>{agent.id === "agent" ? "—" : <div className="source-actions">
                <button type="button" disabled={busy} onClick={() => changeAgentKey(agent, false)}>
                  {agent.has_key ? "Перевыпустить ключ" : "Выдать ключ"}
                </button>
                {agent.has_key && <button type="button" disabled={busy} onClick={() => changeAgentKey(agent, true)}>
                  Отозвать ключ
                </button>}
                <button type="button" className="delete-action" disabled={busy} onClick={() => deleteAgent(agent)}>
                  Удалить
                </button>
              </div>}</td>
            </tr>)}
          </tbody>
        </table></div>
      </article>}

      {groups && accounts && <>
        <article>
          <h2>Группы доступа</h2>
          <form onSubmit={createGroup}>
            <label htmlFor="group-name">Название группы</label>
            <input id="group-name" name="group-name" maxLength={128} required disabled={busy} />
            <button type="submit" disabled={busy}>Создать группу</button>
          </form>
          {editingGroup && <form key={editingGroup.id} onSubmit={renameGroup} className="account-edit">
            <label htmlFor="rename-group">Новое название группы</label>
            <input id="rename-group" name="group-name" maxLength={128} defaultValue={editingGroup.name}
              required disabled={busy} />
            <div className="upload-actions">
              <button type="submit" disabled={busy}>Сохранить</button>
              <button type="button" disabled={busy} onClick={() => setEditingGroup(undefined)}>Отменить</button>
            </div>
          </form>}
          {groupNotice && <p role="status">{groupNotice}</p>}
          <div className="list-filters">
            <label>Поиск по названию группы
              <input type="search" value={groupSearch} onChange={(event) => setGroupSearch(event.target.value)} />
            </label>
          </div>
          <div className="scroll admin-list" role="region" aria-label="Группы доступа" tabIndex={0}><table>
            <thead><tr><th>Группа</th><th>Участники</th><th className="table-action-column">Действия</th></tr></thead>
            <tbody>{shownGroups?.length === 0 && <tr><td colSpan={3}>Группы не найдены.</td></tr>}
              {shownGroups?.map((group) => <tr key={group.id}>
              <td><span className="list-name" title={group.name}>{group.name}</span></td><td>{group.member_count}</td>
              <td><div className="table-row-actions">
                <button type="button" disabled={busy} onClick={() => { setGroupNotice(""); setEditingGroup(group); }}>Переименовать</button>
                <button type="button" disabled={busy || group.member_count > 0}
                  title={group.member_count ? "Сначала переведите участников в другую группу" : undefined}
                  onClick={() => void operate(async () => {
                    await load(`groups/${group.id}`, "DELETE");
                    if (editingGroup?.id === group.id) setEditingGroup(undefined);
                    await refreshAccounts();
                    setGroupNotice("Группа удалена.");
                  })}>Удалить</button>
              </div></td>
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
          {editingAccount && <form key={editingAccount.id} onSubmit={updateAccount} className="account-edit">
            <h3>Редактирование {editingAccount.username}</h3>
            <label htmlFor="edit-username">Логин</label>
            <input id="edit-username" name="username" pattern={"[a-zA-Z0-9_.\\-]{1,128}"} maxLength={128}
              autoComplete="off" defaultValue={editingAccount.username} required disabled={busy} />
            <label htmlFor="edit-password">Новый пароль · от 12 символов</label>
            <input id="edit-password" name="password" type="password" autoComplete="new-password"
              minLength={12} maxLength={256} placeholder="Оставить текущий пароль" disabled={busy} />
            <div className="upload-actions">
              <button type="submit" disabled={busy}>Сохранить</button>
              <button type="button" disabled={busy} onClick={() => setEditingAccount(undefined)}>Отменить</button>
            </div>
          </form>}
          {accountNotice && <p role="status">{accountNotice}</p>}
          <div className="list-filters">
            <label>Поиск по логину
              <input type="search" value={accountSearch} onChange={(event) => setAccountSearch(event.target.value)} />
            </label>
            <label>Группа
              <select value={accountGroup} onChange={(event) => setAccountGroup(event.target.value)}>
                <option value="">Все группы</option><option value="none">Без группы</option>
                {groups.map((group) => <option value={group.id} key={group.id}>{group.name}</option>)}
              </select>
            </label>
            <label>Роль
              <select value={accountRole} onChange={(event) => setAccountRole(event.target.value)}>
                <option value="">Все роли</option>
                {Object.entries(roleLabels).map(([role, label]) => <option value={role} key={role}>{label}</option>)}
              </select>
            </label>
          </div>
          <div className="scroll admin-list" role="region" aria-label="Пользователи" tabIndex={0}><table>
            <thead><tr><th>Логин</th><th>Роль</th><th>Группа</th><th>Действие</th></tr></thead>
            <tbody>{shownAccounts?.length === 0 && <tr><td colSpan={4}>Пользователи не найдены.</td></tr>}
              {shownAccounts?.map((account) => <tr key={account.id}>
              <td><span className="list-name" title={account.username}>{account.username}</span>{!account.has_login && <small>Без пароля</small>}</td>
              <td>{roleLabels[account.role as keyof typeof roleLabels] ?? account.role}</td>
              <td><select value={account.group_id ?? ""} disabled={busy} aria-label={`Группа пользователя ${account.username}`}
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
              <td><button type="button" disabled={busy} onClick={() => {
                setAccountNotice("");
                setEditingAccount(account);
              }}>Изменить логин или пароль</button></td>
            </tr>)}</tbody>
          </table></div>
        </article>
      </>}
      {matrix && <article><h2>Доступ к источникам</h2>
        <div className="scroll"><table>
          <colgroup><col /></colgroup>
          {matrixGroups.map((group) => <colgroup key={group.id} span={group.sources.length} />)}
          <thead><tr><th rowSpan={2} scope="col">Группа или агент</th>
            {matrixGroups.map((group) => <th key={group.id} colSpan={group.sources.length}
              scope="colgroup" className="source-group-heading">{group.label}</th>)}</tr>
            <tr>{matrixSources.map((source) => <th key={source.id} scope="col" title={source.id}>{source.name}</th>)}</tr>
          </thead>
          <tbody>{matrix.subjects.map((subject) => <tr key={subject.id}><th scope="row">{subject.name} · {subject.kind === "group" ? "группа" : "агент"}</th>
            {matrixSources.map((source) => <td key={source.id}><input type="checkbox" disabled={busy}
              aria-label={`Доступ ${subject.name} к ${source.name}`}
              checked={matrix.grants.some((grant) => grant.principal_id === subject.id && grant.source_id === source.id)}
              onChange={(event) => {
                const allowed = event.target.checked;
                void operate(async () => {
                  await load("grants", "PUT", { subject: subject.id, source: source.id, allowed });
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
          {matrixGroups.map((group) => <optgroup key={group.id} label={group.label}>
            {group.sources.map((source) => <option value={source.id} key={source.id}>{source.name}</option>)}
          </optgroup>)}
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
        {draft && <form onChange={() => setMasked(undefined)} onSubmit={(event) => {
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
          setMasked(undefined);
          void operate(async () => {
            const rule = draft ? { ...draft, exclusions: exclusions.split("\n").filter(Boolean) } : undefined;
            setMasked(await load<MaskPreview>("rules/test", "POST", { text: sample, scope: testScope, rule }));
          });
        }}>
          <label htmlFor="test-scope">Проверить обработку</label>
          <select id="test-scope" value={testScope}
            disabled={busy} onChange={(event) => {
              setTestScope(event.target.value as "index" | "delivery");
              setMasked(undefined);
            }}>
            <option value="delivery">При выдаче</option>
            <option value="index">При индексации</option>
          </select>
          <label htmlFor="sample">Тестовый текст</label>
          <textarea id="sample" value={sample} maxLength={10000} disabled={busy} onChange={(event) => {
            setSample(event.target.value);
            setMasked(undefined);
          }} />
          <button disabled={busy || !sample || Boolean(draft && (!draft.id || !draft.pattern))}>Проверить</button>
        </form>
        {masked && <div aria-live="polite">
          <div className="mask-preview-grid">
            <div><h3>До</h3><HighlightedSample text={sample} ranges={masked.before_ranges} /></div>
            <div><h3>После</h3><HighlightedSample text={masked.text} ranges={masked.after_ranges} /></div>
          </div>
          {masked.matches.length > 0 ? <ul>
            {masked.matches.map((match) => <li key={match.rule_id}>
              {match.rule_id} · совпадений: {match.count}{match.action === "remove" ? " · удалено" : ""}
            </li>)}
          </ul> : <p>Совпадений нет.</p>}
          {masked.warnings.length > 0 && <div className="mask-preview-warnings">
            <h3>Предупреждения</h3>
            <ul>{masked.warnings.map(({ rule_id, code }) => <li key={`${rule_id}-${code}`}>
              <strong>{rule_id}</strong> · {maskWarnings[code]}
            </li>)}</ul>
          </div>}
        </div>}
      </article>}
    </section>
  );
}
