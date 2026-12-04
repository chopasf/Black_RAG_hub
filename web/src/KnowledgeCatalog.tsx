import { useEffect, useState } from "react";
import { groupSources, type Source } from "./sourceGroups";

type CatalogDocument = { id: string; title: string; published: boolean };
type DocumentCard = CatalogDocument & {
  restricted: boolean;
  source_url: string | null;
  current_version_id: string | null;
  versions: { id: string; published_at: string | null; fragment_count: number; rules_version: string; restorable: boolean }[];
};
type CatalogLoad = <T>(path: string, method?: string, body?: unknown, signal?: AbortSignal) => Promise<T | undefined>;

function useCatalogData<T>(path: string, reload: number, sources: Source[], load: CatalogLoad) {
  const [result, setResult] = useState<{ path: string; reload: number; sources: Source[]; data?: T; error?: string }>();

  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    void load<T>(path, "GET", undefined, controller.signal).then((data) => {
      if (!controller.signal.aborted) {
        setResult(data === undefined
          ? { path, reload, sources, error: "Нет доступа к каталогу." }
          : { path, reload, sources, data });
      }
    }).catch((failure) => {
      if (!controller.signal.aborted) {
        setResult({ path, reload, sources, error: failure instanceof Error ? failure.message : "Ошибка запроса." });
      }
    });
    return () => controller.abort();
  }, [path, reload, sources, load]);

  return result?.path === path && result.reload === reload && result.sources === sources ? result : undefined;
}

export default function KnowledgeCatalog({ sources, load }: { sources: Source[]; load: CatalogLoad }) {
  const [sourceId, setSourceId] = useState("");
  const [documentId, setDocumentId] = useState("");
  const [reload, setReload] = useState(0);
  const [changing, setChanging] = useState(false);
  const [notice, setNotice] = useState("");
  const [publicationError, setPublicationError] = useState("");
  const sourceSelected = sources.some((source) => source.id === sourceId);
  const documents = useCatalogData<CatalogDocument[]>(
    sourceSelected ? `catalog?source_id=${encodeURIComponent(sourceId)}` : "", reload, sources, load,
  );
  const documentSelected = documents?.data?.some((document) => document.id === documentId) ?? false;
  const card = useCatalogData<DocumentCard>(documentSelected ? `catalog/${documentId}` : "", reload, sources, load);
  const current = card?.data?.versions.find((version) => version.id === card.data?.current_version_id);

  async function changePublication(versionId: string | null, expected: string | null) {
    const message = versionId
      ? "Сделать выбранную версию текущей? Следующая синхронизация может снова опубликовать версию из источника."
      : "Снять документ с публикации? Он исчезнет из ответов до ручного восстановления.";
    if (!window.confirm(message)) return;
    setChanging(true);
    setNotice("");
    setPublicationError("");
    try {
      await load(`catalog/${documentId}/publication`, "PUT", { version_id: versionId, expected_version_id: expected });
      setReload((value) => value + 1);
      setNotice(versionId ? "Версия опубликована." : "Документ снят с публикации.");
    } catch (failure) {
      setPublicationError(failure instanceof Error ? failure.message : "Ошибка публикации.");
    } finally {
      setChanging(false);
    }
  }

  return <article>
    <h2>Каталог знаний</h2>
    <label htmlFor="catalog-source">Источник</label>
    <select id="catalog-source" disabled={changing} value={sourceSelected ? sourceId : ""} onChange={(event) => {
      setNotice("");
      setPublicationError("");
      setSourceId(event.target.value);
      setDocumentId("");
    }}>
      <option value="">Выберите источник</option>
      {groupSources(sources).map((group) => <optgroup key={group.id} label={group.label}>
        {group.sources.map((source) => <option value={source.id} key={source.id}>{source.name}</option>)}
      </optgroup>)}
    </select>
    {sourceSelected && <>
      <button type="button" disabled={changing} onClick={() => setReload((value) => value + 1)}>Обновить каталог</button>
      {!documents && <p role="status">Загружаем документы…</p>}
      {documents?.error && <p role="alert">{documents.error}</p>}
      {documents?.data && (documents.data.length ? <div className="catalog-document">
        <label htmlFor="catalog-document">Документ</label>
        <select id="catalog-document" disabled={changing} value={documentSelected ? documentId : ""}
          onChange={(event) => {
            setNotice("");
            setPublicationError("");
            setDocumentId(event.target.value);
          }}>
          <option value="">Выберите документ</option>
          {documents.data.map((document) => <option value={document.id} key={document.id}>
            {document.title}{document.published ? "" : " · снят с публикации"}
          </option>)}
        </select>
      </div> : <p>У источника пока нет сохранённых документов.</p>)}
    </>}
    {documentSelected && !card && <p role="status">Загружаем карточку…</p>}
    {card?.error && <p role="alert">{card.error}</p>}
    {notice && <p role="status">{notice}</p>}
    {publicationError && <p role="alert">{publicationError}</p>}
    {card?.data && <div>
      <h3>{card.data.title}</h3>
      <dl className="catalog-overview">
        <div><dt>Публикация</dt><dd>{card.data.published ? "Опубликован" : "Снят с публикации"}</dd></div>
        <div><dt>Доступ</dt><dd>{card.data.restricted ? "Ограничен для документа" : "Наследуется от источника"}</dd></div>
        <div><dt>Фрагменты текущей версии</dt><dd>{current?.fragment_count ?? "—"}</dd></div>
      </dl>
      {card.data.source_url && <p><a href={card.data.source_url} target="_blank" rel="noreferrer">Открыть оригинал ↗</a></p>}
      {current && <button type="button" className="delete-action" disabled={changing}
        onClick={() => void changePublication(null, current.id)}>Снять с публикации</button>}
      <h3 className="version-history-title" id="version-history-title">История версий</h3>
      <div className="scroll version-history" role="region" aria-labelledby="version-history-title" tabIndex={0}><table>
        <thead><tr><th>Версия</th><th>Последняя публикация</th><th>Статус</th><th>Фрагменты</th><th>Правила индексации</th><th>Действие</th></tr></thead>
        <tbody>{card.data.versions.map((version) => <tr key={version.id}>
          <th scope="row"><code title={version.id}>{version.id.slice(0, 8)}</code></th>
          <td>{version.published_at ? new Date(version.published_at).toLocaleString("ru-RU") : "—"}</td>
          <td>{version.id === card.data?.current_version_id ? "Текущая" : "Архивная"}</td>
          <td>{version.fragment_count}</td>
          <td><code title={version.rules_version}>{version.rules_version.slice(0, 8)}</code></td>
          <td>{version.id !== card.data?.current_version_id && (version.restorable ? (
            <button type="button" disabled={changing}
              onClick={() => void changePublication(version.id, card.data?.current_version_id ?? null)}>Опубликовать</button>
          ) : "Недоступно") || "—"}</td>
        </tr>)}</tbody>
      </table></div>
      {card.data.versions.length === 0 && <p>Сохранённых версий пока нет.</p>}
    </div>}
  </article>;
}
