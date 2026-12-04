export type Source = { id: string; name: string; kind: string };

export function groupSources<T extends Source>(sources: T[]) {
  const groups = [
    { id: "github", label: "GitHub", sources: [] as T[] },
    { id: "google_docs", label: "Google Drive", sources: [] as T[] },
    { id: "other", label: "Другие источники", sources: [] as T[] },
  ];

  for (const source of sources) {
    const group = groups.find(({ id }) => id === source.kind) ?? groups[2];
    group.sources.push(source);
  }
  return groups.filter((group) => group.sources.length > 0);
}
