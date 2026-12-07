import { RepositoryId, RepositoryIndex } from "./types";

export class RepositoryIndexer {
  private indexes: Map<RepositoryId, RepositoryIndex> = new Map();
  private counter = 0;

  indexRepository(input: { path: string; name: string; lastCommit?: string | null }): RepositoryIndex {
    const id = `repo_${++this.counter}`;
    const index: RepositoryIndex = {
      id,
      path: input.path,
      name: input.name,
      indexedAt: new Date(),
      fileCount: this.estimateFileCount(input.path),
      lastCommit: input.lastCommit ?? null,
    };
    this.indexes.set(id, index);
    return index;
  }

  getIndex(id: RepositoryId): RepositoryIndex | undefined {
    return this.indexes.get(id);
  }

  getAllIndexes(): RepositoryIndex[] {
    return [...this.indexes.values()];
  }

  refresh(id: RepositoryId, lastCommit?: string | null): RepositoryIndex | undefined {
    const index = this.indexes.get(id);
    if (!index) return undefined;
    const updated: RepositoryIndex = {
      ...index,
      indexedAt: new Date(),
      lastCommit: lastCommit ?? index.lastCommit,
    };
    this.indexes.set(id, updated);
    return updated;
  }

  remove(id: RepositoryId): boolean {
    return this.indexes.delete(id);
  }

  private estimateFileCount(path: string): number {
    return path.split(/[/\\]/).filter(Boolean).length * 3;
  }
}
