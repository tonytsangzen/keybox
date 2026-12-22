export const REMOTE_MIME = 'application/x-keymaker-remote';
export const LOCAL_MIME = 'application/x-keymaker-local';

export interface DroppedFile {
  file: File;
  name: string;
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
}

export function joinRemote(dir: string, name: string): string {
  if (!dir || dir === '/') return `/${name.replace(/^\/+/, '')}`;
  return `${dir.replace(/\/+$/, '')}/${name.replace(/^\/+/, '')}`;
}

function readDirectoryEntries(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  return new Promise((resolve, reject) => reader.readEntries(resolve, reject));
}

function entryFile(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

async function walkEntry(entry: FileSystemEntry, prefix: string, out: DroppedFile[]): Promise<void> {
  if (entry.isFile) {
    const file = await entryFile(entry as FileSystemFileEntry);
    out.push({ file, name: prefix ? `${prefix}/${file.name}` : file.name });
    return;
  }
  if (entry.isDirectory) {
    const dir = entry as FileSystemDirectoryEntry;
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const reader = dir.createReader();
    for (;;) {
      const batch = await readDirectoryEntries(reader);
      if (batch.length === 0) break;
      for (const child of batch) {
        await walkEntry(child, nextPrefix, out);
      }
    }
  }
}

// Must be called synchronously from the drop handler: DataTransfer items become
// unreadable after the first await, so entries are collected up front.
export function collectDroppedFiles(dt: DataTransfer): Promise<DroppedFile[]> {
  const entries: FileSystemEntry[] = [];
  if (dt.items && dt.items.length > 0) {
    for (const item of Array.from(dt.items)) {
      if (item.kind !== 'file') continue;
      const getEntry = (item as DataTransferItem & { webkitGetAsEntry?: () => FileSystemEntry | null }).webkitGetAsEntry;
      if (typeof getEntry === 'function') {
        const entry = getEntry.call(item);
        if (entry) entries.push(entry);
      }
    }
  }
  const fallback: DroppedFile[] = Array.from(dt.files ?? []).map((file) => ({ file, name: file.name }));
  if (entries.length === 0) return Promise.resolve(fallback);
  return (async () => {
    const out: DroppedFile[] = [];
    for (const entry of entries) {
      try {
        await walkEntry(entry, '', out);
      } catch {
        /* unreadable entry: skip */
      }
    }
    return out.length > 0 ? out : fallback;
  })();
}
