import { useEffect, useState, type Dispatch, type SetStateAction } from 'react';

const KEY_PREFIX = 'keybox.ui.';
const STORAGE_VERSION = 1;

interface PersistedPayload {
  v: number;
  value: unknown;
}

export function usePersistedState<T>(
  key: string,
  initial: T,
  normalize?: (raw: unknown) => T,
): [T, Dispatch<SetStateAction<T>>] {
  const storageKey = `${KEY_PREFIX}${key}`;
  const [value, setValue] = useState<T>(() => {
    if (typeof window === 'undefined') return initial;
    try {
      const raw = window.localStorage.getItem(storageKey);
      if (!raw) return initial;
      const parsed = JSON.parse(raw) as PersistedPayload;
      if (!parsed || parsed.v !== STORAGE_VERSION || !('value' in parsed)) return initial;
      return normalize ? normalize(parsed.value) : (parsed.value as T);
    } catch {
      return initial;
    }
  });

  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      const payload: PersistedPayload = { v: STORAGE_VERSION, value };
      window.localStorage.setItem(storageKey, JSON.stringify(payload));
    } catch {
      /* ignore quota / privacy mode errors */
    }
  }, [storageKey, value]);

  return [value, setValue];
}
