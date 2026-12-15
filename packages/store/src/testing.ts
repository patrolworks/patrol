import { openReader, type ReaderOptions, type StoreReader } from "./readers.ts";

/**
 * Test-only entry point: a reader whose hook runs after the schema check and before the first SELECT of a getter,
 * so a test can commit from another connection in the middle of one read. It is deliberately not exported from the
 * package index: the production surface has no hook.
 */
export function openStoreReaderWithHook(
  path: string,
  hook: () => void,
  options: ReaderOptions = {},
): StoreReader | null {
  return openReader(path, options, hook);
}
