/** Read-only projections of the SQLite state used by the CLI (`board`, `show`, `status`). */

import { join } from "node:path";
import {
  type CardColumn,
  type CardRow,
  type CardView,
  openStoreReader,
  type ReceiptView,
} from "../../store/src/index.ts";

export function stateDbPath(stateDir: string): string {
  return join(stateDir, "patrol.db");
}

export type {
  ArtifactView,
  CardView,
  ExecutionView,
  ReceiptView,
  RequestView,
  ScoreView,
  SelectionView,
} from "../../store/src/index.ts";

export function readBoard(dbPath: string): CardRow[] {
  const reader = openStoreReader(dbPath);
  if (reader === null) return [];
  try {
    return reader.board();
  } finally {
    reader.close();
  }
}

export function readBoardByColumn(dbPath: string): Record<CardColumn, CardRow[]> {
  const reader = openStoreReader(dbPath);
  if (reader === null) {
    return {
      backlog: [],
      ready: [],
      running: [],
      review: [],
      done: [],
      blocked: [],
      discarded: [],
    };
  }
  try {
    return reader.boardByColumn();
  } finally {
    reader.close();
  }
}

export function readCardView(dbPath: string, key: string): CardView | null {
  const reader = openStoreReader(dbPath);
  if (reader === null) return null;
  try {
    return reader.cardView(key);
  } finally {
    reader.close();
  }
}

export function readReceiptForExecution(dbPath: string, executionId: string): ReceiptView | null {
  const reader = openStoreReader(dbPath);
  if (reader === null) return null;
  try {
    return reader.receiptForExecution(executionId);
  } finally {
    reader.close();
  }
}
