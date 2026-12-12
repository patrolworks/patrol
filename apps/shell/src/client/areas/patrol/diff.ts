/** Pure line-level diff with DP LCS and linear fallback for large artifacts. */

export type DiffRow = {
  kind: "same" | "add" | "remove";
  leftNo: number | null;
  rightNo: number | null;
  text: string;
};

export type DiffResult = {
  rows: DiffRow[];
  added: number;
  removed: number;
  unchanged: number;
  truncated: boolean;
};

const MAX_LCS_CELLS = 400_000;

function splitLines(text: string): string[] {
  if (text === "") return [];
  return text.split(/\r?\n/);
}

export function diffLines(leftText: string, rightText: string): DiffResult {
  const left = splitLines(leftText);
  const right = splitLines(rightText);

  let prefix = 0;
  const minLen = Math.min(left.length, right.length);
  while (prefix < minLen && left[prefix] === right[prefix]) prefix += 1;

  let suffix = 0;
  while (suffix < minLen - prefix && left[left.length - 1 - suffix] === right[right.length - 1 - suffix]) {
    suffix += 1;
  }

  const rows: DiffRow[] = [];
  let added = 0;
  let removed = 0;
  let unchanged = 0;

  for (let i = 0; i < prefix; i += 1) {
    rows.push({ kind: "same", leftNo: i + 1, rightNo: i + 1, text: left[i] ?? "" });
    unchanged += 1;
  }

  const leftMid = left.slice(prefix, left.length - suffix);
  const rightMid = right.slice(prefix, right.length - suffix);
  const m = leftMid.length;
  const n = rightMid.length;
  let truncated = false;

  if (m * n <= MAX_LCS_CELLS) {
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);
    for (let i = m - 1; i >= 0; i -= 1) {
      for (let j = n - 1; j >= 0; j -= 1) {
        if (leftMid[i] === rightMid[j]) {
          dp[i * cols + j] = 1 + (dp[(i + 1) * cols + (j + 1)] ?? 0);
        } else {
          const down = dp[(i + 1) * cols + j] ?? 0;
          const across = dp[i * cols + (j + 1)] ?? 0;
          dp[i * cols + j] = Math.max(down, across);
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (leftMid[i] === rightMid[j]) {
        rows.push({ kind: "same", leftNo: prefix + i + 1, rightNo: prefix + j + 1, text: leftMid[i] ?? "" });
        unchanged += 1;
        i += 1;
        j += 1;
      } else if ((dp[(i + 1) * cols + j] ?? 0) >= (dp[i * cols + (j + 1)] ?? 0)) {
        rows.push({ kind: "remove", leftNo: prefix + i + 1, rightNo: null, text: leftMid[i] ?? "" });
        removed += 1;
        i += 1;
      } else {
        rows.push({ kind: "add", leftNo: null, rightNo: prefix + j + 1, text: rightMid[j] ?? "" });
        added += 1;
        j += 1;
      }
    }
    while (i < m) {
      rows.push({ kind: "remove", leftNo: prefix + i + 1, rightNo: null, text: leftMid[i] ?? "" });
      removed += 1;
      i += 1;
    }
    while (j < n) {
      rows.push({ kind: "add", leftNo: null, rightNo: prefix + j + 1, text: rightMid[j] ?? "" });
      added += 1;
      j += 1;
    }
  } else {
    truncated = true;
    for (let i = 0; i < m; i += 1) {
      rows.push({ kind: "remove", leftNo: prefix + i + 1, rightNo: null, text: leftMid[i] ?? "" });
      removed += 1;
    }
    for (let j = 0; j < n; j += 1) {
      rows.push({ kind: "add", leftNo: null, rightNo: prefix + j + 1, text: rightMid[j] ?? "" });
      added += 1;
    }
  }

  for (let k = 0; k < suffix; k += 1) {
    const li = left.length - suffix + k;
    const ri = right.length - suffix + k;
    rows.push({ kind: "same", leftNo: li + 1, rightNo: ri + 1, text: left[li] ?? "" });
    unchanged += 1;
  }

  return { rows, added, removed, unchanged, truncated };
}
