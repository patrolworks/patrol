// Recompute the neutral conformance corpus against the frozen TypeScript reference.
// The reference checkout lives outside the public repository; set PATROL_REFERENCE_DIR to its root.
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const referenceRoot = process.env.PATROL_REFERENCE_DIR;
if (!referenceRoot) {
  console.error("reference-proof: set PATROL_REFERENCE_DIR to the archive checkout root");
  process.exit(2);
}
const ref = resolve(referenceRoot);
const importRef = (path) => import(pathToFileURL(join(ref, path)).href);

const { parseRubric, rubricSha256, totalWeight, categoryById } = await importRef(
  "packages/kernel/src/rubrics.ts",
);
const { parseScoreResult, total, belowFloor, blockingFindings, majorFindings, scoreWire } =
  await importRef("packages/kernel/src/scoring.ts");
const gates = await importRef("packages/kernel/src/gates.ts");
const rounds = await importRef("packages/kernel/src/rounds.ts");
const commands = await importRef("packages/kernel/src/commands.ts");
const { select } = await importRef("packages/kernel/src/selection.ts");
const workflow = await importRef("packages/kernel/src/workflow.ts");
const problems = await importRef("packages/kernel/src/problems.ts");
const { planDispatch } = await importRef("packages/kernel/src/foundation/scheduler.ts");
const contracts = await importRef("packages/contracts/src/index.ts");

const manifest = JSON.parse(readFileSync(join(repoRoot, "conformance/manifest.json"), "utf8"));
const kernel = JSON.parse(readFileSync(join(repoRoot, "conformance/kernel/vectors.json"), "utf8"));
const canonical = JSON.parse(
  readFileSync(join(repoRoot, "conformance/canonical/vectors.json"), "utf8"),
);
const eventLines = readFileSync(join(repoRoot, "conformance/events/vectors.jsonl"), "utf8")
  .trim()
  .split("\n")
  .map((line) => JSON.parse(line));

let checked = 0;
const failures = [];
function check(condition, message) {
  checked += 1;
  if (!condition) failures.push(message);
}
function same(left, right) {
  if (left === right) return true;
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length && left.every((item, i) => same(item, right[i]));
  }
  if (left && right && typeof left === "object" && typeof right === "object") {
    const lk = Object.keys(left).sort();
    const rk = Object.keys(right).sort();
    if (lk.length !== rk.length || lk.some((k, i) => k !== rk[i])) return false;
    return lk.every((k) => same(left[k], right[k]));
  }
  return false;
}
function expectEqual(actual, expected, label) {
  if (!same(actual, expected)) {
    failures.push(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
    checked += 1;
    return false;
  }
  checked += 1;
  return true;
}

// 1. Archive provenance: copied data files are byte-identical to the frozen reference.
const archiveCommit = manifest.source.archive_commit;
check(archiveCommit === "58e56cc504e5e082cbf4a0606185dfda731a1f7e", "archive commit pin");
for (const entry of manifest.files) {
  if (!entry.archive_path) continue;
  const archived = readFileSync(join(ref, entry.archive_path), "utf8");
  const copied = readFileSync(join(repoRoot, "conformance", entry.path), "utf8");
  expectEqual(copied, archived, `byte-identical provenance ${entry.path}`);
}

// 2. Contract fixtures: valid accepted, invalid refused, schemas match the reference source of truth.
const fixtureFiles = (dir) =>
  readdirSync(join(repoRoot, "conformance/contracts/fixtures", dir)).sort();
for (const file of fixtureFiles("valid")) {
  const value = JSON.parse(
    readFileSync(join(repoRoot, "conformance/contracts/fixtures/valid", file), "utf8"),
  );
  const errors = file.startsWith("task-envelope")
    ? contracts.validateTaskEnvelope(value)
    : file.startsWith("producer-result")
      ? contracts.validateProducerResult(value)
      : file.startsWith("score-result")
        ? contracts.validateScoreResult(value)
        : contracts.validateRubric(value);
  expectEqual(errors, [], `valid fixture ${file}`);
}
for (const file of fixtureFiles("invalid")) {
  const value = JSON.parse(
    readFileSync(join(repoRoot, "conformance/contracts/fixtures/invalid", file), "utf8"),
  );
  const errors = file.startsWith("task-envelope")
    ? contracts.validateTaskEnvelope(value)
    : file.startsWith("producer-result")
      ? contracts.validateProducerResult(value)
      : file.startsWith("score-result")
        ? contracts.validateScoreResult(value)
        : contracts.validateRubric(value);
  check(errors.length > 0, `invalid fixture accepted: ${file}`);
}
for (const file of readdirSync(join(repoRoot, "conformance/contracts/schemas")).sort()) {
  const schema = JSON.parse(
    readFileSync(join(repoRoot, "conformance/contracts/schemas", file), "utf8"),
  );
  expectEqual(schema, contracts.SCHEMAS[file], `schema ${file}`);
}

// 3. Rubric YAML fixtures parse through the reference kernel parser.
for (const file of readdirSync(join(repoRoot, "conformance/kernel/fixtures")).sort()) {
  const raw = Bun.YAML.parse(
    readFileSync(join(repoRoot, "conformance/kernel/fixtures", file), "utf8"),
  );
  if (file.includes("invalid")) {
    let failed = false;
    try {
      parseRubric(raw);
    } catch {
      failed = true;
    }
    check(failed, `invalid rubric fixture accepted: ${file}`);
  } else {
    const parsed = parseRubric(raw);
    expectEqual(parsed.stage, raw.stage, `rubric fixture stage ${file}`);
  }
}

// 4. Kernel vectors.
const baseHead = "a".repeat(40);
const sourceRubric = (raw) => parseRubric(raw);
const scoreContext = (vector, raw, digest) => {
  if (vector.input.context) return vector.input.context;
  const rubric = sourceRubric(vector.input.rubric);
  return {
    expectedCandidate: raw?.candidate ?? "candidate-a",
    expectedExecutionId: "exec-1",
    expectedStage: raw?.stage ?? "spec-review",
    expectedInputs: raw?.inputs ?? [{ kind: "spec", id: "spec-1", sha256: "e".repeat(64) }],
    expectedHeadSha: raw?.observed_head_sha ?? baseHead,
    rubric: rubric.stage,
    digest,
  };
};
const errorInfo = (fn) => {
  try {
    return { value: fn() };
  } catch (error) {
    const code =
      error.name === "RubricError"
        ? "rubric"
        : error.name === "ScoreError"
          ? "score"
          : error.name === "SelectionError"
            ? "selection"
            : "other";
    return { error: code, message: error.message };
  }
};

for (const vector of kernel) {
  const label = vector.id;
  const input = vector.input;
  const expected = vector.expected;
  if (vector.category === "rubric-parse") {
    const outcome = errorInfo(() => parseRubric(input));
    if (vector.outcome === "error") {
      expectEqual({ error: outcome.error, message: outcome.message }, expected, label);
    } else {
      const rubric = outcome.value;
      const actual = {
        stage: rubric.stage,
        tieMargin: rubric.tieMargin,
        requiredSections: rubric.requiredSections,
        maxBytes: rubric.maxBytes,
        totalWeight: totalWeight(rubric),
        categoryIds: rubric.categories.map((c) => c.id),
        scopeWeight: categoryById(rubric, "scope").weight,
        digest: rubricSha256(rubric),
        fixture: expected.fixture,
      };
      const projected = Object.fromEntries(
        Object.keys(expected).map((key) => [key, actual[key]]),
      );
      expectEqual(projected, expected, label);
    }
  } else if (vector.category === "scoring") {
    const rubric = parseRubric(input.rubric);
    const digest = rubricSha256(rubric);
    const outcome = errorInfo(() => parseScoreResult(rubric, digest, input.score, input.context));
    if (expected.status === "blocked" && expected.totalError) {
      const parsed = outcome.value;
      expectEqual(
        { status: parsed.status, totalError: errorInfo(() => total(rubric, parsed)) },
        expected,
        label,
      );
      continue;
    }
    if (vector.outcome === "error") {
      expectEqual({ error: outcome.error, message: outcome.message }, expected, label);
      continue;
    }
    const parsed = outcome.value;
    if (expected.belowFloor) {
      expectEqual(
        {
          belowFloor: belowFloor(rubric, parsed),
          blocking: blockingFindings(parsed).length,
          major: majorFindings(parsed).length,
        },
        expected,
        label,
      );
      continue;
    }
    const wire = scoreWire(parsed);
    const actual = { total: total(rubric, parsed), adjusted: parsed.adjusted };
    if ("clarityScore" in expected) actual.clarityScore = parsed.categories.clarity.score;
    if ("wireClarityScore" in expected) actual.wireClarityScore = wire.categories.clarity.score;
    if ("wireHasAdjusted" in expected) actual.wireHasAdjusted = Object.hasOwn(wire, "adjusted");
    expectEqual(actual, expected, label);
  } else if (vector.category === "gates") {
    let actual;
    switch (input.op) {
      case "sectionsGate":
        actual = gates.sectionsGate(input.text, input.required);
        break;
      case "requirementIds":
        actual = {
          ids: gates.requirementIds(input.text),
          gate: gates.requirementsGate(input.text),
        };
        break;
      case "requirementsGate":
        actual = gates.requirementsGate(input.text);
        break;
      case "maxSizeGate": {
        const result = gates.maxSizeGate(input.text, input.maxBytes);
        actual = expected.detailContains
          ? { id: result.id, passed: result.passed, detailContains: expected.detailContains }
          : result;
        if (expected.detailContains) {
          check(result.detail.includes(expected.detailContains), `${label}: detail`);
        }
        break;
      }
      case "runGates": {
        const rubric = parseRubric(input.rubric);
        const facts = { ...input.facts };
        const results = gates.runGates(rubric, facts);
        if (expected.detailContains) {
          check(results[0].passed === expected.passed, `${label}: passed`);
          check(
            results[0].detail.includes(expected.detailContains),
            `${label}: detail ${results[0].detail}`,
          );
          actual = { ...expected };
        } else {
          actual = results;
        }
        break;
      }
      default:
        actual = { unsupported: input.op };
    }
    expectEqual(actual, expected, label);
  } else if (vector.category === "rounds") {
    let actual;
    switch (input.op) {
      case "view":
        actual = rounds.view(
          input.stage,
          input.slots,
          input.executions,
          input.maxInfraRetries,
          new Set(input.waiting ?? []),
        );
        break;
      case "isQuota":
        actual = { results: input.executions.map((row) => rounds.isQuota(row)) };
        break;
      case "outcomes":
        actual = {
          succeeded: rounds.producerOutcome(input.sets[0]),
          blocked: rounds.producerOutcome(input.sets[1]),
          failed: rounds.producerOutcome(input.sets[2]),
          reviewSlots: rounds.reviewSlots(input.sets[3]),
        };
        break;
      case "buildQuotaView":
        actual = rounds.buildQuotaView(input.base, input.executions, input.holds, input.closures);
        break;
      default:
        actual = { unsupported: input.op };
    }
    expectEqual(actual, expected, label);
  } else if (vector.category === "commands") {
    let actual;
    switch (input.op) {
      case "parse-many":
        actual = vector.outcome === "error"
          ? { commands: input.bodies.map((body) => commands.parse(body)), error: "not-a-command" }
          : { commands: input.bodies.map((body) => commands.parse(body)) };
        break;
      case "validate-many":
        actual = { errors: input.commands.map((command) => commands.validate(command)) };
        break;
      case "authorize-many": {
        const operators = new Set(input.operators);
        actual = {
          results: input.cases.map((entry) =>
            commands.authorize(entry.comment, {
              operators,
              permission: entry.permission,
              bot_login: input.botLogin,
            }),
          ),
        };
        break;
      }
      case "applyIntent":
        actual = commands.applyIntent(input.intent, input.card);
        break;
      case "applyIntent-many":
        actual = {
          results: input.cases.map((entry) => commands.applyIntent(entry.intent, entry.card)),
        };
        break;
      case "state-columns":
        actual = {
          columns: input.states.map((state) => commands.columnOf(state)),
          cardStates: [...commands.CARD_STATES],
          cardColumns: [...commands.CARD_COLUMNS],
        };
        break;
      default:
        actual = { unsupported: input.op };
    }
    expectEqual(actual, expected, label);
  } else if (vector.category === "selection") {
    const rubric = parseRubric(input.rubric);
    const digest = rubricSha256(rubric);
    const outcome = errorInfo(() => {
      const evidence = input.candidates.map((candidate) => {
        const score =
          candidate.score === null
            ? null
            : parseScoreResult(rubric, digest, candidate.score, {
                ...input.expectation,
                expectedCandidate: candidate.score.candidate,
              });
        return {
          slot: candidate.slot,
          digest: candidate.digest,
          gates: candidate.gates,
          score,
          reviewFailed: candidate.reviewFailed,
          tokens: candidate.tokens,
          latencySeconds: candidate.latencySeconds,
          size: candidate.size,
        };
      });
      return select(rubric, evidence);
    });
    if (vector.outcome === "error") {
      expectEqual({ error: outcome.error, message: outcome.message }, expected, label);
    } else {
      const actual = { ...outcome.value };
      if ("total" in expected) {
        const rubricTotal = parseRubric(input.rubric);
        const parsed = parseScoreResult(
          rubricTotal,
          digest,
          input.candidates[0].score,
          { ...input.expectation, expectedCandidate: input.candidates[0].score.candidate },
        );
        actual.total = total(rubricTotal, parsed);
      }
      expectEqual(actual, expected, label);
    }
  } else if (vector.category === "workflow") {
    let actual;
    switch (input.op) {
      case "decide":
        actual = workflow.decide(input.cursor, input.outcome, input.rules);
        break;
      case "approveHandoff-many":
        actual = { results: input.phases.map((phase) => workflow.approveHandoff(phase)) };
        break;
      case "model": {
        const model = input.model;
        actual = {
          rules: workflow.rulesOf(model),
          nextPhase: [
            workflow.nextPhaseOf("Spec"),
            workflow.nextPhaseOf("Plan"),
            workflow.nextPhaseOf("Build"),
          ],
          stageOfReview: workflow.stageOf(model, "spec-review").phase,
          stageOfPlanRubric: workflow.stageOf(model, "Plan").rubric,
          candidateBuildA: workflow.candidateFor(model, "build", "A")?.agent ?? null,
          candidateBuildB: workflow.candidateFor(model, "build", "B"),
          candidateBuildReviewA: workflow.candidateFor(model, "build-review", "A"),
          reviewerSpec: workflow.reviewerFor(model, "spec"),
          reviewerSpecReview: workflow.reviewerFor(model, "spec-review")?.harness ?? null,
          reviewerSpecReviewAvoidC:
            workflow.reviewerFor(model, "spec-review", new Set(["harness_c"]))?.harness ?? null,
          reviewerSpecReviewAvoidBoth: workflow.reviewerFor(
            model,
            "spec-review",
            new Set(["harness_c", "harness_d"]),
          ),
          reviewerPlanReviewAvoidC: workflow.reviewerFor(
            model,
            "plan-review",
            new Set(["harness_c"]),
          ),
          reviewerSpecAvoidC: workflow.reviewerFor(model, "spec", new Set(["harness_c"])),
          producerStageSpec: workflow.producerStageFor("Spec"),
          reviewStageSpec: workflow.reviewStageFor("Spec"),
        };
        break;
      }
      default:
        actual = { unsupported: input.op };
    }
    expectEqual(actual, expected, label);
  } else if (vector.category === "problems") {
    let actual;
    switch (input.op) {
      case "signature":
        actual = {
          a: problems.signature(input.summaries[0]),
          b: problems.signature(input.summaries[1]),
          equal: problems.signature(input.summaries[0]) === problems.signature(input.summaries[1]),
        };
        break;
      case "classify-many":
        actual = { kinds: input.reasons.map((reason) => problems.classify(reason)) };
        break;
      case "registry":
        actual = {
          schema: problems.PROBLEM_SCHEMA,
          kinds: [...problems.PROBLEM_KINDS],
          registryKeys: Object.keys(problems.PROBLEM_REGISTRY).sort(),
          retryable: Object.fromEntries(
            problems.PROBLEM_KINDS.map((kind) => [kind, problems.PROBLEM_REGISTRY[kind].retryable]),
          ),
          isUnknown: problems.isProblemKind("unknown"),
        };
        break;
      case "group":
        actual = problems.group(input.rows);
        break;
      default:
        actual = { unsupported: input.op };
    }
    expectEqual(actual, expected, label);
  } else if (vector.category === "scheduler") {
    const actual = planDispatch(
      input.pending,
      input.running,
      input.limits,
      input.maxActive,
      input.active,
      new Set(input.blocked ?? []),
    );
    expectEqual(actual, expected, label);
  } else {
    failures.push(`unknown kernel vector category ${vector.category}`);
  }
}

// 5. Canonical JSON / digest vectors.
for (const vector of canonical) {
  const rubric = parseRubric(vector.input);
  const normalized = {
    schema: rubric.schema,
    stage: rubric.stage,
    categories: rubric.categories
      .map((category) => ({
        id: category.id,
        weight: category.weight,
        floor: category.floor,
        question: category.question.trim(),
      }))
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    gates: [...rubric.gates].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    threshold: rubric.threshold,
    tie_margin: rubric.tieMargin ?? 0,
    required_sections: [...(rubric.requiredSections ?? [])]
      .map((section) => section.trim().toLowerCase())
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    max_bytes: rubric.maxBytes ?? null,
  };
  const actual = { canonical: JSON.stringify(normalized), digest: rubricSha256(rubric) };
  expectEqual(actual, vector.expected, vector.id);
}

// 6. JSONL event vectors.
const eventTypes = new Set([
  "command-parse",
  "command-validate",
  "card-intent",
  "workflow-decision",
  "problem-classify",
  "problem-signature",
]);
if (eventLines.length === 0) failures.push("events: empty stream");
for (const [index, event] of eventLines.entries()) {
  const label = event.id ?? `events line ${index + 1}`;
  check(event.seq === index + 1, `${label}: seq must be contiguous`);
  check(eventTypes.has(event.type), `${label}: unknown event type ${event.type}`);
  check(event.category === "events", `${label}: category`);
  check(Boolean(event.source?.archive_commit && event.source?.path), `${label}: source`);
  let actual;
  switch (event.type) {
    case "command-parse":
      actual = { command: commands.parse(event.input.body) };
      break;
    case "command-validate":
      actual = { error: commands.validate(event.input.command) };
      break;
    case "card-intent":
      actual = { result: commands.applyIntent(event.input.intent, event.input.card) };
      break;
    case "workflow-decision":
      actual = {
        decision: workflow.decide(event.input.cursor, event.input.outcome, event.input.rules),
      };
      break;
    case "problem-classify":
      actual = { kind: problems.classify(event.input.reason) };
      break;
    case "problem-signature":
      actual = { signature: problems.signature(event.input.summary) };
      break;
    default:
      actual = null;
  }
  expectEqual(actual, event.expected, label);
}

const versions = {
  bun: Bun.version,
  archive: archiveCommit,
  vectors: kernel.length,
  canonical: canonical.length,
  events: eventLines.length,
};
if (failures.length > 0) {
  console.error(`reference-proof: ${failures.length} failures (${checked} checks)`);
  for (const failure of failures.slice(0, 40)) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `reference-proof: ok (${checked} checks; ${kernel.length} kernel vectors, ${canonical.length} canonical vectors, ${eventLines.length} event lines; archive ${archiveCommit.slice(0, 7)}, bun ${Bun.version})`,
);
