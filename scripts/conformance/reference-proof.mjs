// Recompute the neutral conformance corpus against the frozen TypeScript reference.
// The reference checkout lives outside the public repository; set PATROL_REFERENCE_DIR to its root.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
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

// Fixed coverage contract: a tampered manifest cannot relax these requirements.
const REQUIRED_CATEGORIES = {
  "rubric-parse": 3,
  scoring: 5,
  "canonical-json": 6,
  gates: 4,
  rounds: 4,
  commands: 5,
  selection: 5,
  workflow: 6,
  problems: 4,
  scheduler: 2,
  events: 8,
};
const REQUIRED_HALF_EVEN = {
  "kernel/scoring/half-even-56.25-to-56.2": 56.2,
  "kernel/scoring/half-even-18.75-to-18.8": 18.8,
};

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
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const outcomeFrom = (failed) => (failed ? "error" : "ok");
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

// 0. Fixed category coverage and mandatory half-even ids, independent of manifest edits.
const counts = {};
for (const vector of [...kernel, ...canonical, ...eventLines]) {
  counts[vector.category] = (counts[vector.category] ?? 0) + 1;
}
for (const [category, minimum] of Object.entries(REQUIRED_CATEGORIES)) {
  check(
    (counts[category] ?? 0) >= minimum,
    `coverage: category ${category} has ${counts[category] ?? 0} vectors, expected at least ${minimum}`,
  );
}
for (const [id, expectedTotal] of Object.entries(REQUIRED_HALF_EVEN)) {
  const found = kernel.find((vector) => vector.id === id);
  check(Boolean(found), `coverage: mandatory half-even vector missing: ${id}`);
  if (found) {
    check(found.category === "scoring", `coverage: ${id} must stay in category scoring`);
    expectEqual(found.expected?.total, expectedTotal, `coverage: ${id} total`);
  }
}

// 1. Archive provenance: manifest source inventory and copied data files are verified against the archive.
const archiveCommit = manifest.source.archive_commit;
check(archiveCommit === "58e56cc504e5e082cbf4a0606185dfda731a1f7e", "archive commit pin");
const inventory = new Map();
for (const entry of manifest.reference_sources ?? []) {
  check(typeof entry.path === "string" && entry.path.length > 0, "reference_sources path");
  check(!inventory.has(entry.path), `duplicate reference_sources path ${entry.path}`);
  inventory.set(entry.path, entry);
  const target = join(ref, entry.path);
  const present = existsSync(target);
  check(present, `reference source missing in archive: ${entry.path}`);
  if (!present) continue;
  if (entry.kind === "file") {
    check(statSync(target).isFile(), `reference source is not a file: ${entry.path}`);
    if (statSync(target).isFile()) {
      expectEqual(sha256(readFileSync(target)), entry.sha256, `reference source hash ${entry.path}`);
    }
  } else if (entry.kind === "directory") {
    check(statSync(target).isDirectory(), `reference source is not a directory: ${entry.path}`);
  } else {
    check(false, `reference source has unknown kind ${entry.kind}: ${entry.path}`);
  }
}
function checkSource(source, label) {
  const path = source?.path;
  check(typeof path === "string" && path.length > 0, `${label}: source.path missing`);
  check(path !== undefined && inventory.has(path), `${label}: source.path not in reference_sources: ${path}`);
  if (path !== undefined && existsSync(join(ref, path))) checked += 1;
  else failures.push(`${label}: source.path does not exist in reference: ${path}`);
}
for (const entry of manifest.files) {
  checkSource(entry.source, `manifest file ${entry.path}`);
  if (!entry.archive_path) continue;
  const archived = readFileSync(join(ref, entry.archive_path), "utf8");
  const copied = readFileSync(join(repoRoot, "conformance", entry.path), "utf8");
  expectEqual(copied, archived, `byte-identical provenance ${entry.path}`);
}
// Note: 7 rubric fixture files represent 6 distinct rubrics.
{
  const dir = join(repoRoot, "conformance/kernel/fixtures");
  const names = readdirSync(dir).sort();
  const contents = new Set(names.map((name) => readFileSync(join(dir, name), "utf8")));
  check(names.length === 7, "rubric fixtures: expected 7 files");
  check(contents.size === 6, "rubric fixtures: expected 6 distinct rubrics");
  expectEqual(
    readFileSync(join(dir, "r1.5-spec.rubric.yaml"), "utf8"),
    readFileSync(join(dir, "r2.2-spec.rubric.yaml"), "utf8"),
    "rubric fixtures: r1.5-spec and r2.2-spec are byte-identical",
  );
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
for (const vector of kernel) {
  const label = vector.id;
  const input = vector.input;
  const expected = vector.expected;
  checkSource(vector.source, label);
  let derivedOutcome = "ok";
  if (vector.category === "rubric-parse") {
    const outcome = errorInfo(() => parseRubric(input));
    derivedOutcome = outcomeFrom(Boolean(outcome.error));
    if (outcome.error) {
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
      };
      const compared = { ...expected };
      if ("fixture" in compared) {
        const fixture = compared.fixture;
        delete compared.fixture;
        check(
          typeof fixture === "string" && fixture.startsWith("kernel/fixtures/"),
          `${label}: fixture path must be under kernel/fixtures/`,
        );
        if (typeof fixture === "string") {
          const fixturePath = join(repoRoot, "conformance", fixture);
          check(existsSync(fixturePath), `${label}: fixture file missing: ${fixture}`);
          if (existsSync(fixturePath)) {
            expectEqual(
              Bun.YAML.parse(readFileSync(fixturePath, "utf8")),
              input,
              `${label}: fixture contents`,
            );
          }
        }
      }
      const projected = Object.fromEntries(
        Object.keys(compared).map((key) => [key, actual[key]]),
      );
      expectEqual(projected, compared, label);
    }
  } else if (vector.category === "scoring") {
    const rubric = parseRubric(input.rubric);
    const digest = rubricSha256(rubric);
    const outcome = errorInfo(() => parseScoreResult(rubric, digest, input.score, input.context));
    if (expected.status === "blocked" && expected.totalError) {
      const parsed = outcome.value;
      const totalOutcome = errorInfo(() => total(rubric, parsed));
      derivedOutcome = outcomeFrom(Boolean(totalOutcome.error));
      expectEqual(
        {
          status: parsed.status,
          totalError: totalOutcome.error
            ? { error: totalOutcome.error, message: totalOutcome.message }
            : totalOutcome.value,
        },
        expected,
        label,
      );
    } else if (outcome.error) {
      derivedOutcome = "error";
      expectEqual({ error: outcome.error, message: outcome.message }, expected, label);
    } else {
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
      } else {
        const wire = scoreWire(parsed);
        const actual = { total: total(rubric, parsed), adjusted: parsed.adjusted };
        if ("clarityScore" in expected) actual.clarityScore = parsed.categories.clarity.score;
        if ("wireClarityScore" in expected) actual.wireClarityScore = wire.categories.clarity.score;
        if ("wireHasAdjusted" in expected) actual.wireHasAdjusted = Object.hasOwn(wire, "adjusted");
        expectEqual(actual, expected, label);
      }
    }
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
      case "maxSizeGate":
        actual = gates.maxSizeGate(input.text, input.maxBytes);
        break;
      case "runGates":
        actual = gates.runGates(parseRubric(input.rubric), { ...input.facts });
        break;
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
      case "parse-many": {
        const parsed = input.bodies.map((body) => commands.parse(body));
        derivedOutcome = outcomeFrom(parsed.some((entry) => entry === null));
        actual = vector.outcome === "error"
          ? { commands: parsed, error: "not-a-command" }
          : { commands: parsed };
        break;
      }
      case "validate-many": {
        const errors = input.commands.map((command) => commands.validate(command));
        derivedOutcome = outcomeFrom(errors.some((entry) => entry !== null));
        actual = { errors };
        break;
      }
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
      case "applyIntent": {
        const result = commands.applyIntent(input.intent, input.card);
        derivedOutcome = outcomeFrom(result.ok === false);
        actual = result;
        break;
      }
      case "applyIntent-many": {
        const results = input.cases.map((entry) =>
          commands.applyIntent(entry.intent, entry.card),
        );
        derivedOutcome = outcomeFrom(results.some((entry) => entry.ok === false));
        actual = { results };
        break;
      }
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
    derivedOutcome = outcomeFrom(Boolean(outcome.error));
    if (outcome.error) {
      expectEqual({ error: outcome.error, message: outcome.message }, expected, label);
    } else {
      const actual = { ...outcome.value };
      if ("total" in expected) {
        const parsed = parseScoreResult(
          rubric,
          digest,
          input.candidates[0].score,
          { ...input.expectation, expectedCandidate: input.candidates[0].score.candidate },
        );
        actual.total = total(rubric, parsed);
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
  expectEqual(vector.outcome, derivedOutcome, `${label}: derived outcome`);
}

// 5. Canonical JSON / digest vectors.
for (const vector of canonical) {
  checkSource(vector.source, vector.id);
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
  expectEqual(vector.outcome, "ok", `${vector.id}: derived outcome`);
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
  checkSource(event.source, label);
  let actual;
  let derivedOutcome = "ok";
  switch (event.type) {
    case "command-parse": {
      const command = commands.parse(event.input.body);
      actual = { command };
      derivedOutcome = outcomeFrom(command === null);
      break;
    }
    case "command-validate": {
      const error = commands.validate(event.input.command);
      actual = { error };
      derivedOutcome = outcomeFrom(error !== null);
      break;
    }
    case "card-intent": {
      const result = commands.applyIntent(event.input.intent, event.input.card);
      actual = { result };
      derivedOutcome = outcomeFrom(result.ok === false);
      break;
    }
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
  expectEqual(event.outcome, derivedOutcome, `${label}: derived outcome`);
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
