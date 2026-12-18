//! Embedded catalog data (compile-time `include_str!` only; no runtime filesystem/network).
//! Generated from the pinned archive commit; see `catalog/provenance.json` and `catalog/LICENSE`.

pub(crate) const EMBEDDED_PLUGIN_FILES: &[(&str, &str)] = &[
    ("plugins/patrol-analyst/org.patrolworks.patrol/agents/analyst.md", include_str!("../catalog/plugins/patrol-analyst/org.patrolworks.patrol/agents/analyst.md")),
    ("plugins/patrol-analyst/plugin.json", include_str!("../catalog/plugins/patrol-analyst/plugin.json")),
    ("plugins/patrol-analyst/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-analyst/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-analyst/skills/specification/SKILL.md", include_str!("../catalog/plugins/patrol-analyst/skills/specification/SKILL.md")),
    ("plugins/patrol-architect/org.patrolworks.patrol/agents/architect.md", include_str!("../catalog/plugins/patrol-architect/org.patrolworks.patrol/agents/architect.md")),
    ("plugins/patrol-architect/plugin.json", include_str!("../catalog/plugins/patrol-architect/plugin.json")),
    ("plugins/patrol-architect/skills/planning/SKILL.md", include_str!("../catalog/plugins/patrol-architect/skills/planning/SKILL.md")),
    ("plugins/patrol-architect/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-architect/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-architect/skills/test-strategy/SKILL.md", include_str!("../catalog/plugins/patrol-architect/skills/test-strategy/SKILL.md")),
    ("plugins/patrol-architecture-reviewer/org.patrolworks.patrol/agents/architecture-reviewer.md", include_str!("../catalog/plugins/patrol-architecture-reviewer/org.patrolworks.patrol/agents/architecture-reviewer.md")),
    ("plugins/patrol-architecture-reviewer/plugin.json", include_str!("../catalog/plugins/patrol-architecture-reviewer/plugin.json")),
    ("plugins/patrol-architecture-reviewer/skills/architecture-review/SKILL.md", include_str!("../catalog/plugins/patrol-architecture-reviewer/skills/architecture-review/SKILL.md")),
    ("plugins/patrol-architecture-reviewer/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-architecture-reviewer/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-code-reviewer/org.patrolworks.patrol/agents/code-reviewer.md", include_str!("../catalog/plugins/patrol-code-reviewer/org.patrolworks.patrol/agents/code-reviewer.md")),
    ("plugins/patrol-code-reviewer/plugin.json", include_str!("../catalog/plugins/patrol-code-reviewer/plugin.json")),
    ("plugins/patrol-code-reviewer/skills/code-review/SKILL.md", include_str!("../catalog/plugins/patrol-code-reviewer/skills/code-review/SKILL.md")),
    ("plugins/patrol-code-reviewer/skills/test-strategy/SKILL.md", include_str!("../catalog/plugins/patrol-code-reviewer/skills/test-strategy/SKILL.md")),
    ("plugins/patrol-developer/org.patrolworks.patrol/agents/developer.md", include_str!("../catalog/plugins/patrol-developer/org.patrolworks.patrol/agents/developer.md")),
    ("plugins/patrol-developer/plugin.json", include_str!("../catalog/plugins/patrol-developer/plugin.json")),
    ("plugins/patrol-developer/skills/implementation/SKILL.md", include_str!("../catalog/plugins/patrol-developer/skills/implementation/SKILL.md")),
    ("plugins/patrol-developer/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-developer/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-developer/skills/test-strategy/SKILL.md", include_str!("../catalog/plugins/patrol-developer/skills/test-strategy/SKILL.md")),
    ("plugins/patrol-scout/org.patrolworks.patrol/agents/scout.md", include_str!("../catalog/plugins/patrol-scout/org.patrolworks.patrol/agents/scout.md")),
    ("plugins/patrol-scout/plugin.json", include_str!("../catalog/plugins/patrol-scout/plugin.json")),
    ("plugins/patrol-scout/skills/evidence/SKILL.md", include_str!("../catalog/plugins/patrol-scout/skills/evidence/SKILL.md")),
    ("plugins/patrol-scout/skills/improvement-triage/SKILL.md", include_str!("../catalog/plugins/patrol-scout/skills/improvement-triage/SKILL.md")),
    ("plugins/patrol-scout/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-scout/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-scout/skills/test-strategy/SKILL.md", include_str!("../catalog/plugins/patrol-scout/skills/test-strategy/SKILL.md")),
    ("plugins/patrol-spec-reviewer/org.patrolworks.patrol/agents/spec-reviewer.md", include_str!("../catalog/plugins/patrol-spec-reviewer/org.patrolworks.patrol/agents/spec-reviewer.md")),
    ("plugins/patrol-spec-reviewer/plugin.json", include_str!("../catalog/plugins/patrol-spec-reviewer/plugin.json")),
    ("plugins/patrol-spec-reviewer/skills/repository-conventions/SKILL.md", include_str!("../catalog/plugins/patrol-spec-reviewer/skills/repository-conventions/SKILL.md")),
    ("plugins/patrol-spec-reviewer/skills/spec-review/SKILL.md", include_str!("../catalog/plugins/patrol-spec-reviewer/skills/spec-review/SKILL.md")),
];

pub(crate) const EMBEDDED_RUBRICS: &[(&str, &str, &str)] = &[
    (
        "r2.0a1-spec",
        include_str!("../catalog/rubrics/r2.0a1-spec.rubric.yaml"),
        include_str!("../../../conformance/kernel/fixtures/r2.0a1-spec.rubric.yaml"),
    ),
    (
        "r2.0a1-plan",
        include_str!("../catalog/rubrics/r2.0a1-plan.rubric.yaml"),
        include_str!("../../../conformance/kernel/fixtures/r2.0a1-plan.rubric.yaml"),
    ),
    (
        "r2.0a1-build",
        include_str!("../catalog/rubrics/r2.0a1-build.rubric.yaml"),
        include_str!("../../../conformance/kernel/fixtures/r2.0a1-build.rubric.yaml"),
    ),
];

pub(crate) const EMBEDDED_PROVENANCE: &str = include_str!("../catalog/provenance.json");
