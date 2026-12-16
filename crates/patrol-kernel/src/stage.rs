//! Stages and phases shared by the pure rubric and score parsers.

/// Workflow phase (`Spec`, `Plan`, `Build`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Spec,
    Plan,
    Build,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Spec => "Spec",
            Phase::Plan => "Plan",
            Phase::Build => "Build",
        }
    }

    pub fn parse(text: &str) -> Option<Phase> {
        match text {
            "Spec" => Some(Phase::Spec),
            "Plan" => Some(Phase::Plan),
            "Build" => Some(Phase::Build),
            _ => None,
        }
    }

    pub fn next(self) -> Option<Phase> {
        match self {
            Phase::Spec => Some(Phase::Plan),
            Phase::Plan => Some(Phase::Build),
            Phase::Build => None,
        }
    }

    pub fn producer_stage(self) -> Stage {
        match self {
            Phase::Spec => Stage::Spec,
            Phase::Plan => Stage::Plan,
            Phase::Build => Stage::Build,
        }
    }

    pub fn review_stage(self) -> Stage {
        match self {
            Phase::Spec => Stage::SpecReview,
            Phase::Plan => Stage::PlanReview,
            Phase::Build => Stage::BuildReview,
        }
    }
}

/// Workflow stage, including producer and review stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Spec,
    SpecReview,
    Plan,
    PlanReview,
    Build,
    BuildReview,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Spec => "spec",
            Stage::SpecReview => "spec-review",
            Stage::Plan => "plan",
            Stage::PlanReview => "plan-review",
            Stage::Build => "build",
            Stage::BuildReview => "build-review",
        }
    }

    pub fn parse(text: &str) -> Option<Stage> {
        match text {
            "spec" => Some(Stage::Spec),
            "spec-review" => Some(Stage::SpecReview),
            "plan" => Some(Stage::Plan),
            "plan-review" => Some(Stage::PlanReview),
            "build" => Some(Stage::Build),
            "build-review" => Some(Stage::BuildReview),
            _ => None,
        }
    }

    pub fn phase(self) -> Phase {
        match self {
            Stage::Spec | Stage::SpecReview => Phase::Spec,
            Stage::Plan | Stage::PlanReview => Phase::Plan,
            Stage::Build | Stage::BuildReview => Phase::Build,
        }
    }

    pub fn is_review(self) -> bool {
        matches!(
            self,
            Stage::SpecReview | Stage::PlanReview | Stage::BuildReview
        )
    }

    pub fn is_producer(self) -> bool {
        !self.is_review()
    }
}

/// Review stages accepted by reviewer score documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStage {
    SpecReview,
    PlanReview,
    BuildReview,
}

impl ReviewStage {
    pub fn as_str(self) -> &'static str {
        match self {
            ReviewStage::SpecReview => "spec-review",
            ReviewStage::PlanReview => "plan-review",
            ReviewStage::BuildReview => "build-review",
        }
    }

    pub fn parse(text: &str) -> Option<ReviewStage> {
        match text {
            "spec-review" => Some(ReviewStage::SpecReview),
            "plan-review" => Some(ReviewStage::PlanReview),
            "build-review" => Some(ReviewStage::BuildReview),
            _ => None,
        }
    }

    pub fn phase(self) -> Phase {
        match self {
            ReviewStage::SpecReview => Phase::Spec,
            ReviewStage::PlanReview => Phase::Plan,
            ReviewStage::BuildReview => Phase::Build,
        }
    }

    pub fn stage(self) -> Stage {
        match self {
            ReviewStage::SpecReview => Stage::SpecReview,
            ReviewStage::PlanReview => Stage::PlanReview,
            ReviewStage::BuildReview => Stage::BuildReview,
        }
    }
}
