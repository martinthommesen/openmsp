import { Effect, Layer } from "effect"

import { TriageReasoningModel } from "../src/ai/reasoning.js"
import { argoCdRollbackTool } from "../src/connectors/gitops.js"

export const DeterministicSreReasoningLayer: Layer.Layer<TriageReasoningModel> =
  Layer.succeed(TriageReasoningModel, {
    modelId: "ollama-eu-north/qwen2.5-coder:32b",
    synthesizeRemediation: ({
      alarmProblem,
      affectedResourceUri,
      recentChanges,
    }) =>
      Effect.sync(() => {
        const suspect = recentChanges[0]
        const rollbackRev = suspect?.rollbackTarget || "7f3d901"
        const commitId = suspect?.commitOrRunId || "a81f2c9"
        return {
          rootCauseMarkdown: `Correlated alarm (${alarmProblem}) on \`${affectedResourceUri}\` with recent GitOps ChangeEvent \`${commitId}\`. Recommending rollback to verified revision \`${rollbackRev}\`.`,
          confidence: 0.96,
          proposedMcpTool: argoCdRollbackTool.name,
          proposedToolInput: {
            application: "payments-checkout",
            target_sid_uri: affectedResourceUri,
            target_revision: rollbackRev,
            expected_current_revision: commitId,
          },
        }
      }),
  })
