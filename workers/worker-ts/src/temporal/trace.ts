import {
  callRpc,
  type OpenMspRpc,
  type TracePhase,
} from "@openmsp/rpc-contracts"

export const appendTraceFrame = (
  rpc: OpenMspRpc["Type"],
  params: {
    readonly tenantId: string
    readonly agentExecutionId: string
    readonly stepIndex: bigint
    readonly phase: TracePhase
    readonly summary: string
    readonly tokenizedDetailJson: string
    readonly frameId: string
  },
) =>
  callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
    rpc.intelligence.appendAgentTraceFrames(
      {
        tenantId: params.tenantId,
        agentExecutionId: params.agentExecutionId,
        frames: [
          {
            stepIndex: params.stepIndex,
            phase: params.phase,
            summary: params.summary,
            tokenizedDetailJson: params.tokenizedDetailJson,
            frameId: params.frameId,
          },
        ],
      },
      { signal },
    ),
  )
