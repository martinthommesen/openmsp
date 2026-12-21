# ADR 0003: Dedicated Temporal Engine, Go Control Plane & Effect-TS Polyglot Workers

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

ITSM and MSP automation spans sub-second alert deduplication, multi-step AI agent investigations, multi-day `TMF655` change windows, `TMF651` SLA timers, and private customer network execution. ServiceNow's custom workflow engines are opaque and untestable locally, while its Java MID Server is operationally heavy.

## Decision

1. **Go Core Control Plane**: Implements the ConnectRPC & TMF Open API v5 servers, high-throughput signal/webhook ingestion, Postgres outbox/graph projection, SpiceDB/OPA enforcement, and the `openmsp` CLI.
2. **Dedicated Temporal Engine (from Day One)**: Temporal (sharing the PostgreSQL cluster for persistence) orchestrates all durable workflows, SLA timers, human approval `Signal`s, retries, and AI agent execution loops.
3. **Effect-TS Polyglot Workers (`effect`, `effect/Schema`, `@effect/ai`, `@effect/opentelemetry`)**: All TypeScript layers—including the MCP Connector SDK, AI Agent workers, blueprint compilers, and client sync fibers—are built on **Effect** for compile-time typed errors, `Layer`-based dependency injection, structured fiber concurrency, and automatic W3C OpenTelemetry trace propagation.
4. **Outbound-Only mTLS Temporal Edge Workers**: Private client VPCs run lightweight outbound-only workers polling tenant-isolated Temporal task queues (`tenant.<id>.edge.<zone>`) over mTLS 1.3—requiring zero inbound firewall ports and replacing ServiceNow's Java MID Server.

## Alternatives Rejected

- **Custom Postgres-polled workflow engine**: Reinvents durable timers, saga compensation, signal handling, and worker heartbeating that Temporal already solves at industrial scale.
- **Unstructured async/await TypeScript without Effect**: Loses typed failure modes, deterministic resource scoping (`Effect.scoped` for OpenBao secret leases), and composable retry/tracing layers across external connectors and LLMs.

## Consequences

- Every workflow, SLA countdown, and AI agent investigation survives pod restarts and network partitions cleanly with full deterministic replay history.
- Go and Effect-TS interoperate seamlessly via Protobuf contracts and Temporal polyglot task queues.
