# OpenMSP contributor instructions

OpenMSP is pre-release. Breaking changes are permitted throughout the repository, including public APIs, wire contracts, workflows, stored data formats, configuration and tooling.

Do not add backward compatibility. Use one current contract. Do not introduce legacy aliases, compatibility shims, dual readers or writers, fallback decoders, or version branches that preserve superseded behavior. Update producers, consumers, generated bindings, tests and documentation together.

When a change requires a one-time migration, reissue, or reset of development data or running workflows, describe the required steps and consequences for operators. Keep those steps separate from normal runtime behavior. Never discard existing data silently.

## Check current guidance

Use the TanStack and Modern Web Guidance plugins when working on OpenMSP. Trace each change to the affected browser behavior, framework APIs and server contracts. Look up the relevant TanStack guides for the installed packages, including their version-specific implementation notes, and search Modern Web Guidance for each affected web pattern. Read the matching guides before choosing an approach. Check advice against the lockfile, generated types, browser support and tests. If a source is unavailable or disagrees with the installed version, say what you verified and where uncertainty remains.

For interface work, use Impeccable and Modern Web Guidance. Start with the task and the people performing it. Check the production build at narrow and wide widths, in both color schemes, with the keyboard and with representative data. Exercise empty, loading, failed and pending states. Preserve the operator’s tenant context and make the consequences of sensitive actions clear before submission.

## Design for the next reader

Apply these principles to every change, including tests, documentation, migrations, user interfaces and operational messages.

- Identify the consumer, when they will see the result, and what context will ship with it. Assume they cannot see the conversation, prior versions or discarded approaches.
- Write for the system as it works today. Put change history and review rationale in commits or pull requests. Use names, file locations, invariants, errors and recovery instructions that make sense independently.
- Re-read the result as the next engineer, operator, user or agent. Remove references to the editing session. State prerequisites and consequences at the point where someone makes a decision.

## Keep the codebase easy to change

Before editing, ask which pieces should change together. Trace the affected behavior through its callers, contracts, storage and tests. Use symbol outlines, import graphs and Git history when the boundaries are unclear.

- **Expose hidden dependencies.** Give each rule, default and mapping one authoritative home. Keep related domain behavior together. Make inputs, ownership, lifetimes, ordering and transaction boundaries explicit. Eliminate conventions that require callers to coordinate through implicit global state, files or call order.
- **Separate independent concerns.** Keep stable policy independent of volatile integrations. Hide implementation details behind small interfaces that express a useful operation in the caller's vocabulary. Keep workflow-specific options out of general helpers.
- **Remove surplus.** Avoid forwarding layers, speculative configuration and extension points with no concrete variation. Remove dead paths made unnecessary by the change.
- **Investigate exceptions.** Treat one-off branches, caller-specific flags, swallowed errors, arbitrary waits, retries and disabled tests as clues to missing requirements. Prefer one design that satisfies those requirements together. Keep necessary exceptions explicit, bounded and testable.
- **Plan larger changes.** Keep a working decision log that groups concrete locations and failure modes under each proposed fix. Check dependency direction as you work. Keep changes focused on the requested behavior.
- **Make comments earn their place.** Explain external constraints, tradeoffs and invariants that code cannot express. Avoid narration of the implementation and remove workaround notes with their workarounds.
- **Protect behavior.** Preserve regression coverage during refactoring. Test externally observable outcomes, including failures, retries and concurrency where relevant. Wait for observable state with a deadline. Avoid tests that duplicate implementation details, always pass, or fail when only internals change.
- **Check the finished design.** Run relevant builds and tests. Revisit special cases, hidden dependencies, unnecessary coupling and unused code. Repeat until ordinary changes have a clear home, independent parts can evolve separately and the intended behavior is verified.
