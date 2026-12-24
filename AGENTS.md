# OpenMSP contributor instructions

OpenMSP is pre-release. Breaking changes are permitted throughout the repository, including public APIs, wire contracts, workflows, stored data formats, configuration and tooling.

Do not add backward compatibility. Use one current contract. Do not introduce legacy aliases, compatibility shims, dual readers or writers, fallback decoders, or version branches that preserve superseded behavior. Update producers, consumers, generated bindings, tests and documentation together.

When a change requires a one-time migration, reissue, or reset of development data or running workflows, describe the required steps and consequences for operators. Keep those steps separate from normal runtime behavior. Never discard existing data silently.
