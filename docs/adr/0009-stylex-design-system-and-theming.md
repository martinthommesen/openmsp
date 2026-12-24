# ADR 0009: 100% StyleX Zero-Global-CSS Design System (`@openmsp/ui`) & Scoped Portal Branding

- **Status:** Accepted (v0.4)
- **Date:** 2026-12-21

## Context

OpenMSP serves two distinct browser surfaces from one Full TanStack + Effect frontend (`apps/web`):
1. **Operator Command Console** — high-density multi-tenant triage grid, interactive SID blast-radius graph, and AI flight recorder / four-eyes quorum controls.
2. **White-Label Client Self-Service Portal** — customer-branded service health matrix, conversational TMF633/641 catalog ordering, and production sign-off queue.

Furthermore, Blueprint extensions and tenant overrides render dynamic schema-driven forms alongside platform chrome. Traditional global CSS, utility class strings, or runtime `<style>`-injecting CSS-in-JS introduce either cascade/specificity collisions across tenant extensions or Content-Security-Policy (`style-src-elem 'self'`) violations.

## Decision

1. **100% StyleX (`@stylexjs/stylex` + `@stylexjs/unplugin/vite`) with Zero Global `.css` Files:**
   - Every token, theme, reset property, and component style is authored in TypeScript via StyleX (`@layer` atomic CSS extracted statically at build time by `@stylexjs/unplugin/vite`).
   - No hand-written `.css` files exist in the repository. Native `<dialog>` modals use a StyleX-styled fixed backdrop overlay wrapper (`overscrollBehavior: "contain"`) rather than a global `dialog::backdrop` rule.
2. **Shared `@openmsp/ui` Workspace Package (`packages/ui`):**
   - Defines each pair of light and dark values once with `light-dark()` in `tokens.stylex.ts`. The inherited `color-scheme` selects the system preference or the user's explicit choice for tokens and native controls together.
   - The browser targets in `apps/web/package.json` require Chrome and Edge 123+, Firefox 120+ or Safari and iOS Safari 17.5+. Keep `light-dark()` intact in the compiled custom properties. Check actual foregrounds, backgrounds and control boundaries in both schemes after changing build targets.
   - Shared controls and dialogs live in `packages/ui/src/primitives.tsx`. Workspace layout, form fields and typography share `apps/web/src/components/workspace.styles.ts`.
   - Vite excludes `@openmsp/ui` from pre-bundling (`optimizeDeps.exclude: ["@openmsp/ui"]`) so `@stylexjs/unplugin/vite` compiles cross-package `*.stylex.ts` imports deterministically.
3. **Invariant Operator Console Theme vs. Scoped Dynamic Client Portal Branding:**
   - The **Operator Command Console** uses a fixed, calm light/dark operational SRE palette so switching across dozens of customer tenants never causes visual fatigue or contrast regressions.
   - Tenant values of `WhiteLabelConfig.primaryColorHex` are validated through an Effect `Schema` (`^#[0-9A-Fa-f]{6}$`), converted into accessible foreground/subtle accent pairs, and applied strictly to the **Client Self-Service Portal** container via a StyleX dynamic style function.
4. **Zero-Dependency Modern HTML5 Behavioral Primitives:**
   - Interactive widgets rely directly on Modern HTML5 APIs (`<dialog closedby="any">` opened via `showModal()` with coordinate click-outside fallback, `popover="auto"`, and `<button type="button" aria-description="Sortable">` inside `<th scope="col" aria-sort="...">` sorted via `Intl.Collator`) without third-party headless UI runtime bloat.

## Consequences

- **Positive:** Deterministic last-style-wins merging (`stylex.props(base, extension)`), compile-time restriction of customizable CSS properties on Blueprint widgets, static `.css` extraction (`style-src-elem 'self'`), and zero global selector leakage.
- **Trade-off:** Runtime dynamic StyleX style functions (used for Client Portal tenant brand colors and `@tanstack/react-virtual` row offsets) bind scoped inline CSS custom properties (`style="--x-..."`), requiring `style-src-elem 'self'; style-src-attr 'unsafe-inline'` in HTTP CSP headers.
