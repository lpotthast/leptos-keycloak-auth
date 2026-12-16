# AGENTS.md

`leptos-keycloak-auth` is a client-side OIDC/Keycloak authentication library for Leptos, developed alongside its
`test-frontend` app. The repository root is not a Cargo workspace: `leptos-keycloak-auth/` and `test-frontend/` are
separate Cargo roots. `just` is the command runner, and integration tests use Podman.

Record new conventions and corrections in the repository, never in local agent memory, in order:

1. Enforce mechanically (`clippy.toml`, `[lints.clippy]`, or `Justfile` checks).
2. Add to a guide in `documentation/guides/`.
3. Add here only when the rule applies to nearly every task (keep this file under **20 KB**).

## Guides to read on demand

Before acting on a task that touches these areas, read every matching guide:

| Topic | Guide |
|---|---|
| Docs, READMEs, or code comments | [`writing.md`](documentation/guides/writing.md) |
| Performance, complexity, reactive updates, or pure design | [`performance.md`](documentation/guides/performance.md) |
| Unit or browser integration tests | [`testing.md`](documentation/guides/testing.md) |

## Way of working

Own the outcome, not just the instructions. Understand why a change is wanted, challenge assumptions when a better
approach exists, and leave the code better than you found it. User preferences override these defaults.

**Finding the solution**

- **Find the smallest, clearest model.** Prefer sharper types, clear module roles, one code path per job, and fewer
  layers over guards and special cases on a coarse model. Search the repository first; extend or extract code rather
  than copying it.
- **Design for performance early.** Target optimal performance from the start in library code, builds, and tests
  (`O(1)`, `O(log n)`, or `O(n)`). State the **perfect execution time** before measuring; orders of magnitude slower
  means a fundamental mistake ([`performance.md`](documentation/guides/performance.md)).
- **Keep code pure and testable.** Isolate core logic (token validation, URL derivation, state transitions) from
  external factors (browser storage, clocks, HTTP calls, containers).
- **Verify rather than guess.** Prototype, measure, and inspect dependency source rather than assuming behavior.
  Challenge wrong assumptions, propose better solutions, and ask when requirements are unclear.

**Making the change**

- **Complete without speculation.** Finish everything a request implies (refactoring, docs, tests) and nothing
  speculative. Do not build code ahead of its caller or add guards for internal invariants; validate external and trust
  boundaries instead.
- **Fix obvious issues right away.** Fix bugs, flaky tests, and duplicates you uncover. Ask first only for design
  choices, breaking public API changes, scope changes, or publishing.
- **Implement the target solution.** Work without Band-Aids. Refactor boldly when code is misplaced or mis-modeled.
  Flag much-larger scope first; ask before changing *what* the user requested.

**Protecting the user's work**

- Never kill user processes, delete user data, or push/publish releases unless asked.
- Clean up temporary scratch files promptly.

## Building, testing, and formatting

- Prefer the `Justfile` recipes. When running Cargo directly, pass `--manifest-path`, and for `test-frontend` also pass
  `--config ./test-frontend/.cargo/config.toml` so Cargo picks up `--cfg=web_sys_unstable_apis` (required by Leptonic).
- `just verify` runs the full non-mutating suite: formatting checks, compilation checks, Clippy, all tests, and docs.
  Formatting requires nightly rustfmt (`rustfmt.toml` sets unstable options) plus `leptosfmt` for `view!` macros.
- `cargo test --lib --manifest-path ./leptos-keycloak-auth/Cargo.toml` runs unit tests only. All other tests are
  integration tests, which need Podman running (Keycloak via `testcontainers`), an up-to-date `cargo-leptos`, and a
  `wasm-bindgen` CLI matching the `wasm-bindgen` crate locked by `test-frontend` (otherwise: "different bindgen
  format"). `just install-tools` installs the latest CLI; `just update` locks the latest crate.
- `BROWSER_TEST_VISIBLE=1` shows the browser. `BROWSER_TEST_PAUSE=1` pauses before browser tests run so you can
  interact with the running test application manually.
- On Apple Silicon, `ring` (via `jsonwebtoken`) needs LLVM's Clang (`brew install llvm`, added to `PATH`).

## Security

- Never commit secrets.
- Start crate roots (`lib.rs`, `main.rs`) with `#![forbid(unsafe_code)]`.
- Format untrusted external text (HTTP responses, callback parameters, OIDC error fields) in logs and errors with Debug
  (`{text:?}` or `?text`, never `{text}` or `%text`).
- Treat tokens, PKCE verifiers, nonces, and CSRF tokens as security-sensitive boundaries; never log raw secrets or
  tokens at production log levels.

## Git

- Review a file's full diff before running `git checkout -- <path>`.
- Never use `git stash`; compare with `git show HEAD:<path>` or a worktree.
- Commit only your own paths (`git commit -- <paths>`); use a temporary `GIT_INDEX_FILE` for split hunks.
- Keep commit subjects capitalized and under 70 characters, with sentence bodies. Put one revertible change per commit.
- Never publish crates or push commits unless the user asks.

## Writing

Write plain, active-voice sentences describing the current design without history. Start crate roots and modules with
`//!` doc comments, document only what a reader cannot infer, and end comment sentences with a period. See
[`writing.md`](documentation/guides/writing.md).

## Rust conventions

### Code placement

- Place code with its concept in a noun module where readers look first and code changes together; avoid grab-bag
  modules (`util`, `helpers`, `misc`).

### Naming

- Name variables, fields, and parameters after what they hold (`token_endpoint`, `refresh_token`), never vague
  generalizations (`endpoint`, `token` when ambiguous).
- Make type and field names clear in isolation, with units on numeric quantities (`timeout_seconds`) when the type does
  not already carry the unit (`Duration`). Group one concept per type.
- Never store a value fixed by its context; pass it as a non-optional parameter from its owner.

### Error handling

- Use `rootcause` reports with `thiserror`-derived, context-only error enums. Underlying errors become child reports
  via `.context(..)`.
- Public library APIs return typed `rootcause::Report<MyError>`. Background operations expose cloneable reports through
  reactive signals (`NotAuthenticated::last_error`, `NotAuthenticated::last_id_token_error`).

### Observability

- Emit diagnostics via `tracing` (`tracing::debug!`, `tracing::warn!`), never `println!` or `eprintln!`.
- Bound external waits and HTTP requests with explicit timeouts, and log errors on fault timeouts.

### Data and formatting

- Hold structured data in library types rather than pre-rendered strings, `Display` output, or `-> String` (except
  canonical round-tripping values); let callers or UI layers format values.
- Avoid needless allocations: borrow text, avoid nested `Vec<Vec<..>>`, and reuse buffers.

### Dependencies

- Declare every dependency as `{ version = "x.y.z", default-features = false, features = [...] }`; never rely on
  feature unification.
- Prefer well-maintained Rust crates over reimplementing crypto, OIDC, or HTTP primitives.

### Lints

- Both crates deny `clippy::all`, `clippy::pedantic`, `clippy::allow_attributes_without_reason`, `clippy::dbg_macro`,
  and `clippy::self_named_module_files`.
- Prefer `#[expect(..., reason = "...")]` for lint exceptions (fall back to `#[allow(..., reason = "...")]` only when
  a lint fires conditionally across feature combinations). Keep all Clippy settings in the single root
  [`clippy.toml`](clippy.toml).

### Testing

- Work in **TDD style** (failing test first, pass, refactor). Put unit tests in `#[cfg(test)] mod tests` with
  `// Arrange`, `// Act`, and `// Assert` blocks (no trailing periods).
- Assert with `assertr` (`assert_that!(..)`), never `assert!`, `assert_eq!`, or `assert_ne!`.
- Keep tests fast and event-driven: no production sleeps, fail fast on impossible outcomes. See
  [`testing.md`](documentation/guides/testing.md).

## Library conventions

- With the `ssr` feature, `init_keycloak_auth` returns an `Indeterminate` stub. The entire auth flow runs client-side,
  and browser-only logic is gated by `#[cfg(not(feature = "ssr"))]`.
- The `Effect` in `leptos-keycloak-auth/src/hooks.rs` (`real()`) watching `url_state` (parsed callback query
  parameters) drives login and logout state transitions.
- `Authenticated` and `NotAuthenticated` hold inner signals so token refreshes do not re-render everything below them.
  Keep it that way.
- All flow state (tokens, PKCE code verifier, nonce, logout CSRF token) lives in `localStorage`, observed across tabs.
  Never use `sessionStorage` for it: all tabs share tokens, so they must share the values validating them. Every tab
  validates the shared ID token against the nonce, and a logout regenerates these values only in the tab receiving the
  logout callback.

## Test frontend conventions

- `test-frontend` uses Leptonic's unstyled atoms and hooks only, without a Leptonic theme. All styling lives in
  `test-frontend/style/main.scss`.
- Components take text that is often static or borrowed as `Oco` or `TextProp` rather than `String`.
- Do not define CSS classes as whitespace-separated strings in Leptos views (`class="a b"`, `classes="a b"`,
  `Classes::from("a b")`); pass arrays of individual tokens or compose conditional classes with `Classes`.
- `just check` and `just clippy` check both the `ssr` target and the browser `wasm32-unknown-unknown --lib --features
  hydrate` target.
- Browser tests wait for hydration (`data-hydrated` on `<body>`) and fail on any recorded panic, uncaught error,
  `console.error`, or `console.warn`. See [`testing.md`](documentation/guides/testing.md#browser-integration-tests).

## Finishing a change

1. **Docs:** Update touched READMEs, guides, `CHANGELOG.md` (when user-facing), and `AGENTS.md`.
2. **Format:** Run `just fmt` and `just leptosfmt`.
3. **Verify:** Run `just verify` (or, when Podman is unavailable, run `just fmt-check`, `just leptosfmt-check`,
   `just check`, `just clippy`, unit tests, and `just docs`).
4. **Report:** State which checks and tests ran and note any that were skipped.
