# Testing guide

Use unit tests for pure logic (token validation, claim parsing, URL derivation, PKCE/nonce/CSRF generation, and timing
thresholds) and browser integration tests for real OIDC, browser storage, routing, hydration, and Keycloak interactions.

## Test-driven development and pure code

- Work in **test-driven development (TDD)** style: write a failing test that defines the desired behavior or reproduces
  the bug first, write the minimal code to make it pass, and refactor while keeping tests green.
- Aim for **pure code** with minimal external factors. Keep parsing, calculations, state transitions, validation, and
  formatting separate from browser storage, clocks, HTTP calls, and containers so core logic runs in sub-millisecond
  unit tests. Keep impure shells thin and verify their wiring through integration tests.
- Reason about test speed the same way as production speed ([`performance.md`](performance.md)): keep every test in its
  optimal complexity bracket and avoid per-test work that grows linearly across a suite.
- Every line of code is a liability: it must be correct, must not weaken security, will be read again, and must be
  maintained when code changes. Prefer less, equally good code. 100% test coverage is never the goal; every test must
  justify its existence rather than being added to raise coverage.

## Unit tests

- Place unit tests in the file they test, inside `#[cfg(test)] mod tests`, structured into `// Arrange`, `// Act`, and
  `// Assert` blocks without trailing periods.
- Assert with `assertr` (`use assertr::prelude::*;`, `assert_that!(value).is_equal_to(..)`), never with `assert!`,
  `assert_eq!`, or `assert_ne!`. Clippy's `disallowed-macros` enforces this ban; rare production invariants opt in with
  `#[expect(clippy::disallowed_macros, reason = "...")]`.
- Run unit tests alone with `cargo test --lib --manifest-path ./leptos-keycloak-auth/Cargo.toml`.
- Keep unit tests fast (well below a second per test). Never wait for a production interval, delay, or timeout in a
  test: pass timestamps or durations as parameters instead.
- Create a fresh fixture per sub-case inside consolidated `#[test]` functions instead of mutating and resetting one
  shared fixture across phases.

## Browser integration tests

Integration tests live under `leptos-keycloak-auth/tests/` and run with `just browser-test` (or `just test` alongside
unit tests). They need Podman running (Keycloak via `testcontainers`), an up-to-date `cargo-leptos`, and a
`wasm-bindgen` CLI matching the `wasm-bindgen` crate locked by `test-frontend`.

- Tests receive a `Page` (`leptos-keycloak-auth/tests/pages/mod.rs`, provided by `harness::with_page`), which holds
  shared lookups, clicks, navigation, and waits, each timed as a browser-test step. Page objects for single pages wrap
  a `Page`. Page objects and helpers panic on failure instead of returning `Result`s; the browser-test runner reports
  panicking tests.
- `Page` finds elements with `WebDriver::query(..).first()`, polling with the runner's element-query wait, and checks
  values with `assertr`'s `thirtyfour` support: `assert_that!(element).text().await` for current text, and eventual
  assertions (`eventually_ok`, timed by the global `Patience` set in `integration_test.rs`) for values that settle
  later.
- Never use `WebDriver::find`: implicit wait is zero, so it fails during navigations.
- After navigating to a `test-frontend` page, wait for hydration (`Page::wait_for_hydration`; the frontend sets
  `data-hydrated` on `<body>`).
- Wait for the awaited condition or DOM state, never for a fixed sleep. Fail fast on impossible outcomes.
- `test-frontend` records panics, uncaught errors, `console.error`, and `console.warn` via the script in its `shell`.
  `Page` fails the test when a `test-frontend` page reported any of them: before every click and navigation (which may
  leave the page) and after the test. `tracing` events do not count because `tracing-wasm` logs them with `console.log`.
- Use `BROWSER_TEST_VISIBLE=1` (`just browser-test-visible`) to watch the browser and `BROWSER_TEST_PAUSE=1`
  (`just browser-test-paused`) to pause before browser tests run and interact with the running test application manually.

## Tracing and container test gotchas

- **Scoped tracing subscribers:** Use `set_default` or `with_default` only when no other test in the same binary reaches
  the same callsites. While only one dispatcher exists, `tracing-core` caches callsite interest from whichever thread
  registers the callsite first, so a parallel test without a subscriber can hide events from a scoped subscriber.
- **Container cleanup:** Tests clean up containers when their testcontainers handles drop; never leave container
  cleanup to manual follow-up.
- **Container command exit codes on Podman:** When running a command inside a container via `testcontainers`, judge
  success by reading its output to the end rather than by exit code alone. Podman's Docker API can report exit code `0`
  while a command is still running, causing early returns on failure.
