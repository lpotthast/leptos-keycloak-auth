# Performance guide

Performance is a design property, not an afterthought. Reason about time, memory, and I/O cost before writing code so
slow algorithms, avoidable roundtrips, and unnecessary work never enter the codebase.

## Optimal Big-O brackets

Operations must run in their expected optimal Big-O complexity bracket. When an operation can reasonably run in `O(1)`,
`O(log n)`, or `O(n)`, a solution in a worse bracket is unacceptable.

- Choose the right data structure up front: use hash or B-tree maps and sets instead of linear scans, and streaming or
  incremental updates instead of repeated quadratic rebuilds.
- Count I/O roundtrips and reactive recomputations in Big-O terms too. Redundant discovery or JWKS fetches, unnecessary
  token refreshes, and coarse reactive signals that re-render whole subtrees multiply cost across every update.
- Watch hidden complexity inside helpers and tests: rebuilding HTTP clients per request, re-parsing keys or URLs in a
  loop, and repeating expensive container or server setup per test case all grow linearly with call count.

## Perfect execution time

Before measuring or optimizing any code path, build, or test suite, state its **perfect execution time**: the hardware
speed required for the real work (CPU instructions, memory bandwidth, disk I/O, or loopback network roundtrips).

- Compare observed time against the perfect execution time. Anything orders of magnitude slower points to a fundamental
  mistake in the algorithm, data flow, reactive graph, I/O pattern, or concurrency model rather than a small tuning
  problem.
- Fix the root cause instead of micro-optimizing around a bad complexity bracket or an unnecessary wait.

## Avoidable work, waits, and allocations

- **React to events:** Never poll or sleep when an event, reactive signal, channel, or notification can wake the caller
  immediately.
- **Keep reactive updates narrow:** Keep inner signals inside `Authenticated` and `NotAuthenticated` so token refreshes
  update only what reads them instead of re-rendering the subtree below them.
- **Reuse expensive state:** Reuse HTTP clients, cached OIDC discovery metadata, and cached JWK sets across operations
  instead of rebuilding or refetching them on every call.
- **Keep allocations lean:** Borrow text where possible, use `Oco` or `TextProp` in Leptos components for static or
  borrowed strings, avoid nested `Vec<Vec<..>>`, and reuse buffers on hot paths.

## Pure design for speed and testability

Keep core logic pure with minimal external factors (browser storage, clocks, network requests, and containers). Separate
pure parsing, validation, URL construction, and state transitions from thin reactive and I/O shells.

- Pure functions make complexity obvious, keep I/O out of hot paths, and let unit tests verify behavior and edge cases
  in microseconds rather than seconds ([`testing.md`](testing.md)).
- When logic depends on the current time, expiration thresholds, or retry limits, pass those values in from the caller
  so unit tests exercise the exact logic without real sleeps or network fixtures.
