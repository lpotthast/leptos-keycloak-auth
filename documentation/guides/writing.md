# Writing guide

These rules apply to every text in the repository: documentation, READMEs, `AGENTS.md`, and code comments.

Some older text in the repository uses a compressed style. Do not imitate it. Whenever you edit a passage, rewrite it in
the style below.

## Prose style

- Write complete sentences with a subject and a verb. Do not chain noun phrases with colons, commas, and parentheses.
- Say who does what in the active voice: "The effect strips the callback query parameters", not "the query parameters,
  which are stripped by the effect". Put the action into a verb rather than a noun.
- Write "it" when the sentence leaves no doubt what it refers to, and repeat the noun where "it" could mean something
  else. Vary sentence openings instead of repeating the same subject, and avoid chains of possessives.
- Use English compound nouns instead of phrases with "of" or possessives: "token claims" and "logout callbacks", not
  "the claims of tokens" and "callbacks of logout".
- Leave out articles that English does not need. Start headings and bold labels without "The". Use bare plurals for
  general statements, and do not repeat the article across a list ("the access token, refresh token, and ID token").
- Use "the" only for a thing that the reader already knows concretely, and "a" for any other. A heading must make sense
  on its own.
- Write "even when" for an unexpected case, not "also when".
- Put one idea in each sentence, and split long sentences.
- Use explicit connecting words: "because" and "so" for reasons, "to" and "so that" for purposes. Use a colon only to
  introduce a list or an example, never in place of a verb or "because".
- Use plain, common words so that a reader understands each sentence on the first read.
- Reference entries, such as table cells and comments in a command list, may use short plain labels instead of full
  sentences.

## Documentation and comments

- Put every addition where its fact belongs, and say only what no document says yet. Search existing documents first,
  then extend, shorten, or link to an existing passage instead of duplicating it. Keep additions short.
- Describe the current design, meaning what the code does and why, in READMEs, `AGENTS.md`, and doc comments. Do not
  describe history ("replaced", "previously", "no longer"), and keep changelog entries in `CHANGELOG.md`.
- Keep `AGENTS.md` limited to rules for code and tooling that exist.
- Write code comments in the same natural prose as every other text, not as compressed notes. Prefer self-explanatory
  names and structure so that the code needs no comment at all.
- Start crate roots (`lib.rs`, `main.rs`) and modules with a `//!` doc comment explaining what the module is for and
  how its parts fit together.
- Document only what a reader cannot infer. Skip comments that restate a name, explain common facts, or state an obvious
  purpose. Document units, the meaning of absent values, constraints, invariants, and non-obvious code.
- End comment sentences with a period.
- Write copy-safe shell commands in documentation. Commands must work when copied with their surrounding indentation, so
  avoid heredocs whose terminators break when indented. Never instruct a reader to pass a secret on a shell command line.
