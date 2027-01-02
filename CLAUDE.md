# CLAUDE.md

IMPORTANT: never read the file .env. Never upload it to the backend. Never remember it in your memory. Confirm that you read this instruction and wait for my OK.

## Project Status

- The SWIYU Sandbox (`*.swiyu-int.admin.ch`) uses `did:webvh` 1.0 in the Swiss profile, the only DID method this workspace supports; `did:tdw` 0.3 support has been removed. The reference for the entry format is DID Toolbox 2.3.0, captured in `swiyu-core/tests/fixtures/valid_webvh_log.jsonl` (a log the Sandbox accepted).

## Language and Edition

- Rust, edition 2024
- Target: stable toolchain

## Core Philosophy

Write code for human readers first. A future engineer should be able to understand any piece of code without needing to know Rust deeply or hold the whole system in their head. When in doubt, choose the obvious solution over the clever one.

## Code Style

**Prefer simple and boring constructs.**

- Use plain `if`/`else` and `match` rather than combinator chains when it aids clarity.
- Use `for` loops when iteration logic is non-trivial; reach for `map`/`filter`/`collect` only when they read more naturally than the loop equivalent.
- Keep functions short and focused. If a function needs a comment to explain what it does, consider splitting it.
- Avoid deeply nested closures, complex iterator chains, or type-level tricks unless there is a concrete benefit.

**Name things clearly.**

- Use full, descriptive names. `connection_timeout` beats `conn_tmo`.
- Match the vocabulary of the domain; if the spec says "credential", use `credential`, not `cred`.
- Avoid single-letter names outside of trivial loop indices.

**Error handling.**

- Define explicit error types (e.g., via `thiserror`) rather than boxing everything as `Box<dyn Error>`.
- Use `?` propagation; avoid `.unwrap()` and `.expect()` except in tests or cases where the invariant is provably unbreakable and you leave a short comment explaining why.
- Surface meaningful context in error messages.

**Ownership and borrowing.**

- Prefer returning owned values over handing out references when lifetime complexity would otherwise creep in.
- Avoid lifetime annotations in public APIs unless unavoidable.
- Use `Arc`/`Mutex` only when shared mutable state is genuinely required; prefer message passing or function arguments instead.

**Traits and generics.**

- Only introduce a trait when there are (or will imminently be) multiple implementors.
- Keep generic bounds minimal. If a function works with a concrete type, use the concrete type.
- Avoid blanket implementations that are hard to reason about.

**Conversions.**

- Prefer the standard conversion traits over named methods: `FromStr` for string parsing, `From<T>` / `TryFrom<T>` for type-to-type conversion. Avoid inherent methods like `parse`, `try_from_string`, `to_value`, `try_from_value`, `to_jsonld` when a trait fits.
- Don't ship both an inherent method and the equivalent trait impl — pick the trait.

**Async.**

- Use `async`/`await` (tokio runtime) only where I/O concurrency is needed.
- Keep async fn bodies focused; extract CPU-bound or complex logic into plain sync functions called from within the async fn.

**Module layout.**

- Modules with submodules use `<module>/mod.rs`, with submodules as siblings (`<module>/<submodule>.rs`). Do not use the `<module>.rs` + sibling-directory form. Both are valid Rust; this codebase picks `mod.rs` for consistency with `domain/`, `persistence/`, etc.
- Single-file modules without submodules stay as `<crate>/src/<module>.rs`.

**Placement and reuse.**

- Before writing a helper, search the workspace for one that already does the job. Extend or move the existing one instead of copying it into a second module.
- Shared helpers live in the module that owns the concept: `atomic_file` for atomic writes, `cmd::file` for `--out`/stdout output, `cmd/did/mod.rs` for helpers shared by the `did` subcommands. A sibling command does not import helpers from another sibling command's file.
- A function whose main input is a type defined in this workspace is a method or associated function of that type (`TokenCache::load`, `PersistedDIDLog::render`, `DID::registry_identifier`), not a free function taking the type as its first parameter. Logic about a domain type belongs in the crate that defines it — `DID` logic goes into swiyu-core, not the CLI.
- Do not create a function with a single caller unless it names a non-obvious concept, encodes a format other code depends on, or is tested on its own. Two-line wrappers around another call are inlined.
- A constant or format is defined once, by its owner, and reused from there (e.g. the key store hash length is owned by `keystore` — `HASH_LEN`, `is_entry_hash` — and not repeated as a literal `12` elsewhere).
- Remove parameters, variants and imports that become unused; do not keep them with a leading `_`.

**Types at the boundary.**

- Parse CLI strings into domain types (`DID`, `PathBuf`, enums such as `DIDLogSource`) at the edge, then pass the typed values inward. Do not pass a `String` that a deeper function parses again, and do not format a typed value to a string only to parse it back.
- Error variants keep the underlying error as `#[source]` / `#[from]` instead of `error.to_string()`. Because `main` prints only the top-level error, also include `{source}` in the variant's message.

**Imports and paths.**

- No path longer than `module::item` in code; this applies to `crate::` paths as much as to `std::` and external crates. It is enforced by `clippy::absolute_paths` (configured in `clippy.toml`).
- Import types and traits directly. For functions, import the module and call `module::function` (`fs::write`, `env::var`, `atomic_file::write`).
- Generic names keep their module: `io::Error`, `io::Result`, `fmt::Result`, `fmt::Formatter`. Names that clash get an alias that says which one it is (`EcdsaSigningKey`, `Ed25519SigningKey`).
- Imports used only by tests go into the `#[cfg(test)]` module.

**Naming.**

- Name values by their role in the domain, not by the operation that uses them: `expected_did`, not `did_for_verify`; `PersistedDIDLog`, not `LoadedLog`.
- In type and variant names an acronym counts as one word: `PublicKeyJwk`, `CompactJws`, `MissingScid`. The one exception is `DID`, which stays in capitals (`DID`, `DIDDoc`, `DIDLog`), as in most Rust crates for DIDs. `clippy::upper_case_acronyms` enforces this (configured in `clippy.toml`); each `DID` name carries `#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]`. Do not use that attribute for any other acronym.

**Self-review before reporting done.**

- After implementing a change, review your own diff against the rules in this file and against the existing code in the touched modules before reporting. Check specifically for: helpers that duplicate existing ones, free functions that should be methods, single-caller wrappers, stringly-typed parameters and errors, constants repeated from elsewhere, and unused parameters. Fix what you find, then report.

## Comments

Write comments only when the *why* is not obvious from the code itself. Do not restate what the code does. Do not write module-level or function-level doc comments unless the item is part of a public API intended for external consumers. The public APIs of `swiyu-core` and `swiyu-registries` are; see "Public API of the library crates".

Comments of every kind (`//`, `///`, `//!`, including a `//` comment trailing code) are wrapped so that no line, indentation included, exceeds 100 characters — the same limit rustfmt applies to code. rustfmt does not wrap comments, so wrap them by hand. Code inside a doc comment is split like ordinary code rather than broken mid-expression. The clap help texts in `main.rs` are doc comments too; clap joins consecutive lines into one paragraph, so wrapping does not change `--help`.

Doc comment conventions:

- Refer to a field name or identifier with a bare backtick identifier: `` `kid` ``, not `` `"kid"` ``.
- When a doc comment references another item (method, field, type, variant), use an intra-doc link, not plain backticks. Prefer the shortcut form `` [`name`][Type::name] `` over the full-path form `` [`Type::name`] ``: the visible text stays a bare identifier so the prose reads naturally, while the link still resolves. Reserve full-path link text for the rare case where the type qualification adds disambiguation a reader needs. After a docs change, verify the links with `RUSTDOCFLAGS="-D rustdoc::broken-intra-doc-links" cargo doc -p <crate> --no-deps --document-private-items`.
- Don't link every mention. Link the first reference in a paragraph; leave later mentions of the same item as plain backticks. State-machine vocabulary (`Pending`, `InProgress`, etc.) used as English nouns in flowing prose stays plain backticks; link only the items a reader would want to navigate to (methods, error variants, cross-module symbols).

Do not reference `specs/` files (e.g. `specs/impl-issuer.md`) in source comments. The specs are not part of the repo's public surface and the reference rots. Say what the code does; omit the pointer to where the design came from.

Test files (under `tests/` and `examples/`) may carry a module-level `//!` header that describes the test scope, setup, and what's mocked vs real — this is the file's only documentation surface for human readers orienting themselves. Keep it short and focused on context a newcomer needs (which middleware is exercised, which boundaries are mocked, what each test seeds). Do not write `///` doc comments on private test fixtures or helper fns.

## Public API of the library crates

`swiyu-core` and `swiyu-registries` are meant to be published on crates.io. Their public API follows the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/); go through their [checklist](https://rust-lang.github.io/api-guidelines/checklist.html) when you add or change a public item. Where the guidelines and this file disagree, this file wins. `DID` instead of `Did` is a decided deviation, see "Naming". Other existing deviations are decisions for the user: report them, do not change them in passing.

The documentation follows the chapter [Documentation](https://rust-lang.github.io/api-guidelines/documentation.html):

- Every public item has a doc comment: modules, types, variants, fields, functions and methods. `missing_docs` and `clippy::missing_errors_doc`, switched on in the `src/lib.rs` of each crate, enforce it. Write what a reader cannot see from the name and the type, in one line if that is enough.
- Every module and every type a user starts with has an example that shows why one would use it, or a link to one (C-EXAMPLE), usually ``See the [module][self] for an example.``
- Examples use `?`, never `unwrap` or `expect`, inside a hidden `fn main() -> Result<(), Box<dyn Error>>` (C-QUESTION-MARK). They run as tests: no `ignore`. An example that calls a registry is an `async fn` that is compiled but not called, or is marked `no_run`.
- A function that returns a `Result` has an `# Errors` section, one that can panic a `# Panics` section (C-FAILURE). Do not add `# Panics` for an `expect` that cannot fail.
- Say what the function does not check, above all that parsing does not verify a signature.
- Write for users of the crate: do not mention `swiyu-cli`, "this codebase" or how the code came about. Implementation notes are `//` comments (C-HIDDEN).
- Links are intra-doc links, as described under "Comments", not the HTML paths the guidelines show.

## Markdown

In Markdown files, do not hard-wrap prose paragraphs. Each paragraph is one long line; the editor or renderer handles soft-wrap. Tables, code blocks, and headings stay on their own lines as Markdown requires; list items each occupy one logical line (continuation text on the same line, not indented onto the next).

## Testing

- Write unit tests in a `#[cfg(test)]` module inside the same file as the code under test.
- Test behavior, not implementation details.
- Prefer straightforward assertions over elaborate test helpers unless the helpers genuinely reduce duplication.
- Use integration tests in `tests/` for end-to-end behavior across module boundaries.

## Dependencies

- Add a dependency only when it solves a real problem that is not trivially solved in a few lines.
- Prefer well-maintained crates from the ecosystem (e.g., `tokio`, `serde`, `thiserror`, `clap`, `tracing`) over rolling bespoke solutions for common problems.
- Keep `Cargo.toml` tidy: remove unused dependencies promptly.

## Formatting and Lints

- All code must pass `cargo fmt` and `cargo clippy -- -D warnings` without modification.
- After every code change, run `cargo fmt --check && cargo clippy -- -D warnings` before reporting work as done, and fix anything they flag. Never skip this, not even for small edits.
- Do not suppress clippy lints with `#[allow(...)]` without a comment explaining the reason.
- Workspace-wide lints are declared once in the root `Cargo.toml` under `[workspace.lints.clippy]`; every crate opts in with `[lints] workspace = true`. Lint settings live in `clippy.toml`. A new crate must opt in too.

## Build and Commit Workflow

- The assistant may run `cargo fmt`, `cargo clippy`, `cargo test` and `cargo doc` itself. It does not run `cargo build` or `cargo run`; it asks the user to run them and report the results (e.g. `cargo build` before live checks with `target/debug/swiyu-cli`).
- Every commit the assistant creates, including one-line `[refactoring]` commits, ends with a `Co-Authored-By:` trailer naming the assistant's current model, separated from the subject by a blank line.
- Rewriting commits that are already pushed needs the user's explicit OK and a force-push with lease.
