# Changelog

All notable changes to `swiyu-registries` are listed here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.1] - 2027-01-02

### Changed

- `IdentifierRegistryClient::allocate_identifier_entry` sends `Accept: application/json`, like the other methods that read JSON.
- Requires `swiyu-core` 0.9.1, which fixes a security issue in the verification of DID logs.

### Fixed

- The highest possible page number in a response no longer overflows.
- The documentation of `IdentifierRegistryClient::allocate_identifier_entry` names the error `RegistryError::ResponseTooLarge`.

## [0.7.0] - 2027-01-02

The changes are relative to 0.6.0, which was only available from the Git repository.

### Added

- `TrustRegistryApiClient` for the protected API of the Trust Registry.
- `RegistryError::InvalidBaseUrl` and `RegistryError::InvalidId`.
- `trust::StatementFilter`.
- `Debug` and `Clone` for the clients.
- The crates `reqwest` and `swiyu_core` are re-exported.
- Documentation with examples for the whole public API.

### Changed

- **Breaking:** the methods for the trust onboarding and for submissions moved from `TrustRegistryClient` to `TrustRegistryApiClient`, because they belong to another host.
- **Breaking:** `new` and `with_http` take the base URL as `&str` and return an error if it cannot be used. `with_http` now returns a `Result`.
- **Breaking:** `publish_log_entry` is now `publish_log`. It takes the complete DID log, not a single entry as documented before.
- **Breaking:** `allocate_did` is now `allocate_identifier_entry`. The fields of `Allocation` are now `id` and `identifier_registry_url`.
- **Breaking:** `fetch_statements` takes a `StatementFilter` instead of a `bool`.
- **Breaking:** `VqpsSubmissionRequest::sub` is now `subject`, and `TrustOnboardingSubmission::accepted_proof_for` is now `has_accepted_proof_for`.
- **Breaking:** `AccessToken` and `RegistryError` are at the crate root; the module `common` is private. The clients are also available at the crate root.
- **Breaking:** `RegistryError`, `SubjectStatementType` and the structs for responses are `#[non_exhaustive]`.
- **Breaking:** requires `swiyu-core` 0.9.0, whose types are part of the API.
- **Breaking:** there are no Cargo features anymore; all clients are always available.
- Clients created with `new` do not follow redirects. A redirect is a `RegistryError::HttpStatus`.
- Partner, entry and submission ids may only contain ASCII letters, digits, `-` and `_`. Others could have changed the endpoint.
- `RegistryError::is_retryable` returns `false` for a request that cannot be built or is redirected in circles.
- The message of `RegistryError::Transport` names the root cause. The message of `RegistryError::HttpStatus` contains at most 200 characters of the response body, with control characters escaped.

### Fixed

- The body in a `RegistryError::HttpStatus` with status 422 is limited to 8 KiB, like that of other statuses.

### Removed

- **Breaking:** the module `status` with the `StatusRegistryClient`.
- **Breaking:** `common::read_text`.

[0.7.1]: https://github.com/Gubaer/swiyu-rs/tree/swiyu-registries-v0.7.1/swiyu-registries
[0.7.0]: https://github.com/Gubaer/swiyu-rs/tree/swiyu-registries-v0.7.0/swiyu-registries
