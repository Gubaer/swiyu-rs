# swiyu-rs

Rust tooling and libraries for [SWIYU](https://www.eid.admin.ch/) — the Swiss eID
infrastructure built on `did:webvh` decentralized identifiers.

## Workspace crates

- **[`swiyu-cli`](./swiyu-cli/README.md)** — command-line tool to create,
  update, deactivate, and inspect DIDs against the SWIYU Identifier Registry.
  Manages a local key store with the generated DIDs and their key pairs.

- **`swiyu-core`** — library with the underlying primitives: DID parsing,
  DID-log entries, SCID + entryHash derivation, JsonWebKey types, and
  Data Integrity Proof signing.

- **[`swiyu-registries`](./swiyu-registries/README.md)** — clients and types for
  the SWIYU Identifier and Trust registries.

## Status

Work in progress. APIs are not yet stable.

### Supported DID method

swiyu-rs supports `did:webvh` 1.0 in the Swiss profile, the method the SWIYU Sandbox (`*.swiyu-int.admin.ch`) uses. swiyu-cli's genesis entries are checked against a log that DID Toolbox 2.3.0 generated and the Sandbox accepted (`swiyu-core/tests/fixtures/valid_webvh_log.jsonl`): same SCID, same entry hash, same entry body. DIDs created, rotated and onboarded with swiyu-cli have been accepted by the Sandbox.

The former `did:tdw` 0.3 method is not supported: the SWIYU trust infrastructure no longer accepts it.

## See also

- **[swiyu-issuer](https://github.com/Gubaer/swiyu-issuer)** — credential issuer
  service for SWIYU (OAuth2 token lifecycle, credential issuance, status list
  management) plus its web frontend. It consumes `swiyu-core` and
  `swiyu-registries` from this workspace and lives in its own repository.

## Contributing

Issues and pull requests welcome.

## License

Licensed under the [MIT License](./LICENSE).

## Acknowledgments

[didtoolbox-java][swiyu-did-toolbox] is the reference implementation of the
SWIYU DID Toolbox and informed the design of this project; protocol behavior
was cross-checked against it during development.

[swiyu-did-toolbox]: https://github.com/swiyu-admin-ch/didtoolbox-java
