# swiyu-registries

Async HTTP clients for the registries of [SWIYU](https://www.eid.admin.ch/), the trust infrastructure of the Swiss e-ID:

- **Identifier Registry** (`IdentifierRegistryClient`): create and list the identifier entries of a business partner, publish DID logs and fetch them.
- **Trust Registry, public part** (`TrustRegistryClient`): fetch trust statements and trust lists of the Trust Protocol 2.0.
- **Trust Registry, protected API** (`TrustRegistryApiClient`): submit the proofs of possession for the trust onboarding, and publish verification query public statements.

The data types and everything that needs cryptography are in the crate [`swiyu-core`](https://crates.io/crates/swiyu-core).

This is an independent open source project. It is not an official product of the Swiss Confederation and is not endorsed by it.

## Example

Fetch the log of a DID and verify it:

```rust
use std::error::Error;

use swiyu_registries::IdentifierRegistryClient;
use swiyu_registries::swiyu_core::{DID, DIDLog, VerifiedDIDLog};

async fn resolve(did: &DID) -> Result<VerifiedDIDLog, Box<dyn Error>> {
    let client = IdentifierRegistryClient::new(
        "https://identifier-reg-api.trust-infra.swiyu-int.admin.ch",
    )?;
    let log: DIDLog = client.fetch_log(did).await?.parse()?;
    Ok(log.verify(did)?)
}
```

The [documentation](https://docs.rs/swiyu-registries) has more examples: publishing a DID log, verifying trust statements, publishing a verification query public statement, and the trust onboarding.

## What the caller has to do

- **Verify what was fetched.** DID logs, statements and trust lists are returned as the registry sent them. Verify them with `swiyu-core` before you trust the content.
- **Get the access tokens.** The protected APIs need an OAuth2 access token, which you pass with each call. The crate neither requests nor refreshes tokens.
- **Retry.** The clients do not retry. `RegistryError::is_retryable` tells temporary failures from permanent ones, and the documentation of each method says whether it is idempotent.

By default, the clients only use HTTPS, do not follow redirects, and time out after 30 seconds. They need a [Tokio](https://tokio.rs) runtime.

## Status

The current version targets the Beta Sandbox of the SWIYU infrastructure (`*.swiyu-int.admin.ch`). When a production infrastructure becomes available, it may use other versions of the APIs.

The API is not stable yet: before 1.0, a new minor version can contain breaking changes. The [changelog](https://github.com/Gubaer/swiyu-rs/blob/master/swiyu-registries/CHANGELOG.md) lists them.

The crate has not been audited by an independent party.

## Minimum supported Rust version

Rust 1.89. Raising it is not considered a breaking change, but comes with a new minor version.

## License

Licensed under the [MIT License](https://github.com/Gubaer/swiyu-rs/blob/master/swiyu-registries/LICENSE).
