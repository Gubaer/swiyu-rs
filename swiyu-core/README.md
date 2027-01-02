# swiyu-core

Building blocks for [SWIYU](https://www.eid.admin.ch/), the trust infrastructure of the Swiss e-ID:

- **DIDs and DID logs:** parse, verify, create, update and deactivate `did:webvh` 1.0 DIDs in the Swiss profile, including key pre-rotation.
- **DID documents:** read the public keys of a DID and what each of them may be used for.
- **Trust statements:** parse and verify the statements and trust lists of the Trust Protocol 2.0.
- **Status lists:** verify status list tokens and look up whether a credential or statement has been revoked or suspended.
- **JSON Web Signatures:** sign and verify with ES256 and EdDSA.

The crate does no I/O. You fetch logs, statements and status lists, store keys and publish results yourself.

This is an independent open source project. It is not an official product of the Swiss Confederation and is not endorsed by it.

## Example

Verify the log of a DID and list the keys that may sign credentials:

```rust
use std::error::Error;

use swiyu_core::diddoc::VerificationRelationship;
use swiyu_core::{DID, DIDLog};

/// `text` is the content of the `did.jsonl` file served at `did.log_url()`.
fn print_signing_keys(did: &DID, text: &str) -> Result<(), Box<dyn Error>> {
    let log = text.parse::<DIDLog>()?.verify(did)?;
    // An error if the DID is deactivated, because its keys must no longer be trusted.
    let document = log.did_doc()?;
    for method in document.methods_for(VerificationRelationship::AssertionMethod) {
        println!("{}", method.id());
    }
    Ok(())
}
```

The [documentation](https://docs.rs/swiyu-core) has more examples: creating a DID and replacing its keys, verifying a trust statement, and looking up the status of a credential.

## Parsing is not verification

Parsing a log, a statement or a status list checks its form only. Before you trust the content, verify it with `DIDLog::verify`, `VerifiedStatusList::from_jwt`, `TrustStatement::verify` or `TrustList::verify`. Each returns a type of its own, such as `VerifiedTrustStatement`, so that the compiler tells verified from unverified content.

## Status

The current version targets the Beta Sandbox of the SWIYU infrastructure (`*.swiyu-int.admin.ch`). It follows the formats and rules in use there: `did:webvh` 1.0 in the Swiss profile and the Trust Protocol 2.0. At the time of publication there is no production infrastructure yet. When it becomes available, it may use other versions of these formats and rules.

The API is not stable yet: before 1.0, a new minor version can contain breaking changes. The [changelog](https://github.com/Gubaer/swiyu-rs/blob/master/swiyu-core/CHANGELOG.md) lists them.

The crate has not been audited by an independent party.

## Minimum supported Rust version

Rust 1.89. Raising it is not considered a breaking change, but comes with a new minor version.

## License

Licensed under the [MIT License](https://github.com/Gubaer/swiyu-rs/blob/master/swiyu-core/LICENSE).
