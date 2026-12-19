This is the specification for `did` module in this repository.

The `did` module provides the data structures for a DID according to the [did:webvh v1.0][did-webvh-v1-0] specification, the DID method used in the Swiss Trust Infrastructure. Parsing rejects any other method, including the retired `did:tdw`.

# Requirements

* The module must provide a public struct called `DID`. 
* Create an `impl` block for `DID`
* In `FromStr` and in `try_new` make sure
    * the domain is a fully qualified domain name in its ASCII form: at least two `.`-separated labels of letters, digits and inner hyphens, each at most 63 characters, together at most 253. The last label starts with a letter, which rules out IP addresses. `%3A` (or `%3a`) and a port from 1 to 65535 may follow.
    * the path is a `:`-separated list of segments of letters, digits, `.`, `-`, `_` and percent-encoded UTF-8. A segment, percent-decoded once, must not be empty, `.` or `..`, must not contain `/`, `\` or NUL, and must not begin or end with whitespace.
* `DID::log_url` percent-decodes each path segment once and encodes it again with uppercase hex digits, leaving unreserved characters as they are.

# Differences from the specification

* International domain names are accepted only in their ASCII form (`xn--…`). The specification also allows percent-encoded Unicode labels, which would need IDNA processing. Any other percent-encoding in the domain name is rejected too.
* The SCID is not checked when a DID is parsed. `DIDLog::verify` derives it from the log and compares the two.

[did-webvh-v1-0]: https://identity.foundation/didwebvh/v1.0/