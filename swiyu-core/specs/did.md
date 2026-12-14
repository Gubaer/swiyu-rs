This is the specification for `did` module in this repository.

The `did` module provides the data structures for a DID according to the [did:webvh v1.0][did-webvh-v1-0] specification, the DID method used in the Swiss Trust Infrastructure. Parsing rejects any other method, including the retired `did:tdw`.

# Requirements

* The module must provide a public struct called `DID`. 
* Create an `impl` block for `DID`
* In `FromStr` and in `try_new` make sure
    * that the domain is `.`-seperated sequence of domain-segments
    * the path is a `:`-seperated list of path-segments

[did-webvh-v1-0]: https://identity.foundation/didwebvh/v1.0/