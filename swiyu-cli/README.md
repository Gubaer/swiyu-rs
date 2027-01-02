# swiyu-cli

A command-line tool for [SWIYU][swiyu] — the Swiss eID
infrastructure — to create, update, deactivate, and inspect DIDs against the
SWIYU Identifier Registry. Manages a local key store with the generated DIDs
and their key pairs.

Part of the [`swiyu-rs`](../README.md) workspace.

## Learn by example

If you like specific real-world examples, walk through the
[sample use case](./doc/sample-use-case.md): a small Swiss consulting
company onboards as a SWIYU issuer, registers a DID against the Identifier Registry,
gets a Trust Statement issued for it, rotates its keys, and finally deactivates it.
Every command is shown together with its real output, so you can follow along verbatim
against the SWIYU integration environment or adapt the steps to your own organisation.

## Status

Work in progress. `swiyu-cli` is usable end-to-end against the SWIYU Sandbox (Public Beta); APIs are not yet stable.

### Supported DID method

swiyu-cli supports `did:webvh` 1.0 in the Swiss profile, the method the SWIYU Sandbox (`*.swiyu-int.admin.ch`) uses. Its genesis entries are checked against a log that DID Toolbox 2.3.0 generated and the Sandbox accepted (`swiyu-core/tests/fixtures/valid_webvh_log.jsonl`): same SCID, same entry hash, same entry body. DIDs created, rotated and onboarded with swiyu-cli have been accepted by the Sandbox. `did:tdw` 0.3 is not supported anymore.

## Quick start

### Build from source

```sh
# clone the repo
git clone <repo-url>
cd swiyu-rs

# build swiyu-cli
cargo build --release

# put swiyu-cli on PATH for the rest of this shell
export PATH="$(pwd)/target/release:$PATH"

# run swiyu-cli
swiyu-cli --help
```

### Or use the Docker image

`swiyu-cli` is also published as a container image targeting the SWIYU
Beta infrastructure:

```sh
docker pull ghcr.io/gubaer/swiyu-cli:swiyu-beta
```

Available tags:

- `swiyu-beta` — floating tag, follows the latest published build.
- `<version>-swiyu-beta` (e.g. `0.1.4-swiyu-beta`) — pinned to a specific release.

The image bakes in the SWIYU Beta registry URLs, so users only need to supply
`SWIYU_PARTNER_ID`, `SWIYU_TOKEN_URL` and the API credentials named as in the
SWIYU onboarding cookbook (`SWIYU_CUSTOMER_KEY`, `SWIYU_CUSTOMER_SECRET`,
`SWIYU_BOOTSTRAP_REFRESH_TOKEN`, or the API-specific
`SWIYU_IDENTIFIER_REGISTRY_*` set; see [`.env.example`](./.env.example)). The
key store and the token cache persist in the named Docker volume
`swiyu-cli-keys`; reset both with `docker volume rm swiyu-cli-keys`.

Drop this shell function into `~/.bashrc` / `~/.zshrc` so the rest of the
examples below work the same as a native install:

```sh
swiyu-cli() {
    docker run --rm -it \
        -v swiyu-cli-keys:/data \
        -e SWIYU_PARTNER_ID \
        -e SWIYU_TOKEN_URL \
        -e SWIYU_CUSTOMER_KEY -e SWIYU_CUSTOMER_SECRET -e SWIYU_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_ACCESS_TOKEN \
        -e SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_KEY -e SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_SECRET \
        -e SWIYU_IDENTIFIER_REGISTRY_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_IDENTIFIER_REGISTRY_ACCESS_TOKEN \
        -e SWIYU_TRUST_REGISTRY_CUSTOMER_KEY -e SWIYU_TRUST_REGISTRY_CUSTOMER_SECRET \
        -e SWIYU_TRUST_REGISTRY_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_TRUST_REGISTRY_ACCESS_TOKEN \
        -e SWIYU_IDENTIFIER_REGISTRY_URL \
        -e SWIYU_TRUST_REGISTRY_URL \
        -e SWIYU_TRUST_ISSUER_DID \
        -e SWIYU_TRANSPARENCY_ISSUER_DID \
        ghcr.io/gubaer/swiyu-cli:swiyu-beta "$@"
}
```

PowerShell equivalent for `$PROFILE`:

```powershell
function swiyu-cli {
    docker run --rm -it `
        -v swiyu-cli-keys:/data `
        -e SWIYU_PARTNER_ID `
        -e SWIYU_TOKEN_URL `
        -e SWIYU_CUSTOMER_KEY -e SWIYU_CUSTOMER_SECRET -e SWIYU_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_ACCESS_TOKEN `
        -e SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_KEY -e SWIYU_IDENTIFIER_REGISTRY_CUSTOMER_SECRET `
        -e SWIYU_IDENTIFIER_REGISTRY_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_IDENTIFIER_REGISTRY_ACCESS_TOKEN `
        -e SWIYU_TRUST_REGISTRY_CUSTOMER_KEY -e SWIYU_TRUST_REGISTRY_CUSTOMER_SECRET `
        -e SWIYU_TRUST_REGISTRY_BOOTSTRAP_REFRESH_TOKEN -e SWIYU_TRUST_REGISTRY_ACCESS_TOKEN `
        -e SWIYU_IDENTIFIER_REGISTRY_URL `
        -e SWIYU_TRUST_REGISTRY_URL `
        -e SWIYU_TRUST_ISSUER_DID `
        -e SWIYU_TRANSPARENCY_ISSUER_DID `
        ghcr.io/gubaer/swiyu-cli:swiyu-beta @args
}
```

`-it` keeps interactive use feeling native but trips up scripted/CI contexts —
drop the `-t` (or call `docker run` directly) when there's no terminal attached.

### Configure credentials

Set the SWIYU credentials (or load them via [direnv][direnv] from
a local `.env`). See [`.env.example`](./.env.example) for a template `.env` file.

### Using `swiyu-cli`

Create a DID, rotate a key, deactivate:

```sh
# Use the oldest NOT_INITIALIZED identifier entry (DID space), sign the genesis log entry,
# publish to the registry.
# Add --allocate to create a new identifier entry instead (counts against the DID quota).
swiyu-cli did create

# Append a new entry that rotates the authentication key; publish.
swiyu-cli did rotate --did did:webvh:Qmb7D2murY... --role authentication

# Append a final entry marking the DID as deactivated; publish.
swiyu-cli did deactivate --did did:webvh:Qmb7D2murY...
```

With key pre-rotation, someone who steals the current authorized key cannot take over the DID. Each entry publishes the hash of the next key, which you keep apart from the key store. If you lose it, the DID can neither be changed nor deactivated, so keep a backup.

```sh
swiyu-cli did create --next-key-out /media/usb/next-1.pem

# The prepared key signs the new entry, which publishes the hash of the key after it.
swiyu-cli did rotate --did did:webvh:Qmb7D2murY... --role assertion \
    --authorized-key /media/usb/next-1.pem --next-key-out /media/usb/next-2.pem

swiyu-cli did deactivate --did did:webvh:Qmb7D2murY... --authorized-key /media/usb/next-2.pem
```

Inspect a DID's log:

```sh
# Local file or fetched over HTTPS via --did <did-or-keystore-hash>.
swiyu-cli didlog list --did did:webvh:Qmb7D2murY...
# or:
swiyu-cli didlog show --did did:webvh:Qmb7D2murY... --pretty
swiyu-cli didlog entry --did did:webvh:Qmb7D2murY... --at latest
```

Manage the local key store:

```sh
swiyu-cli key list
swiyu-cli key versions --did did:webvh:Qmb7D2murY...
swiyu-cli key show --did did:webvh:Qmb7D2murY...
swiyu-cli key export --did did:webvh:Qmb7D2murY... --role authorized --out key.pem
```

> [!CAUTION]
> The `swiyu-cli` keystore writes private keys to disk **unencrypted** (PEM files
> in the keystore directory). This is fine for development against the SWIYU
> integration environment, but **do not use `swiyu-cli` for production keys**.

Produce a Proof of Possession (PoP) — a JWT signed with one of a DID's keys.
Useful for registry onboarding handshakes and low-level testing:

```sh
# Sign with the assertion key; auto-generate a nonce (printed to stderr).
swiyu-cli pop create --did did:webvh:Qmb7D2murY... > pop.jwt

# Sign with the authorized key, embed a verifier-supplied challenge, write to a file.
swiyu-cli pop create --did did:webvh:Qmb7D2murY... \
    --role authorized --nonce "<challenge>" --out pop.jwt
```

Verify a PoP — checks signature, issuer, freshness, and the nonce if one is
given. Without `--nonce`, a replayed PoP is not detected. A PoP signed with the
authorized key needs `--did` or `--input`, because only the DID log
(`parameters.updateKeys`) proves that the key belongs to the DID:

```sh
# Verify a PoP from a string, with the keys of a DID in the local key store.
swiyu-cli pop verify --jwt "$(cat pop.jwt)"

# Verify against a fresh registry fetch, with an expected nonce.
swiyu-cli pop verify --jwt-file pop.jwt --did did:webvh:Qmb7D2murY... --nonce "<challenge>"
```

Look up what the SWIYU trust registry says about a DID (Trust Protocol 2.0). Display only; signatures and revocation are not checked. Exit codes are `0` (statements found), `1` (none found), `2` (operational error). Four types of statements are shown:

- identity trust statements: who is behind the DID (name, state-actor flag, registry IDs such as the Swiss UID),
- verification query public statements (vqPS): what a verifier asks holders for, and why (purpose, OpenID4VP scope, requested credentials and claims),
- protected verification authorizations (pvaTS): which protected fields a verifier may request,
- protected issuance authorizations (piaTS): which protected credential types an issuer may issue.

```sh
# With SWIYU_TRUST_REGISTRY_URL set in .env.
swiyu-cli trust lookup --did did:webvh:QmdPxn...

# Or via the flag.
swiyu-cli trust lookup --did did:webvh:QmdPxn... \
    --trust-registry-url https://trust-reg.trust-infra.swiyu-int.admin.ch

# Only the vqPS with one scope, or the JWTs as received (a JSON object with an array per type).
swiyu-cli trust lookup --did did:webvh:QmdPxn... --type verification-query --scope com.example.age_check
swiyu-cli trust lookup --did did:webvh:QmdPxn... --raw | jq '.identity'
```

Verify that a DID is currently vouched-for by SWIYU — checks per statement that
it comes from the expected trust statement issuer, is about this DID, carries a
valid ES256 signature, is fresh (`nbf`/`exp`), and is not revoked according to
the issuer-signed status list. Also checks that the DID is active and not on the
non-compliance list. Reports a per-statement breakdown plus an overall verdict.
Exit codes are `0` (trusted), `1` (untrusted — the DID is not active or is on the
non-compliance list, or no identity trust statement passes all checks), `2`
(operational error, e.g. the non-compliance list is not available):

```sh
# With SWIYU_TRUST_REGISTRY_URL, SWIYU_TRUST_ISSUER_DID and SWIYU_TRANSPARENCY_ISSUER_DID set
# in .env.
swiyu-cli trust verify --did did:webvh:QmdPxn...

# Or with the flags.
swiyu-cli trust verify --did did:webvh:QmdPxn... \
    --trust-registry-url https://trust-reg.trust-infra.swiyu-int.admin.ch \
    --trust-issuer did:webvh:QmdVPc...:4c131dc4-... \
    --transparency-issuer did:webvh:QmNTHu...:5e5de412-...

# A single statement, e.g. a vqPS taken from a presentation request.
swiyu-cli trust verify --jwt-file vqps.jwt --did did:webvh:QmdPxn...
```

Of the statements, only the identity trust statements count for the verdict. The others are verified and reported too, but they say what an entity asks for or may do, not who it is. A summary shows which trust markers of the Trust Protocol the DID is equipped for.

Show the two trust lists, verified. Each covers the whole ecosystem, not one DID, and has its own command: `trust non-compliance` shows the actors known to break the rules, `trust protected-issuance` the protected credential types, which only an authorized issuer may issue. The entries are listed after the verdict on the list; if the list fails a check, their heading says that they come from a list that is not valid. To check a DID against the non-compliance list, or to see its authorizations, use `trust verify`. Exit codes are `0` (list valid), `1` (the list fails a check), `2` (operational error):

```sh
# With SWIYU_TRUST_REGISTRY_URL and SWIYU_TRUST_ISSUER_DID set in .env.
swiyu-cli trust non-compliance
swiyu-cli trust protected-issuance

# The decoded header and payload of the JWT and its signature as JSON, not verified.
swiyu-cli trust non-compliance --json | jq '.payload.non_compliant_actors'

# The signed JWT as received, not verified; save it and verify it later.
swiyu-cli trust non-compliance --jwt > list.jwt
swiyu-cli trust verify --jwt-file list.jwt
```

`--json` is for reading the content or processing it with `jq`. The signature cannot be verified from this output, because it covers the encoded header and payload exactly as received; use `--jwt` to store, pass on or verify the list. `--jwt` takes no value here: it selects the output, unlike `trust verify --jwt <JWT>`, which takes a JWT as input. The two flags exclude each other, and neither needs a trust issuer.

Run the API part of the SWIYU trust onboarding, after selecting the DIDs in the
SWIYU Service Portal. swiyu-cli fetches a challenge per DID, signs a proof of
possession with each DID's assertion key, and submits them all in one request.
The application itself is then submitted in the portal:

```sh
# With SWIYU_TRUST_REGISTRY_API_URL and the trust registry credentials set in .env.
swiyu-cli trust onboard --dry-run   # fetch challenges and create the proofs only
swiyu-cli trust onboard
```

Publish a verification query public statement (vqPS), which tells holders what a verifier asks for, and why. The verifier DID must have passed the trust onboarding. The content is a JSON file:

```json
{
  "sub": "did:webvh:QmdPxn...",
  "purpose_name": { "default": "Age check", "de-CH": "Alterskontrolle" },
  "purpose_description": { "default": "We check that you are over 18 before selling alcohol." },
  "scope": "ch.example.shop.age_over_18.v1",
  "query": {
    "credentials": [
      {
        "id": "eid",
        "format": "dc+sd-jwt",
        "meta": { "vct_values": ["urn:vct:ch.admin.bcs.betaid"] },
        "claims": [{ "path": ["age_over_18"] }]
      }
    ]
  }
}
```

```sh
# With SWIYU_TRUST_REGISTRY_API_URL and the trust registry credentials set in .env.
swiyu-cli trust vqps submit --input age-check.json --dry-run   # check the file only
swiyu-cli trust vqps submit --input age-check.json --out vqps.jwt

# Or in two steps, without waiting for the publication.
swiyu-cli trust vqps submit --input age-check.json --no-wait
swiyu-cli trust vqps status --id f8a8ced4-... --wait --out vqps.jwt

swiyu-cli trust vqps submissions
```

A published vqPS is public and cannot be revoked; it only expires.

## Smoke test

[`smoke-test.py`](./smoke-test.py) runs the real program against the SWIYU Sandbox, whereas the unit tests use simulated registries. It prints one line per check and exits with `0` if no check failed, otherwise with `1`. It needs Python 3.11 or newer and no other packages; [uv][uv-installation] provides a suitable Python if there is none.

Without options, it runs the commands that only read public data. They need no login and no configuration:

```sh
cargo build -p swiyu-cli

# with uv
uv run swiyu-cli/smoke-test.py

# or without uv
python3 swiyu-cli/smoke-test.py
```

With `--lifecycle`, it also logs in, creates a DID, rotates its keys and deactivates it. This needs `SWIYU_PARTNER_ID` and the API credentials (see [Configuration](#configuration)):

```sh
# with uv, which loads the .env file
uv run --env-file swiyu-cli/.env swiyu-cli/smoke-test.py --lifecycle

# or without uv: the script does not read .env files itself
set -a; source swiyu-cli/.env; set +a
python3 swiyu-cli/smoke-test.py --lifecycle
```

> [!CAUTION]
> Every run with `--lifecycle` uses up one DID space of the business partner for good.

The smoke test uses a temporary key store, so yours stays untouched, but your normal token cache. If it is interrupted or a check fails, it still tries to deactivate the DID. If that fails, it keeps the temporary key store and prints the commands to deactivate the DID by hand.

`--swiyu-cli PATH` tests another program than the one in `target/debug`. `--help` lists all options.

## Configuration

See [`.env.example`](./.env.example).

## Contributing

Issues and pull requests welcome.

## License

Licensed under the [MIT License](../LICENSE).

## Acknowledgments

[didtoolbox-java][swiyu-did-toolbox] is the reference implementation of the
SWIYU DID Toolbox and informed the design of this project; protocol behavior
was cross-checked against it during development.

[swiyu-did-toolbox]: https://github.com/swiyu-admin-ch/didtoolbox-java
[swiyu]: https://www.eid.admin.ch/
[direnv]: https://direnv.net/
[uv-installation]: https://docs.astral.sh/uv/getting-started/installation/
