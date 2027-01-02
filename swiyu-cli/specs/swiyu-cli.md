# swiyu-cli

`swiyu-cli` is a command-line tool for managing `did:webvh` identities. It handles
key generation, DID creation and updates, and key store access.

# Configuration

## Global flags

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--keystore <path>` | `SWIYU_CLI_KEYSTORE` | `~/.swiyu-cli/keys` | Key store root directory |
| `--verbose` | — | off | Enable DEBUG-level log output to stderr |
| `--version` | — | — | Print `swiyu-cli <version>` and exit |

Priority for `--keystore`: flag > `SWIYU_CLI_KEYSTORE` env var > default.

Example:

```
swiyu-cli --keystore /path/to/keys --verbose key list
```

## SWIYU API credentials

Commands that call a protected SWIYU API (today: `did create`, `did rotate` and `did deactivate`, which call the identifier registry) need an access token. The credential variables follow the naming of the SWIYU onboarding cookbook. They are accepted as env vars only, to keep the secrets out of shell history and process listings.

| Env var | Description |
|---|---|
| `SWIYU_TOKEN_URL` | OAuth2 token endpoint (https), shared by all APIs |
| `SWIYU_<API>_REGISTRY_CUSTOMER_KEY` | OAuth2 client id of the application subscribed to the API |
| `SWIYU_<API>_REGISTRY_CUSTOMER_SECRET` | OAuth2 client secret |
| `SWIYU_<API>_REGISTRY_BOOTSTRAP_REFRESH_TOKEN` | Refresh token from the API Self-Service portal; seeds the token cache |
| `SWIYU_<API>_REGISTRY_ACCESS_TOKEN` | Optional access token, used as is while valid |
| `SWIYU_CUSTOMER_KEY`, `SWIYU_CUSTOMER_SECRET`, `SWIYU_BOOTSTRAP_REFRESH_TOKEN`, `SWIYU_ACCESS_TOKEN` | Generic set, the fallback for every API without its own set |
| `SWIYU_CLI_TOKEN_CACHE` | Token cache location (default `~/.swiyu-cli/tokens.json`) |

`<API>` is `IDENTIFIER`, `TRUST` or `STATUS`. The `did` commands use `IDENTIFIER`, `trust onboard` and `trust vqps` use `TRUST`. The status names are reserved until a command calls an authenticated endpoint on that registry.

Resolution, per API:

1. An access token in `SWIYU_<API>_REGISTRY_ACCESS_TOKEN`, else `SWIYU_ACCESS_TOKEN`, is used as is unless it is a JWT whose `exp` is less than 60 seconds away. The signature is not checked; the registry does that. An expired access token falls through to step 2 with a note on stderr, or fails with an error if no credential set is configured.
2. The API-specific credential set, else the generic set. A set is all or nothing: if any of its three variables is set, all three must be, and an incomplete API-specific set is an error rather than a reason to fall back to the generic set.
3. With a credential set, swiyu-cli runs the OAuth2 `refresh_token` grant at `SWIYU_TOKEN_URL`. The SWIYU gateway forbids `client_credentials`, so this is the only way to obtain an access token.

Token cache: the SWIYU realm rotates the refresh token on every grant and accepts the previous one only for a short grace window. swiyu-cli therefore keeps, per customer key, the rotated refresh token and the current access token with its expiry in the token cache (JSON, written atomically, mode 0600). A cached access token is reused until less than 60 seconds remain, so swiyu-cli refreshes about once per access-token lifetime (25 h) rather than on every call. Each cache entry records the SHA-256 of the bootstrap refresh token it descends from; when the bootstrap token in the environment changes, the entry is discarded and the new bootstrap token is used. If the grant rejects a cached refresh token, the error asks for a new bootstrap refresh token from the portal. If the cache cannot be written, the command continues with the fresh access token and prints a warning, since the rotated refresh token is lost.

# Subcommands

## `swiyu-cli key`

Read-only access to the key store. Keys are never inserted directly through the CLI — they
are created as a side effect of DID operations such as `swiyu-cli did create` and `swiyu-cli did rotate`.

### `swiyu-cli key list`

Lists all entries in the key store, one per line, sorted by hash:

```
3f7a2c91b04e  did:webvh:abc123:example.com
9b1d4e72f3a1  did:webvh:def456:other.example.com
```

Two-column output (hash, DID separated by two spaces) for easy `grep`/`awk` use.

### `swiyu-cli key versions --did <did-or-hash>`

Lists all key-pair sets ("versions") stored for a single DID, one per line, sorted by
version number ascending:

```
1  initial
2  authorized authentication assertion
3  authorized
```

Each line is `<version>  <change-tag>` separated by two spaces. The change tag is either:

- `initial` — for version 1, which has no predecessor to compare against.
- a space-separated list of role names (`authorized`, `authentication`, `assertion`) whose
  public key differs from the immediately previous version. Roles whose key was kept are
  omitted. The order is fixed: authorized, authentication, assertion (so output is stable
  and greppable).

Two-column output mirrors `key list`. `--did` accepts either the full DID string or
its 12-character BLAKE3 hash, following the same resolution rule as `key show` and
`key export`.

This command is purely a key-store view — it does not consult the DID log. The version
numbers are the same ones used by `key show --version <n>` and
`key export --version <n>`.

### `swiyu-cli key show --did <did-or-hash> [--role authorized|authentication|assertion] [--version <n>]`

Displays public key(s) to stdout in PEM format.

- `--did <did-or-hash>` is required: accepts either the full DID string or its 12-character
  BLAKE3 hash.
- Without `--role`: displays all three public keys for the entry, each preceded by a comment
  line identifying the role (e.g. `# authorized`).
- With `--role`: displays only the public key for that role.
- `--version <n>`: selects a specific snapshot; defaults to the latest.

Private keys are never shown on stdout — use `key export` for those.

### `swiyu-cli key export --did <did-or-hash> --role authorized|authentication|assertion --out <file> [--force] [--private] [--version <n>]`

Writes a single key to `--out` in PEM format.

- `--did <did-or-hash>` is required: accepts either the full DID string or its 12-character
  BLAKE3 hash.
- `--role` is required — one key is exported at a time.
- Without `--private`: exports the public key.
- `--private`: exports the private key. The explicit flag makes the intent clear and auditable
  in shell history.
- `--version <n>`: selects a specific snapshot; defaults to the latest.
- `--out <file>`: path to write the PEM file; required. If the file exists, the command fails
  unless `--force` is given.
- `--force`: allows `--out` to overwrite an existing file.

## `swiyu-cli didlog`

Read-only access to a DID's log file. Three subcommands: `list`, `show`, `entry`. Like
`swiyu-cli key`, these commands never mutate the log — log entries are written by
`swiyu-cli did create` and (in future) `swiyu-cli did rotate`.

### Source selectors

Each `didlog` subcommand reads the log from one of two sources:

| Flag | Value | Behavior |
|---|---|---|
| `--did <did-or-hash>` | full DID string **or** 12-character BLAKE3 hash | Resolves to a DID, derives the HTTPS URL where the log is served, performs an HTTPS `GET`. |
| `--input <path>` | local file path | Reads the JSONL log from disk. |

`--did` and `--input` are mutually exclusive. When neither is given, `--input ./did.jsonl` is
used (matches the default `--out` of `swiyu-cli did create`).

The `<did-or-hash>` value follows the same resolution rule as `key show` and
`key export`: a 12-character all-hex string is looked up in the key store and the DID is
read from that entry's `did.txt`; anything else is parsed as a DID string directly. The HTTPS
URL is derived from the DID's domain and optional path segments —
`https://<domain>/<path>/did.jsonl`, or `https://<domain>/.well-known/did.jsonl` when no path
is present. Percent-encoded `%3A` in the domain segment decodes to `:` so ports are handled
correctly.

### `swiyu-cli didlog list [--did <did-or-hash> | --input <path>]`

Lists every entry in the log, one row per entry, in sequence order. Output starts with a small
header identifying the DID, followed by a blank line and the entry rows:

```
DID:            did:webvh:QmXyZ…:example.com:dids:issuer
Keystore hash:  9a4964f818df

VERSION-ID                                   VERSION-TIME          DEACTIVATED
1-QmXyZ…                                     2026-04-27T08:11:42Z  no
2-QmAbC…                                     2026-04-27T09:02:11Z  no
3-QmDeF…                                     2026-04-30T14:55:00Z  yes
```

Header lines:
- `DID` — the DID this log belongs to. Taken from the `id` field of the latest entry's DID
  document.
- `Keystore hash` — the 12-character BLAKE3 hash of the local keystore entry for this DID, if
  one exists. The lookup is attempted for every source (`--did <did>`, `--did <hash>`,
  `--input <path>`, default). If no keystore entry exists, the line reads
  `Keystore hash:  (not in keystore)`.

Columns:
- `VERSION-ID` — the full `versionId` of the entry.
- `VERSION-TIME` — the `versionTime` of the entry.
- `DEACTIVATED` — `yes` if the entry's `parameters.deactivated` is `true`, `no` otherwise.
  Only the deactivation entry itself carries `deactivated: true`; earlier entries omit the
  field and read as `no`. Deactivation is one-way, so at most one row can
  read `yes` and it is always the last entry.

### `swiyu-cli didlog show [--did <did-or-hash> | --input <path>] [--out <file>] [--force] [--raw | --pretty]`

Outputs the full DID log.

- Default (stdout): pretty-printed JSON, blank line between entries, each preceded by a
  comment line `# entry <seq> — <versionId>`.
- `--out <file>`: writes to a file. The default file format is **raw JSONL** — byte-equivalent
  to the source — so signatures and hashes still verify against the saved copy. If the file
  already exists the command refuses to overwrite it; pass `--force` to overwrite.
- `--raw`: forces raw JSONL output, even on stdout (suitable for piping into `jq`).
- `--pretty`: forces pretty-printed JSON, even when writing to a file.
- `--force`: needs `--out`; allows an existing file to be overwritten.

`--raw` and `--pretty` are mutually exclusive.

### `swiyu-cli didlog entry [--did <did-or-hash> | --input <path>] [--at <selector>] [--out <file>] [--force] [--raw | --pretty]`

Outputs a single entry from the DID log. `--at <selector>` selects the entry:

| Selector | Meaning |
|----------|---------|
| `latest` | The last entry in the log. This is the default when `--at` is omitted. |
| `<n>`    | The entry at 1-based numeric index `<n>` (matches the sequence-number prefix of `versionId`). |

Output rules are identical to `didlog show`: pretty-printed JSON to stdout by default, raw JSONL
to file by default. `--raw` / `--pretty` override. `--out <file>` refuses to overwrite an
existing file unless `--force` is given.

### HTTPS fetch behavior (when `--did` is used)

- Any non-2xx response status is a hard error; the status and a snippet of the response body
  are included in the error message on stderr.
- No specific `Content-Type` is required — the body is parsed line-by-line as JSONL.
- A 1 MiB cap on response size guards against runaway responses. This is generous
  compared to realistic data (DID logs in the hundreds of KB; trust statements and
  status lists in the tens of KB) and applies to every HTTPS fetch swiyu-cli performs
  (DID log, trust registry, status list). The cap is fixed — there is no override.
- The fetch is synchronous (`reqwest` blocking client), consistent with the registry calls
  made by `swiyu-cli did create`. No async runtime is introduced.

## `swiyu-cli did`

The `did` subcommands manage the lifecycle of a DID: creation, key rotation, and
deactivation. They are the only `swiyu-cli` commands that mutate the DID log and (by
default) the SWIYU identifier registry.

| Subcommand | Purpose |
|---|---|
| `create` | Create a new DID in an identifier entry and publish its initial log entry. |
| `rotate` | Append an entry rotating one or more keys. |
| `deactivate` | Append a final entry marking the DID terminated. |
| `spaces` | List the business partner's identifier entries (DID spaces) and the DIDs they hold. |

### Key pre-rotation

Without pre-rotation, whoever has the current authorized key can replace it and take over the DID. With [key pre-rotation](https://identity.foundation/didwebvh/v1.0/#pre-rotation-key-hash-generation-and-verification), each log entry publishes the hash of the *next* authorized key (`parameters.nextKeyHashes`). The next entry is only valid if it announces that key and is signed by it. The Swiss profile recommends pre-rotation. In `swiyu-cli` it is opt-in.

The private key of the next key never goes into the key store before it is used: a thief who can read the key store would otherwise get both keys.

| Flag | Commands | Description |
|---|---|---|
| `--next-key-out <file>` | `create`, `rotate` | Generate the next key, write its private key to this file (PKCS#8 PEM, readable only by the owner) and publish its hash. Repeatable: each file gets its own key. |
| `--next-public-key <pem-file>` | `create`, `rotate` | Publish the hash of the next key, whose Ed25519 public key (SPKI PEM) is in this file. The private key stays where it was generated. Repeatable, e.g. for a spare key. |
| `--end-pre-rotation` | `rotate` | Stop using pre-rotation. Conflicts with the two flags above. |
| `--authorized-key <pem-file>` | `rotate`, `deactivate` | While pre-rotation is active: the prepared private key, which becomes the authorized key and signs the new entry. |

`--next-key-out` and `--next-public-key` can be combined; any one of the published keys can be used for the next entry. The others lapse with that entry, unless it publishes their hashes again with `--next-public-key`.

```
swiyu-cli did create --next-key-out /media/usb/next-1.pem

swiyu-cli did rotate --role assertion \
    --authorized-key /media/usb/next-1.pem --next-key-out /media/usb/next-2.pem

swiyu-cli did deactivate --authorized-key /media/usb/next-2.pem
```

Rules while pre-rotation is active:

- Every update uses up a prepared key, even if only another role is rotated.
- `did rotate` needs `--authorized-key`, and either a new next key or `--end-pre-rotation`. Leaving out both is an error, so that a forgotten flag cannot end the protection. `--role authorized` and `--role all` are refused, since a generated key cannot match a published hash.
- `did deactivate` needs `--authorized-key`.

On a DID without pre-rotation, `did rotate` with `--next-key-out` or `--next-public-key` switches it on; no role has to be rotated for that. The current authorized key signs that entry. `--end-pre-rotation` is an error there, and so is `--authorized-key` with `did deactivate`.

Whoever loses all prepared private keys can neither change nor deactivate the DID anymore. Therefore:

- The prepared key is checked against the published hashes before anything is written.
- A next key that is, or was, an authorized key of the DID is refused, and so is a key given twice.
- The file for `--next-key-out` must not exist, not even with `--force`, must not be the `--out` file or be given twice, and its directory must exist (a missing mount must not divert the key to the local disk). It is written, and flushed to disk, before the DID log.
- The output names the hashes of the next keys and the file written, and says what losing the key means.

The next key file is not encrypted, like the private keys in the key store.

### `swiyu-cli did create`

```
swiyu-cli did create [--partner-id <id>] [--registry-url <url>] [--entry-id <id> | --allocate] [--no-publish] [options]
```

Creates a new DID via the SWIYU identifier registry, generates (or imports) key pairs, writes
the initial DID log, stores the keys in the key store, and (unless `--no-publish`) publishes
the DID log to the registry.

The DID is published into an identifier entry (the cookbook and portal call it a DID space) of the business partner. The registry creates one identifier entry automatically when the business partner registers, and every additional entry counts against the partner's DID quota (100 in the Sandbox, charged per DID). `did create` therefore uses an existing entry by default:

- Without flags, it lists the partner's identifier entries and uses the oldest one with status `NOT_INITIALIZED`, i.e. one that holds no DID yet. If there is none, it fails and suggests `--allocate`.
- `--entry-id <id>` uses that entry instead. It must exist and have status `NOT_INITIALIZED`.
- `--allocate` creates a new identifier entry with a POST, as earlier versions of swiyu-cli always did. This path has been tested against the Sandbox.

The entry's `identifierRegistryUrl` becomes the DID URL. After the local DID log entry is constructed and signed, it is uploaded to the entry with a PUT, completing the registration in a single command. Use `--no-publish` to skip the PUT (e.g. for dry-run testing). The entry still has to be chosen, since the URL must be known before the SCID and proof can be computed, but without `--allocate` a dry run creates nothing at the registry. Authenticates with the identifier registry credentials described in [SWIYU API credentials](#swiyu-api-credentials).

| Flag | Env var | Description |
|---|---|---|
| `--partner-id <id>` | `SWIYU_PARTNER_ID` | Business partner ID |
| `--registry-url <url>` | `SWIYU_IDENTIFIER_REGISTRY_URL` | Base URL of the identifier registry API |
| `--entry-id <id>` | — | Identifier entry to use; must have status `NOT_INITIALIZED`. Conflicts with `--allocate`. |
| `--allocate` | — | Create a new identifier entry (counts against the DID quota) instead of using an existing one |
| _(no flag)_ | see [SWIYU API credentials](#swiyu-api-credentials) | `SWIYU_TOKEN_URL` and the identifier registry credentials; env vars only |

The API calls made are:

```
1a. Default and --entry-id:
    GET <registry-url>/api/v1/identifier/business-entities/<partner-id>/identifier/?page=<n>
    Authorization: Bearer <access-token>

    Lists the identifier entries, 20 per page, in an envelope of `content`
    (the entries) and `page` (`number`, `totalPages`, ...). Each entry has
    `id`, `status` (`NOT_INITIALIZED` or `INITIALIZED`), `did` (null until a
    log is uploaded), `identifierRegistryUrl` and `createdAt`. swiyu-cli reads
    every page, then picks the entry as described above.

1b. --allocate:
    POST <registry-url>/api/v1/identifier/business-entities/<partner-id>/identifier-entries
    Authorization: Bearer <access-token>

    Creates a new identifier entry. The response body contains
    `identifierRegistryUrl`; its last path segment is the entry's `<id>`.

    In both cases `identifierRegistryUrl` has the form
    `https://identifier-reg.<env>.swiyu.admin.ch/api/v1/did/<id>` (the public
    path from which the DID log will be served, with `/did.jsonl` appended at
    resolution time). The `<id>` is a UUID that also appears as the last path
    segment of the resulting DID; it addresses the entry in the next call.

2. PUT <registry-url>/api/v1/identifier/business-entities/<partner-id>/identifier-entries/<id>
   Authorization: Bearer <access-token>
   Content-Type: application/jsonl+json
   Body: <the DID log entry, one line of JSON, no trailing newline>

   Uploads the signed DID log entry. The registry answers 200 with an empty
   body; the entry's status becomes `INITIALIZED`. After this the DID is
   resolvable via the `identifierRegistryUrl` from step 1.
```

#### Failure semantics

If the PUT fails, the identifier entry stays `NOT_INITIALIZED` and the local files (`did.jsonl` + keystore entry) are written but not published. The CLI keeps the local files (so the keys aren't lost), reports the error, and exits non-zero. Either retry the upload manually with the local `did.jsonl` (e.g. via `curl`), or re-run `swiyu-cli did create`: without `--allocate` it picks the same entry again and creates a new DID with new keys in it, leaving the earlier local files unused. A `swiyu-cli publish` subcommand to automate retry is not currently provided.

With `--allocate`, a failed PUT leaves the newly created entry empty but not lost: a later `did create` without `--allocate` picks it up, since it is `NOT_INITIALIZED`.

#### Common options

| Option | Description |
|---|---|
| `--out <file>` | Where to write the initial DID log. Default: `did.jsonl` in the current directory. |
| `--authorized-key <pem-file>` | Private EdDSA (Ed25519) key to use for the `authorized` role. Generated if omitted. |
| `--authentication-key <pem-file>` | Private ECDSA (P-256) key to use for the `authentication` role. Generated if omitted. |
| `--assertion-key <pem-file>` | Private ECDSA (P-256) key to use for the `assertion` role. Generated if omitted. |
| `--next-key-out <file>`, `--next-public-key <pem-file>` | Use [key pre-rotation](#key-pre-rotation). |
| `--no-publish` | Skip the PUT upload step. The identifier entry is chosen (or, with `--allocate`, created) and the DID is signed locally but not published to the registry. |

When a private key file is supplied, the public key is derived from it — no separate public key
file is needed. Key pairs not supplied by the user are generated fresh.

Constraints on supplied keys:
- `--authorized-key` must be an Ed25519 private key.
- `--authentication-key` and `--assertion-key` must each be a P-256 private key.
- `--authentication-key` and `--assertion-key` must be different keys.

A constraint violation produces a clear error before any keys are written to the key store or
the DID log is written to disk.

#### Output

On success, the full DID string is printed to stdout:

```
$ swiyu-cli did create
Generated DID: did:webvh:Qm…:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:<uuid>
Saved DID log entry: did.jsonl
Keystore hash: <12-char hash>
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/<uuid>/did.jsonl
```

The `Published to registry:` line is omitted when `--no-publish` is given.

#### What `did create` does internally

1. Checks that `--out` and `--next-key-out` can be written, and generates or reads the keys. Both come before the first registry call, so a mistake in the arguments does not cost a DID space.
2. Lists the business partner's identifier entries and picks the oldest one with status `NOT_INITIALIZED` (or the one named by `--entry-id`); with `--allocate`, POSTs to create a new one instead. The entry's `identifierRegistryUrl` becomes the DID's URL.
3. Builds the genesis DID document from the public keys and the URL.
4. Derives the SCID and constructs the full DID.
5. Writes the next private keys to the `--next-key-out` files, if given, and commits the keys to the key store.
6. Writes the initial DID log entry to `--out`, atomically. The keys come first, so that there is never a log without its keys. If the log cannot be written, the keys are removed from the key store again, and a note names the `--next-key-out` files to delete.
7. **Unless `--no-publish`**: PUTs the DID log entry to the registry at the chosen
   identifier entry. On failure, the local files (DID log + keystore entry) are kept; the
   error message instructs the user to retry the upload manually.
8. Prints the DID and a publish confirmation (or omits the publish line under `--no-publish`)
   to stdout.

#### Dependencies

`did create` requires an HTTP client (`reqwest`), which is an unconditional dependency. `swiyu-cli`
is a standalone CLI with no downstream consumers, so a feature flag to opt out would add
complexity without benefit.

`reqwest` is used in blocking mode — there is only one HTTP call and no concurrency needed, so
introducing an async runtime (tokio) would be unnecessary complexity for a CLI tool.

### `swiyu-cli did rotate`

```
swiyu-cli did rotate [--did <did-or-hash> | --input <path>]
               [--role authorized | --role authentication | --role assertion | --role all] ...
               [--authorized-key <pem-file>]
               [--authentication-key <pem-file>]
               [--assertion-key <pem-file>]
               [--next-key-out <file>] ... [--next-public-key <pem-file>] ... [--end-pre-rotation]
               [--out <file>] [--force]
               [--no-publish]
```

Appends a new entry to an existing DID log, rotating one or more keys. The new entry is signed
by the *current* authorized key (loaded from the key store; with [key pre-rotation](#key-pre-rotation), by the prepared key), links back to the previous entry
via the entryHash chain, and embeds the new authentication / assertion keys in the DID
document.

Key ids in `did:webvh` 1.0 (Swiss profile): a rotated authentication or assertion key gets the previous key id with its number counted up, keeping the zero padding (`assert-key-01` → `assert-key-02`); an id without a trailing number gets `-02`. A role that is not rotated keeps its id. The id is both the verification method fragment and the JWK `kid`, so a `kid` never names two different keys over the DID's history. This follows the DID Toolbox example and SWIYU's own trust issuer DID (`#assert-key-02`). A role counts as rotated when `--role` or `--<role>-key` names it.

At least one of `--role <role>`, `--authorized-key`, `--authentication-key`, or
`--assertion-key`, or one of the [pre-rotation flags](#key-pre-rotation), must be present —
otherwise there is nothing to update.

#### Source

Same selectors as `swiyu-cli didlog`:

| Flag | Behavior |
|---|---|
| `--did <did-or-hash>` | Resolves to a DID (hash via key store, otherwise direct DID parse), fetches the existing log via HTTPS. The log is treated as a transient input — no local log file is read or written unless `--out` is given. |
| `--input <path>` | Reads the existing log from a local file. |
| _(neither)_ | Defaults to `--input ./did.jsonl`. |

`--did` and `--input` are mutually exclusive. When `--did` is used, any `did.jsonl` in the working directory is ignored — the registry copy is the source of truth.

#### Key rotation

Two kinds of flag, freely combinable across roles but **mutually exclusive per role**:

| Flag | Description |
|---|---|
| `--role <role>` | Generate a fresh key for `<role>`. The flag is repeatable; values are `authorized`, `authentication`, `assertion`, or `all` (= the three roles). Duplicate values are no-ops. |
| `--authorized-key <pem-file>` | Import an existing Ed25519 PEM as the new authorized key. |
| `--authentication-key <pem-file>` | Import an existing P-256 PEM as the new authentication key. |
| `--assertion-key <pem-file>` | Import an existing P-256 PEM as the new assertion key. |

Roles not addressed by either flag keep their current key — the entry still references them
unchanged. Combining `--role authorized` with `--authorized-key` (etc.) on the same role is an
error.

#### Output

| Flag | Description |
|---|---|
| `--out <file>` | Write the **full updated log** to this path. |
| `--force` | Allow `--out` to overwrite an existing file. |
| _(no `--out`, with `--input` or default)_ | Append to the source file in place via temp-file-and-rename, flushed to disk, so a crash mid-write cannot corrupt the existing log. |
| _(no `--out`, with `--did`)_ | The new log is **not** written to any local file. Persistence relies on the registry publish — see *Publish* below. |

#### Publish

| Flag | Description |
|---|---|
| `--no-publish` | Skip the registry update; produce only the local files. |

When publish is enabled (the default), the SWIYU registry is updated via the **same call used
by `did create`**: a `PUT` to
`<registry-url>/api/v1/identifier/business-entities/<partner>/identifier-entries/<uuid>` with
`Content-Type: application/jsonl+json` and the **full updated log** as the body (genesis entry
+ all subsequent updates). The registry treats it as an idempotent replace; subsequent `GET`s
on the public DID URL serve the body byte-for-byte. The reference DID Toolbox (Java) does
*not* publish updates of any kind — its `update` command is purely local — so this behavior
is specific to the SWIYU registry, not the did:webvh spec.

When `--did` is used without `--out`, the registry is the **only** persistence path for the
new entry. Combining `--did`, no `--out`, and `--no-publish` is therefore rejected — the new
log entry would have nowhere to go.

#### What `did rotate` does internally

1. Loads the existing DID log (from file or HTTPS). Refuses if the latest entry's
   `parameters.deactivated` is `true`.
2. Looks up the current authorized key pair in the key store by the log's DID. If no key store
   entry exists, fails with a clear error — the new entry cannot be signed without it.
3. Builds the staged key set: imports or generates per the rotation flags; keeps current keys
   for unrotated roles.
4. Constructs the new DID log entry:
   - `versionId` placeholder = the previous entry's `versionId` (this is the value substituted
     for the entryHash computation).
   - `versionTime` = `max(now − 5s, previous_versionTime + 1s)`, ISO-8601 UTC.
   - `parameters` holds only `updateKeys`, and only if the authorized key rotated; otherwise it is `{}`. With key pre-rotation it also holds `nextKeyHashes` (`[]` to end it), and `updateKeys` is always present.
   - `state` is the new DID document itself (Swiss profile: no `@context`, `profile_version`, key ids as described above); `entryHash` is computed over the entry object without `proof`.
   - The final on-disk `versionId` is `"<n+1>-<entryHash>"`.
   - Signs with the *previous* authorized key: an entry is signed by the update keys active before it, so a new authorized key signs only the next entry. While key pre-rotation is active, the prepared key signs instead. The proof signs the whole entry without `proof`, `proofPurpose` is `assertionMethod`, and there is no challenge.
   - The extended log must pass the same verification as a fetched log before anything is written. This also catches a key store that does not match the log.
5. Writes the new key pairs to the key store as a [pending version](key-store.md#writing-a-version), and then the next private keys to the `--next-key-out` files, if given.
6. If a local target is in scope (`--out`, or `--input`/default file with no `--out`), writes
   the resulting log atomically. With `--did` and no `--out`, this step is skipped.
7. Makes the pending version the latest key store version.
8. (Unless `--no-publish`) PUTs the updated log to the SWIYU registry. If step 6 was skipped, this comes before step 7.

#### Failure semantics

If the key store lookup fails (DID not present, current authorized key unreadable), the
command aborts before any file or registry write.

If the new keys, a next key or the log cannot be written, the log and the key store stay unchanged. A note names the `--next-key-out` files that were already written; they have to be deleted before another attempt.

If the program is killed after the log was written or published, or the new keys cannot be made the latest version then, they stay in the key store as a pending version. The next `did rotate` or `did deactivate` with this log puts them in place.

If a local log file was written and the registry publish then fails, the local file holds the
new entry; the error message instructs the user to retry manually.

If `--did` was used without `--out` (registry-only persistence) and publish fails, the new
log entry is salvaged to a fallback file `did-pending-<N>.jsonl` in the current directory,
where `<N>` is the lowest free positive integer. The error message points at this file so the
user can retry the upload manually. The key store has already advanced to the new version, so
the fallback file is the only record of the new entry's DID-document state outside the
key store.

If the fallback file cannot be written either, the whole log is printed to stdout, one entry per line, and the error message names both failures. The same applies to `did deactivate`.

#### Out of scope for this version

- **Non-key DID-document updates** (services, additional contexts, etc.) are not supported.
  `did rotate` only rotates the three key roles.

### `swiyu-cli did deactivate`

```
swiyu-cli did deactivate [--did <did-or-hash> | --input <path>]
                   [--authorized-key <pem-file>]
                   [--out <file>] [--force]
                   [--no-publish]
                   [--partner-id <id>] [--registry-url <url>]
```

Marks an existing DID as deactivated by appending a final entry to its log. Once deactivated,
the DID can still be resolved (its log is still served) but no further entries are valid —
resolvers and registries should treat it as terminated.

Deactivation is one-way. The command refuses to operate on a DID whose latest entry already
has `parameters.deactivated == true`.

#### Source, output, publish

Identical to `swiyu-cli did rotate`:

- `--did <did-or-hash>` / `--input <path>` (mutually exclusive; default `./did.jsonl`). With
  `--did`, the registry copy is the source of truth and any local `did.jsonl` is ignored.
- `--out <file>` writes the full log; with `--input` (or default) and no `--out`, the source
  file is updated atomically via temp-file-and-rename. `--force` allows `--out` to overwrite
  an existing file. With `--did` and no `--out`, no local log file is written and persistence
  relies on the registry publish.
- `--no-publish` skips the registry PUT. With publish enabled (the default),
  `--partner-id` / `SWIYU_PARTNER_ID` and `--registry-url` / `SWIYU_IDENTIFIER_REGISTRY_URL`
  are required. Combining `--did`, no `--out`, and `--no-publish` is rejected — the new
  entry would have nowhere to go.

There are no key-rotation flags. Deactivation does not rotate any keys. `--authorized-key` is only for a DID with [key pre-rotation](#key-pre-rotation).

#### What `did deactivate` does internally

1. Loads the existing DID log (file or HTTPS).
2. Refuses if the latest entry's `parameters.deactivated` is already `true`.
3. Looks up the current authorized key pair in the key store by the log's DID. Required to
   sign the new entry.
4. Constructs the new DID log entry:
   - `versionId` placeholder = the previous entry's `versionId` (substituted for the
     `entryHash` computation).
   - `versionTime` = `max(now − 5s, previous_versionTime + 1s)`, ISO-8601 UTC.
   - `parameters` contains exactly two fields: `deactivated: true` and `updateKeys: []`. No
     other parameter fields are included.
   - `state` is reduced to `id` and `profile_version`, as the DID Toolbox does (checked against its `main` branch; the spec allows either form). A deactivated DID then lists no keys.
   - `entryHash` and the final on-disk `versionId` `"<n+1>-<entryHash>"` are computed as for `did rotate`.
   - While key pre-rotation is active, one entry is not enough, since `updateKeys: []` announces no committed key. An entry with `updateKeys` set to the prepared key and `nextKeyHashes: []` then comes first, with the DID document unchanged. The prepared key signs both entries, and they are uploaded together, as the DID Toolbox does.
   - Signs with the current authorized key, as for `did rotate`: the proof signs the whole entry without `proof` and has no challenge.
5. If a local target is in scope (`--out`, or `--input`/default file with no `--out`), writes
   the resulting log atomically. With `--did` and no `--out`, this step is skipped.
6. (Unless `--no-publish`) PUTs the full updated log to the SWIYU registry, mirroring
   `did rotate`.

The key store is **not** advanced to a new version: deactivation does not change any key
material, so no new snapshot is needed.

#### Failure semantics

If the key store entry for the DID is missing, the command aborts before any file or
registry write — the deactivation entry cannot be signed without it.

If a local log file was written and the registry PUT then fails, the local file holds the
deactivation entry; the user can retry the upload manually with `curl` against the same
`identifier-entries/<uuid>` path.

If `--did` was used without `--out` and publish fails, the deactivation entry is salvaged to
a fallback file `did-pending-<N>.jsonl` in the current directory, where `<N>` is the lowest
free positive integer. The error message points at this file so the user can retry the upload
manually.

After a successful deactivation, the registry sets the identifier entry's status to `USER_DEACTIVATED` and keeps the deactivated DID in it. The entry cannot take a new DID; the next DID needs `did create --allocate`.

### `swiyu-cli did spaces`

```
swiyu-cli did spaces [--partner-id <id>] [--registry-url <url>]
```

Lists the identifier entries (DID spaces) of the business partner, oldest first, and changes nothing. Authenticates like `did create` and takes the same `--partner-id` and `--registry-url` options (and environment variables); `--no-publish` does not apply.

Each row shows the entry ID, its status, its creation time and the DID it holds (`-` for none). Observed statuses:

| Status | Meaning |
|---|---|
| `NOT_INITIALIZED` | Holds no DID yet; `did create` can use it. |
| `INITIALIZED` | Holds a DID whose log has been uploaded. |
| `USER_DEACTIVATED` | Holds a DID that has been deactivated; it cannot take a new DID. |

Other statuses are shown as the registry returns them. The last line says how many entries are `NOT_INITIALIZED`, or, if none is, that `did create --allocate` creates a new one.

```
DID-SPACE                             STATUS            CREATED                      DID
17d4baef-47ac-4193-913d-f8a36ec901e3  USER_DEACTIVATED  2026-12-17T10:21:57.979604Z  did:webvh:QmSc5u…:17d4baef-…

No DID space is free; `did create --allocate` creates a new one (counts against the DID quota).
```

---

## `swiyu-cli pop`

The `pop` subcommands generate and verify Proof-of-Possession (PoP) JWTs — short-lived
JWTs signed by one of a DID's keys to prove control of the corresponding private key.
Used in registry onboarding handshakes and low-level testing.

| Subcommand | Purpose |
|---|---|
| `create` | Sign a fresh PoP JWT with one of the DID's keys. |
| `verify` | Verify a PoP JWT: signature, freshness, optional nonce. |

### `swiyu-cli pop create`

```
swiyu-cli pop create --did <did-or-hash> [--input <log-file>]
                   [--role authorized | authentication | assertion]
                   [--nonce <string>]
                   [--ttl <seconds>]
                   [--out <file>] [--force]
```

Generates a Proof of Possession (PoP) JWT signed with one of the DID's keys. The resulting
JWT proves cryptographically that the caller controls the corresponding private key. Typical
uses are registry onboarding handshakes (where a verifier challenges the DID controller with
a nonce) and low-level testing.

#### Flags

| Flag | Required | Default | Description |
|---|---|---|---|
| `--did <did-or-hash>` | yes | — | Full DID string or 12-character BLAKE3 hash. Looked up in the key store. |
| `--input <path>` | no | — | Local DID log to take the `kid` from. Without it, the DID's published log is fetched over HTTPS (same code path as `didlog show --did`). Not read for `--role authorized`. |
| `--role <role>` | no | `assertion` | Which key signs the PoP: `authorized`, `authentication`, or `assertion`. Determines the JWT `alg` (Ed25519 → `EdDSA`, P-256 → `ES256`) and the `kid` value. |
| `--nonce <string>` | no | _(auto-generated)_ | Value embedded in `payload.nonce`. When omitted, a 128-bit cryptographically random value is drawn from the OS CSPRNG, base64url-encoded (unpadded), and printed to stderr. For real verifier handshakes (registry onboarding, OID4VCI), pass the verifier-supplied challenge here instead of relying on auto-generation. |
| `--ttl <seconds>` | no | `86400` | Validity in seconds from now: `iat = now`, `exp = now + ttl`. Must be a positive integer; `--ttl 0` is rejected. The 24-hour default matches the PoPs the DID Toolbox creates for the SWIYU Trust Registry onboarding. |
| `--out <file>` | no | stdout | Write the JWT to a file instead of stdout. |
| `--force` | no | off | Allow `--out` to overwrite an existing file. |

#### Resulting JWT

The signed JWT has this shape (header and payload shown decoded):

```
header:  { "alg": "ES256", "kid": "did:webvh:Q…:example.com#assert-key-01" }
payload: { "iss":   "did:webvh:Q…:example.com",
           "iat":   1714400000,
           "exp":   1714486400,
           "nonce": "Your Nonce" }
```

- `alg` is derived from the key type of the chosen role; never user-controllable (a forced
  mismatch would only produce JWTs no verifier can verify).
- `kid` is the full verification method id (DID + `#fragment`) of the role's key in the
  latest snapshot of the DID document. It is found by public key: the verification method referenced from `authentication` (or `assertionMethod`) whose JWK equals the role's key. The name therefore follows any rotations — `#assert-key-01`, `#assert-key-02`, …. For `--role authorized` the `kid` is the key's `did:key` and no DID log is read.
- `iss` is the DID itself.
- `iat` / `exp` are Unix timestamps in seconds.

#### Output

By default the JWT is written to stdout **without a trailing newline**, so shell redirection
produces a byte-exact JWT file:

```
$ swiyu-cli pop create --did 0a1b2c3d4e5f --nonce abc > pop.jwt
```

When `--out` is used, the same byte-exact JWT is written to the file. The command refuses to
overwrite an existing `--out` target unless `--force` is given.

When `--nonce` is omitted, the auto-generated nonce is printed to **stderr** (one line,
prefixed `generated nonce: `) so the user can record it for later verification:

```
$ swiyu-cli pop create --did 0a1b2c3d4e5f > pop.jwt
generated nonce: 7Q3vKx2NfL9aB1cD4eFgHi
```

#### What `pop create` does internally

1. Resolves `--did` to a key store entry (12-char hash or full DID).
2. Loads the role's private key from the key store (latest snapshot, or `--version`). For `authentication` / `assertion`, loads the DID log (`--input`, or HTTPS), checks that it belongs to the same DID, and takes the matching verification method id from the latest DID document.
3. Computes the JWT `kid` (verification method id) and `alg` (from the key type).
4. Generates a nonce if `--nonce` was not supplied.
5. Builds the JWT header and payload, base64url-encodes each, signs the
   `<header>.<payload>` signing input with the private key, and assembles the compact JWS.
6. Writes the JWT to stdout (no trailing newline) or to `--out`.

#### Failure semantics

If the key store entry is missing, the DID log belongs to another DID, the DID is deactivated, or the role's key is not referenced from the latest DID document (e.g. an older `--version` whose key was rotated out), the command aborts before any output is produced. With `--role authorized` no DID log is read, so a deactivated DID is not noticed.

#### Out of scope for this version

- Selecting a key from a non-current snapshot (e.g. a rotated-out authorized key). v1 always
  uses the latest snapshot.
- OID4VCI-shaped proof JWTs (`typ: openid4vci-proof+jwt`, `aud` claim). A separate command,
  `create-cred-proof`, will cover that case.
- Reading the nonce from stdin or a file. Pass it via `--nonce <string>`.

### `swiyu-cli pop verify`

```
swiyu-cli pop verify [--jwt <string> | --jwt-file <path>]
                   [--did <hash-or-did> | --input <log-file>]
                   [--nonce <expected>]
                   [--allow-expired]
```

Verifies a Proof of Possession JWT: parses it, resolves the verifying key, checks the
signature, and validates the payload claims (`iss`, `exp`, `iat`, optionally `nonce`).
Symmetric with `pop create`: a JWT produced by `pop create` round-trips through `pop verify`.

#### Flags

| Flag | Required | Default | Description |
|---|---|---|---|
| `--jwt <string>` | one of these two | — | The JWT to verify, passed inline. |
| `--jwt-file <path>` | one of these two | — | Path to a file containing the JWT. Useful when the JWT is too long for the command line, or when scripting. Mutually exclusive with `--jwt`. |
| `--did <hash-or-did>` | no | — | 12-character BLAKE3 hash *or* full DID. Resolves to an HTTPS URL and fetches the DID log via the same code path as `log show --did`. Mutually exclusive with `--input`. |
| `--input <path>` | no | — | Read the DID log from a local file. Mutually exclusive with `--did`. |
| `--nonce <string>` | no | — | If present, `payload.nonce` must equal this exactly. Without it, the nonce is reported but not enforced, and a warning on stderr says that a replayed PoP is not detected. |
| `--allow-expired` | no | off | Skip the `exp` freshness check. By default, JWTs whose `exp` is at or before the current time are rejected. |

#### kid resolution

The `kid` in the JWT header takes one of two shapes:

- **`did:key:<multikey>#<multikey>`** — the kid encodes the verifying key directly. The
  multikey decodes to an Ed25519 public key (P-256 reserved). The `iss` cross-check and the
  multikey-vs-`updateKeys` check need the DID log:

  - **Without `--did` / `--input`**: rejected. Anyone can create a key and claim any DID in
    `payload.iss`, so the signature alone proves nothing about the DID.
  - **With `--did` / `--input`**: the log is loaded; the kid's multikey **must** appear in
    the latest entry's `parameters.updateKeys`, and `payload.iss` **must** equal the log's
    DID. This binds the PoP to a specific DID's update authority.

- **`<did>#<fragment>`** — references a verification method inside a DID document. The
  document is resolved in priority order:

  1. **`--did <hash-or-did>`**: HTTPS fetch via the standard `didlog show` code path.
  2. **`--input <path>`**: read from the given local log file.
  3. **Default (no flag)**: look up the kid's DID in the local key store and take the role from the fragment, for the names swiyu-cli and the DID Toolbox use: `auth-key-NN` → Authentication, `assert-key-NN` → Assertion. The role's public key of the latest key store version is used. If there is a newer [incomplete or pending version](key-store.md#incomplete-versions), this is an error, because the key may already be replaced. Any other fragment is an error asking for `--did` or `--input`, which resolve the kid exactly through the DID document.

  In the DID document, the key must be referenced from `authentication` or `assertionMethod`.

With `--did` / `--input`, a deactivated DID is rejected for both shapes, because its DID document may still list keys. The key store does not know whether a DID is deactivated, so without these flags this is not checked.

  In all three branches, the DID derived from the resolved log/keystore must equal the DID
  part of the kid. `payload.iss` must equal the kid's DID.

#### Validation order

Checks run fail-closed in this order; the first failure aborts:

1. JWT structurally well-formed: three dot-separated base64url parts; header and payload
   decode to JSON objects; signature decodes to bytes.
2. `header.alg` is one of `EdDSA` or `ES256`. **`alg: "none"` and any other algorithm are
   rejected.**
3. `header.kid` parses into one of the two supported shapes.
4. **kid resolution** per the chain above. For `did:key` kids, this requires
   `--did`/`--input` and includes verifying the multikey is in the log's
   `parameters.updateKeys`.
5. `header.alg` matches the resolved key type (`EdDSA` ↔ Ed25519, `ES256` ↔ P-256).
6. The signature verifies over `<base64url-header>.<base64url-payload>` with the resolved
   verifying key.
7. `iss` cross-check:
    - For `<did>#<fragment>` kids: `payload.iss == kid_did`.
    - For `did:key` kids: `payload.iss == log_did`.
8. Unless `--allow-expired`: `payload.exp > now` (Unix seconds).
9. `payload.iat <= now + 60` (a 60-second clock-skew tolerance).
10. If `--nonce <expected>` is given: `payload.nonce == expected`.

The cross-check at step 7 prevents *confused-deputy* errors: a JWT signed with key K bound
to DID A but claiming `iss = B` would otherwise let a verifier inadvertently vouch for B's
identity. For `<did>#<fragment>` kids the binding is intrinsic (kid encodes the DID); for
`did:key` kids, the binding requires looking up the log — which is why they are
rejected without a log source.

#### Output

##### Success

A multi-line summary on **stdout**, exit code 0:

```
PoP is valid
  alg:              EdDSA
  kid:              did:key:z6MktdAr3iUReU7HsCf7JnoCjQ5urpKTxZSC49KnjEVsA5CA
  iss (issuer):     did:webvh:Qmb7…:example.com
  iat (issued at):  2026-04-29T18:23:00Z
  exp (expires):    2026-04-29T19:23:00Z (in 59m 30s)
  nonce:            bqjNtL55MStkosme9a4kMg
```

When `--allow-expired` is in effect and the JWT is past `exp`, the `exp` line reads
`expired 1h 12m ago`.

##### Failure

A single-line `error: …` on **stderr**, exit code 1. The message identifies the first failed
check; the JWT is treated as invalid as soon as any check fails.

#### What `pop verify` does internally

1. Reads the JWT from `--jwt` or `--jwt-file`.
2. Parses and base64url-decodes the three segments.
3. Validates `header.alg` against the supported set (`EdDSA`, `ES256`).
4. Parses `header.kid`; resolves the verifying key via the chain above.
5. Verifies the signature over the signing input (`<header>.<payload>`).
6. Cross-checks `iss` against the kid's DID, then enforces `exp` (unless `--allow-expired`)
   and `iat`.
7. If `--nonce` was given, compares to `payload.nonce`.
8. Prints the success summary to stdout.

#### Failure semantics

`pop verify` is read-only: no files are modified, no network calls beyond what `--did`
triggers. A failed verification simply produces an error and a non-zero exit code; no state
is left behind.

#### Out of scope for this version

- HTTPS fetch outside the `--did` path (no resolver for kids that embed a DID we don't
  know about and that wasn't passed via `--did` / `--input`).
- Algorithms beyond `EdDSA` and `ES256`. RSA, secp256k1, etc. are rejected with
  `UnsupportedAlg`.
- DPoP-specific headers (`htu`, `htm`, `ath`).
- A `--quiet` mode that suppresses the success summary. Add later if scripting demands it.

---

## `swiyu-cli trust`

These subcommands inspect or verify the **trust** SWIYU grants to a DID — i.e. the SWIYU trust statement issuer vouching for the entity that owns the DID. SWIYU expresses this trust as **identity trust statements** (Trust Protocol 2.0): signed JWTs with the entity's name (default and localized), its state-actor flag and its registry identifiers (e.g. the Swiss UID). They are hosted in a dedicated **trust registry**, distinct from the identifier (DID) registry. The registry also holds **verification query public statements** (vqPS), with which a verifier makes public what it asks holders for, and why, and **authorizations** for protected use cases: which protected fields a verifier may request (pvaTS), and which protected credential types an issuer may issue (piaTS).

Trust Protocol 1.0 (`TrustStatementIdentityV1` SD-JWT VCs from `/api/v1/truststatements/identity/…`) is no longer supported; the Sandbox (Public Beta) removed that endpoint.

The current subcommand list:

| Subcommand | Purpose |
|---|---|
| `lookup` | Fetch and display the statements about a DID. **Does not** verify signatures or revocation. |
| `verify` | Fetch, then perform full verification: issuer, subject, signature, freshness, revocation, content. Also checks the non-compliance list. Verifies a single statement or trust list given as JWT, too. |
| `non-compliance` | Fetch, verify and display the non-compliance trust list: the actors known to break the rules of the ecosystem. |
| `protected-issuance` | Fetch, verify and display the protected issuance trust list: the credential types that only an authorized issuer may issue. |
| `onboard` | Trust onboarding: submit a proof of possession for every DID selected in the SWIYU Service Portal. |
| `vqps submit` | Publish a verification query public statement. |
| `vqps status` | Show one vqPS submission. |
| `vqps submissions` | List the vqPS submissions of the business partner. |

### Identity trust statement

A compact JWS (`<header>.<payload>.<signature>`), no SD-JWT disclosures. Example from the Sandbox (Public Beta):

Header:

```json
{
  "typ": "swiyu-identity-trust-statement+jwt",
  "profile_version": "swiss-profile-trust:1.0.0",
  "alg": "ES256",
  "kid": "did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01"
}
```

Payload:

```json
{
  "sub": "did:webvh:QmdPxn…:5f8a3c95-…",
  "jti": "4c2026fb-954d-4c29-ae02-d030bd35e5e8",
  "iat": 1796209749,
  "nbf": 1796209749,
  "exp": 1811930949,
  "entity_name": "Beta Credential Service",
  "is_state_actor": true,
  "registry_ids": [{ "type": "UID", "value": "CHE-444.796.174" }],
  "status": {
    "status_list": {
      "idx": 23,
      "uri": "https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/68e099e5-….jwt"
    }
  }
}
```

Parsing rules (in `swiyu-core`, `IdentityTrustStatement`):

- `typ` must be `swiyu-identity-trust-statement+jwt`. A `vc+sd-jwt` statement is rejected with a message saying it is a Trust Protocol 1.0 statement.
- `profile_version` must start with `swiss-profile-trust:1.`.
- `alg` must be `ES256`.
- `kid` must be `<DID>#<fragment>`. The DID part is the statement's **issuer**; there is no `iss` claim.
- Required claims: `sub`, `jti`, `iat`, `exp`, `entity_name`, `is_state_actor`, `status.status_list` (`idx`, `uri`; `type` is optional and absent in the Sandbox). Optional: `nbf`, `registry_ids`, localized names as `entity_name#<language-tag>`.

### Verification query public statement (vqPS)

A compact JWS like the identity trust statement, with these differences:

- `typ` is `swiyu-verification-query-public-statement+jwt`.
- It is signed by the SWIYU **public transparency statement issuer**, not by the trust statement issuer.
- It has no `status`: it cannot be revoked, only expire.

Payload, besides `sub`, `jti`, `iat`, `nbf` and `exp`:

```json
{
  "purpose_name": "Age check",
  "purpose_name#de-CH": "Alterskontrolle",
  "purpose_description": "We check that you are over 18 before selling alcohol.",
  "request": {
    "type": "DCQL",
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
}
```

Parsing rules (in `swiyu-core`, `VerificationQueryPublicStatement`): the header rules of the identity trust statement; `purpose_name`, `purpose_description` and `request` are required; `request.type` must be `DCQL`; `request.query.credentials` must be an array whose entries have `id` and `format`. `meta.vct_values` and `claims` may be absent, and other members of the DCQL query are ignored. The rules for the content (length of the texts, credential types) are not part of parsing but a check of `verify`, so that `lookup` can show a statement that breaks them.

The registry may hold several active vqPS with the same scope for one DID; a new one does not replace an older one.

### Protected authorizations (pvaTS, piaTS)

Two compact JWS like the identity trust statement: signed by the trust statement issuer, about the DID in `sub`, with a `status`. They differ in `typ` and in one claim.

| | Protected verification authorization (pvaTS) | Protected issuance authorization (piaTS) |
|---|---|---|
| `typ` | `swiyu-protected-verification-authorization-trust-statement+jwt` | `swiyu-protected-issuance-authorization-trust-statement+jwt` |
| Says | the verifier may request protected fields | the issuer may issue a protected credential type |
| Claim | `authorized_fields`: array of field names, e.g. `["personal_administrative_number"]` | `can_issue`: object with `vct`, `vct_name` and optionally `reason`; the last two may have translations (`vct_name#de-CH`) |

Parsing (in `swiyu-core`, `ProtectedVerificationAuthorization` and `ProtectedIssuanceAuthorization`) checks the form. The rules for the content (at least one field; `vct_name` at most 40 and `reason` at most 1000 characters) are a check of `verify`, as for the vqPS.

### Trust lists (piTLS, ncTLS)

Two compact JWS like the identity trust statement: signed by the trust statement issuer, with a `status`. They are not about a DID, so they have no `sub`; there is one current list of each kind for the whole ecosystem.

| | Protected issuance trust list (piTLS) | Non-compliance trust list (ncTLS) |
|---|---|---|
| `typ` | `swiyu-protected-issuance-trust-list-statement+jwt` | `swiyu-non-compliance-trust-list-statement+jwt` |
| Says | which credential types only an issuer with a piaTS may issue | which actors are known to break the rules |
| Claim | `vct_values`: array of credential types | `non_compliant_actors`: array of objects with `actor` (a DID), `flagged_at` (RFC 3339) and `reason`, which may have translations (`reason#de-CH`) |

Parsing (in `swiyu-core`, `ProtectedIssuanceTrustList` and `NonComplianceTrustList`) checks the form. Both arrays are required but may be empty.

### `swiyu-cli trust lookup`

```
swiyu-cli trust lookup --did <did-or-hash>
                     [--type <type>]...
                     [--scope <scope>]
                     [--include-inactive]
                     [--trust-registry-url <url>]
                     [--raw]
```

Fetches the statements that the SWIYU trust registry holds for a DID, decodes them, and displays their claims. **Display only** — the JWT signatures are not verified. For trust assertions, use `verify`.

#### Flags

| Flag | Env var | Required | Default | Description |
|---|---|---|---|---|
| `--did <did-or-hash>` | — | yes | — | Subject DID. Full DID string or 12-character BLAKE3 hash; the hash form is resolved via the local key store and is convenient for looking up your *own* DID during development. |
| `--type <type>` | — | no | all types | Only statements of this type: `identity`, `verification-query`, `verification-authorization` or `issuance-authorization`. Repeatable. |
| `--scope <scope>` | — | no | — | Only vqPS with exactly this `request.scope`. Other statement types are not affected. |
| `--include-inactive` | — | no | off | Also fetch statements the registry deems inactive, e.g. expired ones (`filterActive=false`). |
| `--trust-registry-url <url>` | `SWIYU_TRUST_REGISTRY_URL` | one of these | — | Base URL of the SWIYU trust registry (e.g. `https://trust-reg.trust-infra.swiyu-int.admin.ch`). Environment-specific (int / pre-prod / prod). At least one of the flag or the env var must be set. |
| `--raw` | — | no | off | Emit the statements as a pretty-printed JSON object with one array of JWT strings per statement type (all pages combined), undecoded. Useful for piping to `jq` or saving the original artifacts. |

#### Endpoint

The CLI sends GET requests to one endpoint per statement type:

```
<trust-registry-url>/api/v2/identity-trust-statement/?sub=<percent-encoded-DID>&page=<n>
<trust-registry-url>/api/v2/verification-query-public-statement/?sub=<percent-encoded-DID>&page=<n>
<trust-registry-url>/api/v2/protected-verification-authorization-trust-statement/?sub=<percent-encoded-DID>&page=<n>
<trust-registry-url>/api/v2/protected-issuance-authorization-trust-statement/?sub=<percent-encoded-DID>&page=<n>
```

The endpoints are public — no `Authorization` header is sent. The response is a paged list object:

```json
{
  "content": ["eyJ0eXAiOiJzd2l5dS1pZGVudGl0eS10cnVzdC1zdGF0ZW1lbnQrand0Iiwi…"],
  "page": { "size": 20, "number": 0, "totalElements": 11, "totalPages": 1 }
}
```

swiyu-cli starts at page `0` and follows pages until `number + 1 >= totalPages`, at most 50 pages. The page number is counted locally, so a registry that keeps returning the same page cannot cause an endless loop. An empty `content` means the DID has no statements of this type. A `404` is an error, not "no statements". The registry only returns active statements (its `filterActive` parameter defaults to `true`), unless `--include-inactive` is given.

#### Default output

One section per statement type that has statements, sorted newest-first by `iat`. The numbers run on across the sections:

```
Trust registry statements for did:webvh:QmdPxn…:5f8a3c95-…

Identity trust statements (1)

#1  identity trust statement (swiss-profile-trust:1.0.0)
  issuer:             did:webvh:QmdVPc…:4c131dc4-…
  signing key:        did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01
  subject:            did:webvh:QmdPxn…:5f8a3c95-…
  id (jti):           4c2026fb-954d-4c29-ae02-d030bd35e5e8
  iat (issued at):    2026-12-02T11:09:09Z
  nbf (not before):   2026-12-02T11:09:09Z
  exp (expires):      2027-06-02T10:09:09Z
  entity name:        Beta Credential Service
  state actor:        yes
  registry ids:       UID CHE-444.796.174
  status:             idx=23
                      https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/68e099e5-….jwt

Verification query public statements (1)

#2  verification query public statement (swiss-profile-trust:1.0.0)
  issuer:             did:webvh:QmNTHu…:5e5de412-…
  signing key:        did:webvh:QmNTHu…:5e5de412-…#public-transparency-issuer-int-prod-assertion-01
  subject:            did:webvh:QmdPxn…:5f8a3c95-…
  id (jti):           ec2e8970-f646-4e43-9978-9834a2bd9587
  iat (issued at):    2026-12-23T09:40:14Z
  nbf (not before):   2026-12-23T00:00:00Z
  exp (expires):      2027-06-22T23:00:00Z
  purpose:            Age check
                      de-CH: Alterskontrolle
  description:        We check that you are over 18 before selling alcohol.
  scope:              ch.example.shop.age_over_18.v1
  credential:         eid (dc+sd-jwt)
                      types: urn:vct:ch.admin.bcs.betaid
                      claims: age_over_18
```

- A protected verification authorization shows `authorized fields`, a protected issuance authorization `may issue` (the `vct`), `credential name` and `reason`.
- vqPS with the same scope follow each other, so that duplicates are easy to see.
- `credential` is repeated for every credential query. A claim path is shown as `address.street`, with `[]` for all elements of an array and `[0]` for a single one. A credential query without `claims` shows `(none named)`.
- `entity name` shows the default name, followed by one line per localized name (`<language-tag>: <name>`), sorted by language tag.
- `nbf` and `registry ids` are only shown when present.
- `subject` is marked `(not the requested DID)` if it differs from the queried DID.
- `state actor` renders booleans as `yes` / `no`.

For zero statements: a single line on **stderr** (so stdout is still empty for piping):

```
no trust statements found for <did> (searched: identity, verification-query, verification-authorization, issuance-authorization)
```

#### `--raw` output

A JSON object, pretty-printed, with one array of JWT strings per searched type, also if the array is empty:

```json
{
  "identity": [
    "eyJ0eXAiOiJzd2l5dS1pZGVudGl0eS10cnVzdC1zdGF0ZW1lbnQrand0Iiwi…"
  ],
  "verification-query": [],
  "verification-authorization": [],
  "issuance-authorization": []
}
```

Up to version 0.6.0, the output was a bare array of the identity trust statements; `jq '.identity'` gives that array.

Compact-print is not offered; consumers who need it can pipe through `jq -c .`.

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | One or more statements of the searched types were returned and decoded successfully. |
| `1` | The registry returned no statements of the searched types. With `--type identity`, this means **semantically** that the entity is not vouched for by SWIYU. The DID may exist in the identifier registry but have no trust statement. |
| `2` | Operational error: bad config, network failure, non-`2xx` response (including `404`), or malformed/undecodable trust statement. |

The split lets scripts distinguish "this entity is untrusted" (`1`) from "I couldn't tell" (`2`). Pattern:

```sh
if swiyu-cli trust lookup --did "$DID" --type identity >/dev/null 2>&1; then
    echo "has identity trust statements"
else
    case $? in
        1) echo "untrusted (no statements)" ;;
        2) echo "could not check (operational error)" ;;
    esac
fi
```

#### What `lookup` does internally

1. Resolves `--did` to a DID string (parses directly, or looks up a 12-char hash via the key store).
2. Resolves `--trust-registry-url` from the flag or `SWIYU_TRUST_REGISTRY_URL`.
3. Fetches all pages of the endpoint of each searched type; with `--scope`, keeps only the vqPS with that scope.
4. With `--raw`, prints the JWT strings and stops.
5. Parses each JWT as a statement of the searched type (no signature check). Any malformed statement aborts with exit code `2`.
6. Sorts by `iat` descending, vqPS with the same scope next to each other; renders one section per type and one block per statement.

#### Out of scope for this version

- Signature verification (deferred to `verify`).
- Revocation/status-list checks (deferred to `verify`).
- The trust lists, which are not about a DID (see `trust non-compliance` and `trust protected-issuance`).
- Caching. Each invocation hits the registry.
- Authentication. The endpoint is public; no access token or OAuth2 credentials are used.

### `swiyu-cli trust verify`

```
swiyu-cli trust verify --did <did-or-hash>
                     [--trust-registry-url <url>]
                     [--trust-issuer <did>]
                     [--transparency-issuer <did>]
                     [--scope <scope>]
swiyu-cli trust verify (--jwt <jwt> | --jwt-file <file>)
                     [--did <did-or-hash>]
                     [--trust-issuer <did>]
                     [--transparency-issuer <did>]
```

With `--did` alone, fetches the statements about a DID, of every type, and runs full verification on each: issuer, subject, signature, freshness, revocation, content. It also checks that the DID itself is still active and not on the non-compliance list. Reports a per-statement verdict and an overall trust verdict for the DID.

The overall verdict is **trusted** iff the DID is active, it is not on the non-compliance list and at least one identity trust statement passes all checks — matching the question "is this entity currently vouched-for by SWIYU right now?". The other statements are verified and reported, but do not count: a vqPS says what a verifier asks for, an authorization what the entity may do, neither who it is.

With `--jwt` or `--jwt-file`, verifies that one statement instead, e.g. a vqPS taken from a presentation request. Its type is taken from the header `typ`. The trust registry is not contacted and the status of the subject DID is not checked. The subject check runs only if `--did` is given, too; without it, the subject is shown as not checked. The verdict is that of the statement. A trust list (piTLS, ncTLS) is accepted, too, but not together with `--did`, since it is not about a DID.

#### Flags

| Flag | Env var | Required | Description |
|---|---|---|---|
| `--did <did-or-hash>` | — | unless `--jwt` or `--jwt-file` is given | Subject DID. Same resolution as `lookup`. With `--jwt` or `--jwt-file`: the DID the statement must be about. |
| `--jwt <jwt>`, `--jwt-file <file>` | — | no | The statement or trust list to verify. Mutually exclusive. |
| `--trust-registry-url <url>` | `SWIYU_TRUST_REGISTRY_URL` | one of these, except with `--jwt` or `--jwt-file` | Base URL of the SWIYU trust registry. Same as `lookup`. |
| `--trust-issuer <did>` | `SWIYU_TRUST_ISSUER_DID` | one of these | DID of the SWIYU trust statement issuer. Every statement except the vqPS, and both trust lists, must be signed by it (the DID in their `kid`), and so must the status lists they point to. In the Sandbox (Public Beta): `did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37`. |
| `--transparency-issuer <did>` | `SWIYU_TRANSPARENCY_ISSUER_DID` | one of these | DID of the SWIYU public transparency statement issuer. Every vqPS must be signed by it. In the Sandbox (Public Beta): `did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04`. |

With `--did` alone, `--scope <scope>` limits the trust marker Transparent Verification to the vqPS with this scope, and both issuers are required, whether or not the DID has vqPS. With `--jwt` or `--jwt-file`, only the issuer for the type of the statement is.

#### Validation per statement

Each statement is verified independently. The checks (in order):

1. **Issuer**: the DID part of the header's `kid` equals `--trust-issuer`, or `--transparency-issuer` for a vqPS.
2. **Subject**: `sub` equals the DID being verified.
3. **Signature**: fetch and verify the issuer's DID log from the identifier registry (hash chain and proofs), reject a deactivated issuer DID (an operational error, not a verdict), take the DID document of the latest entry, find the verification method in `assertionMethod` whose id equals `kid`, and verify the ES256 JWS over `<header>.<payload>` with its JWK. Skipped if the issuer check failed, so no key of an unexpected issuer is ever fetched.
4. **Freshness**: `nbf ≤ now < exp` (Unix seconds; `nbf` only if present). Independent of the other checks.
5. **Revocation (status list)**: not for vqPS, which have no status list. Skipped unless the signature check passed.
   1. Fetch the JWT at `status.status_list.uri`.
   2. Check that its `typ` is `statuslist+jwt`, that its `alg` is `ES256` and that the DID part of its `kid` equals `--trust-issuer` (the Sandbox signs the status list with the trust statement issuer's DID), then verify its signature with the key of that `kid`, which must also be in the issuer's `assertionMethod`.
   3. Check that `payload.sub` equals the URL the list was fetched from and that `nbf ≤ now < exp` (`sub` and `exp` are required, `nbf` is checked only if present). Otherwise an outdated list, or another list of the same issuer, could hide a revocation. The Sandbox sets all three; its lists are valid for seven days. A list that fails is an operational error, not a verdict.
   4. Read `payload.status_list.bits` (observed `2` in the Sandbox).
   5. Decompress `payload.status_list.lst` (zlib-deflate, base64url-encoded).
   6. Read the value at `status.status_list.idx` from the bitstring.
   7. `0` = valid; non-zero = revoked / suspended / reserved (all treated as untrusted).

6. **Content**: the content rules of the type; identity trust statements have none. vqPS: the purpose name has at most 40 characters and the description at most 1000, in every language, and every credential query names a credential type (`meta.vct_values`). pvaTS: at least one field. piaTS: `vct_name` at most 40 and `reason` at most 1000 characters.

An identity trust statement is **trusted**, any other statement **valid**, iff all checks that apply to it pass.

#### DID status

Independently of the statements, `trust verify` fetches the DID log of the verified DID from the identifier registry and verifies it (hash chain and proofs). The check fails if the log does not verify, if it is empty, or if its latest entry deactivates the DID (`parameters.deactivated: true`). SWIYU does not revoke a trust statement when its subject DID is deactivated, so without this check a deactivated DID would still be reported as trusted. If the log cannot be fetched (e.g. the registry is unavailable), the command fails with exit code 2 instead of giving a verdict. The check runs only if the registry returned at least one statement; without statements, the verdict is untrusted anyway.

#### Non-compliance

`trust verify --did` also fetches the non-compliance trust list, runs the checks of `trust non-compliance` on it and looks up the verified DID by exact match of `actor`. A listed DID is untrusted, however valid its trust statements are:

```
Non-compliance:       [fail] on the non-compliance list since <flagged_at>: <reason>
…
Verdict: 1 trusted identity trust statement out of 1, but the DID is on the non-compliance list — entity is untrusted.
```

If the list cannot be fetched or fails a check, the command fails with exit code 2 instead of giving a verdict: without a valid list, nobody can tell whether the DID is on it.

The overall command verdict is **trusted** iff the DID status check passes, the DID is not on the non-compliance list and at least one identity trust statement is trusted.

#### Status-list value semantics

For 2-bit entries (the SWIYU default), the value at the indexed position is interpreted per the IETF Token Status List draft:

| Value | Label | Treated as |
|---|---|---|
| `0` | valid | trusted |
| `1` | revoked | untrusted |
| `2` | suspended | untrusted |
| `3` | reserved | untrusted (defensive) |

For 1-bit entries (legacy fallback): `0` = valid, `1` = revoked.

#### Default output

```
Trust registry statements for did:webvh:QmdPxn…:5f8a3c95-…
Trust issuer:         did:webvh:QmdVPc…:4c131dc4-…
Transparency issuer:  did:webvh:QmNTHu…:5e5de412-…
DID status:           [ok]   active (latest versionId 1-QmT8Gx…)
Non-compliance:       [ok]   not on the non-compliance list

Identity trust statements (1)

#1  identity trust statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-02T11:09:09Z
  issuer:             [ok]   matches expected issuer
  subject:            [ok]   matches the verified DID
  signature:          [ok]   valid (kid: did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-02T11:09:09Z..2027-06-02T10:09:09Z)
  status:             [ok]   valid (idx=23, bits=2)
  entity name:        Beta Credential Service
  state actor:        yes
  registry ids:       UID CHE-444.796.174
  verdict:            [ok]    trusted

Verification query public statements (1)

#2  verification query public statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-23T09:40:14Z
  issuer:             [ok]   matches expected issuer
  subject:            [ok]   matches the verified DID
  signature:          [ok]   valid (kid: did:webvh:QmNTHu…:5e5de412-…#public-transparency-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-23T00:00:00Z..2027-06-22T23:00:00Z)
  content:            [ok]   purpose 15/40, description 53/1000 characters; credential types named
  purpose:            Age check
                      de-CH: Alterskontrolle
  description:        We check that you are over 18 before selling alcohol.
  scope:              ch.example.shop.age_over_18.v1
  credential:         eid (dc+sd-jwt)
                      types: urn:vct:ch.admin.bcs.betaid
                      claims: age_over_18
  verdict:            [ok]    valid

Trust markers this DID is equipped for (a wallet decides per interaction):
  Verified Identity                [ok]   1 of 1 statement(s) valid
  Compliant Actor                  [ok]   not on the non-compliance list
  Transparent Verification         [ok]   1 of 1 statement(s) valid
                                          scope ch.example.shop.age_over_18.v1
  Governed use case authorization  [—]    no statement

Verdict: 1 trusted identity trust statement out of 1 — entity is trusted.
```

For a deactivated DID, the `DID status` line fails and the final line becomes:

```
DID status:           [fail] deactivated (versionId 3-QmV2rK…, 2026-12-17T11:01:51Z)
…
Verdict: 1 trusted identity trust statement out of 1, but the DID is not active — entity is untrusted.
```

After the statements, the output says which **trust markers** of the Trust Protocol the DID is equipped for. Whether an interaction earns a marker also depends on the request or offer, which only the wallet sees; swiyu-cli can only say whether the statements for it exist.

| Marker | `[ok]` if there is a valid | Details |
|---|---|---|
| Verified Identity | identity trust statement | — |
| Compliant Actor | non-compliance list, and the DID is not on it | — |
| Transparent Verification | vqPS | their scopes |
| Governed use case authorization | pvaTS or piaTS | the fields the DID may request, the credential types it may issue; a type that is not on the protected issuance trust list has the remark `(not a protected type, needs no authorization)` |

`[fail]` means that there are statements but none is valid, or that the DID is not active, `[—]` that there are none. For Compliant Actor, `[fail]` means that the DID is on the list. The markers themselves do not influence the verdict or the exit code; the checks behind Verified Identity and Compliant Actor do.

The protected issuance trust list is only fetched if the DID has a piaTS. It only adds the remark, so a problem with it gives a warning on stderr and no remark, not an error.

Failure example (issuer mismatch):

```
#1  identity trust statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-02T11:09:09Z
  issuer:             [fail] did:webvh:QmOTHER… (does not match expected issuer)
  subject:            [ok]   matches the verified DID
  signature:          [skip] (issuer mismatch)
  freshness:          [ok]   now within nbf..exp (2026-12-02T11:09:09Z..2027-06-02T10:09:09Z)
  status:             [skip] (would only matter if signature were trusted)
  entity name:        Beta Credential Service
  state actor:        yes
  registry ids:       UID CHE-444.796.174
  verdict:            [fail]  untrusted

Verdict: 0 trusted identity trust statements out of 1 — entity is untrusted.
```

Markers:

| Marker | Meaning |
|---|---|
| `[ok]` | Check passed. |
| `[fail]` | Check failed; reason printed inline. |
| `[skip]` | Check skipped because an earlier check made it meaningless (e.g. signature skipped after issuer mismatch). |

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | The DID is active and not on the non-compliance list, and at least one identity trust statement passes all checks — entity is trusted. With `--jwt` or `--jwt-file`: the statement or trust list passes all checks. |
| `1` | The DID is not active or is on the non-compliance list, or no identity trust statement passes all checks. **Semantically untrusted.** With `--jwt` or `--jwt-file`: the statement or trust list fails a check. |
| `2` | Operational error: bad config, network failure, malformed JWT, can't resolve issuer DID, can't reach status list, non-compliance list unavailable or not valid, etc. Not a verdict — "we couldn't tell". |

#### What `verify` does internally

1. Resolves `--did`, `--trust-registry-url`, `--trust-issuer`, `--transparency-issuer` (flag or env).
2. Fetches and parses the statements of every type (same parsing as `lookup`), newest first.
3. For each statement:
   1. Compares the `kid`'s DID with the issuer expected for the type.
   2. Compares `sub` with the verified DID.
   3. Resolves the issuer DID's log via the identifier registry, locates the verification method in `assertionMethod` by `kid`, and verifies the JWS signature.
   4. Checks `nbf ≤ now < exp`.
   5. Fetches the status-list JWT, verifies its signature with the `--trust-issuer` key, checks that it is current and issued for this URL, decompresses `lst`, reads the bit / 2-bit value at `idx`.
4. Fetches and verifies the non-compliance trust list and looks up the DID in it; with a piaTS, also fetches and verifies the protected issuance trust list.
5. Aggregates verdicts; prints per-statement report.
6. Exits 0 if the verdict is trusted, 1 otherwise.

Within a single invocation, the issuer DID document and each status-list JWT are cached (one fetch each, regardless of how many statements reference them).

#### Out of scope for this version

- `--allow-expired` — for `verify` the question being asked is "currently trusted?", so an expired statement is semantically untrusted by design. Add only if a debugging use case emerges.
- A separate `--status-issuer` flag — the Sandbox signs the status list with the same DID as the trust statement.
- Discovering the trust statement issuer automatically. The issuer DID is configured explicitly.
- Caching across invocations.
- Authentication. All endpoints are public.

### `swiyu-cli trust non-compliance`, `swiyu-cli trust protected-issuance`

```
swiyu-cli trust non-compliance
                     [--trust-registry-url <url>]
                     [--trust-issuer <did>]
                     [--json | --jwt]
swiyu-cli trust protected-issuance
                     [--trust-registry-url <url>]
                     [--trust-issuer <did>]
                     [--json | --jwt]
```

Each command fetches one trust list, verifies it and displays it. The two commands differ only in the list. Both lists cover the whole ecosystem, not one DID:

- `non-compliance` shows the actors known to break the rules. To check whether one DID is on the list, use `trust verify --did`.
- `protected-issuance` shows the protected credential types, not the authorizations of a DID; `trust lookup` and `trust verify` show those.

#### Flags

| Flag | Env var | Required | Description |
|---|---|---|---|
| `--trust-registry-url <url>` | `SWIYU_TRUST_REGISTRY_URL` | one of these | Base URL of the SWIYU trust registry. Same as `lookup`. |
| `--trust-issuer <did>` | `SWIYU_TRUST_ISSUER_DID` | one of these, except with `--json` or `--jwt` | DID of the SWIYU trust statement issuer, which must have signed the list and its status list. Same as `verify`. |
| `--json` | — | no | Print the decoded JWT of the list as JSON, **without verifying it**. See [below](#--json-and---jwt-output). |
| `--jwt` | — | no | Print the signed JWT of the list as received, **without verifying it**. Takes no value: it selects the output, unlike `trust verify --jwt <JWT>`, which takes a JWT as input. See [below](#--json-and---jwt-output). |

`--json` and `--jwt` exclude each other.

#### Endpoints

```
<trust-registry-url>/api/v2/non-compliance-trust-list
<trust-registry-url>/api/v2/protected-issuance-trust-list
```

Both are public and return the JWT itself (`text/plain`), not a list object.

#### Validation

The checks of `verify` that do not depend on a subject: issuer, signature, freshness and revocation. The list must also have the `typ` of the list that was requested.

#### Default output

`trust protected-issuance`:

```
Trust issuer:         did:webvh:QmdVPc…:4c131dc4-…

Protected issuance trust list (swiss-profile-trust:1.0.0)
  id (jti):           cc38e0bb-c062-4402-8fcf-f7f1288db82b
  iat (issued at):    2026-12-23T11:00:00Z
  issuer:             [ok]   matches expected issuer
  signature:          [ok]   valid (kid: did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-23T00:00:00Z..2027-06-22T23:00:00Z)
  status:             [ok]   valid (idx=1956, bits=2)
  verdict:            [ok]   valid

Protected credential types (2)

#1  https://trust-reg.trust-infra.swiyu-int.admin.ch/api/v1/vc-schema/betaid-sdjwt
#2  urn:vct:ch.admin.bcs.betaid
```

`trust non-compliance`:

```
Trust issuer:         did:webvh:QmdVPc…:4c131dc4-…

Non-compliance trust list (swiss-profile-trust:1.0.0)
  id (jti):           4ff4db70-9ad6-4a44-b562-db417a894f4b
  iat (issued at):    2026-12-23T11:15:00Z
  issuer:             [ok]   matches expected issuer
  signature:          [ok]   valid (kid: did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-23T00:00:00Z..2027-06-22T23:00:00Z)
  status:             [ok]   valid (idx=1957, bits=2)
  verdict:            [ok]   valid

Non-compliant actors (0)

none
```

The entries of the list have their own section after the verdict. Its heading gives their number; an empty list is shown as `none`. A non-compliant actor is shown as its full DID, followed by the lines `flagged:`, `reason:` and one line per translated reason (illustrative values, DIDs shortened here):

```
Non-compliant actors (2)

#1  did:webvh:QmAbc…:5e5d…
  flagged:            2026-02-25T07:07:35Z
  reason:             The verifier is not who they claim to be
  reason (de-CH):     Der Verifier ist nicht, wer er zu sein vorgibt

#2  did:webvh:QmXyz…:91fa…
  flagged:            2026-03-02T09:30:00Z
  reason:             Phishing
```

The entries of a list that fails a check are still shown, but the heading says so, since they must not be relied on:

```
Non-compliant actors (2) (from a list that is not valid)
```

`trust verify --jwt` and `--jwt-file` show a trust list in the same way.

#### `--json` and `--jwt` output

Neither output is verified, and neither needs a trust issuer.

`--json` prints a pretty-printed JSON object with the three parts of the JWT: `header` and `payload` decoded, `signature` as the unpadded base64url string from the JWT (values shortened here):

```json
{
  "header": {
    "alg": "ES256",
    "kid": "did:webvh:QmdVPc…:4c131dc4-…#trust-statement-issuer-int-prod-assertion-01",
    "profile_version": "swiss-profile-trust:1.0.0",
    "typ": "swiyu-non-compliance-trust-list-statement+jwt"
  },
  "payload": {
    "jti": "4ff4db70-9ad6-4a44-b562-db417a894f4b",
    "non_compliant_actors": [],
    …
  },
  "signature": "q83vEjRWeJC…"
}
```

It is for reading the content or processing it with `jq`. The signature cannot be verified from this output, because it covers the encoded header and payload exactly as received; use `--jwt` to store, pass on or verify the list.

`--jwt` prints the signed JWT as received, on one line, without any JSON around it. It is not decoded, so a malformed JWT is printed, too. The saved output can be verified later:

```
swiyu-cli trust non-compliance --jwt > list.jwt
swiyu-cli trust verify --jwt-file list.jwt
```

In both outputs, control characters are printed as JSON escape sequences (e.g. `\u001b`), so that text from the registry cannot manipulate the terminal. A well-formed JWT has none and is printed unchanged.

Up to version 0.8.0, `--raw` printed the decoded `header` and `payload`. It was replaced by `--json`, which adds `signature`.

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | The list is valid. With `--json`: it was fetched and decoded. With `--jwt`: it was fetched. |
| `1` | The list fails a check. Not with `--json` or `--jwt`, which check nothing. |
| `2` | Operational error: bad config, network failure, malformed list (except with `--jwt`), can't resolve issuer DID, can't reach status list, both `--json` and `--jwt` given, etc. |

### `swiyu-cli trust onboard`

```
swiyu-cli trust onboard [--trust-registry-api-url <url>] [--ttl <seconds>] [--dry-run]
```

Runs the API part of the SWIYU trust onboarding. The rest happens in the SWIYU Service Portal: before, the profile data, the selection of the DIDs (only uploaded, i.e. `INITIALIZED`, DIDs can be selected) and the declaration of intent; after, submitting the application. In the Sandbox the application is then checked automatically and the trust statement published within minutes.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--trust-registry-api-url <url>` | `SWIYU_TRUST_REGISTRY_API_URL` | — | Base URL of the authenticated trust registry API (`https://trust-reg-api.trust-infra.swiyu-int.admin.ch` in the Sandbox), not the public trust registry of `lookup` / `verify`. |
| `--ttl <seconds>` | — | `86400` | Validity of each proof of possession. The portal states 24 hours. |
| `--dry-run` | — | off | Fetch the challenges and create the proofs of possession, but submit nothing. |
| _(no flag)_ | see [SWIYU API credentials](#swiyu-api-credentials) | — | The trust registry credentials (`SWIYU_TRUST_REGISTRY_*`, or the generic set). The token needs the `swiyucorebusiness_trust` subscription. |

The API calls made are:

```
1. GET <api-url>/api/v1/trust/trust-onboarding-submission/proof-of-possessions
   Authorization: Bearer <access-token>

   Returns one challenge per DID selected in the portal:
   [{ "did", "nonce", "status": "NOT_SUPPLIED" | "VALID", "verifiedAt" }].
   Idempotent: repeated calls return the same nonce.

2. POST <api-url>/api/v1/trust/trust-onboarding-submission/proof-of-possessions
   Authorization: Bearer <access-token>
   Body: { "proofOfPossessions": [<jwt>, …] }

   Submits all proofs of possession in one request. The registry verifies them
   synchronously and returns the submission object; swiyu-cli reads only its `id`,
   `status`, `submittedAt` and the per-DID results, and ignores the personal data
   it also contains.
```

What `trust onboard` does:

1. Fetches the challenges. No challenge at all is an error: the DIDs have to be selected in the portal first.
2. Skips DIDs whose status is already `VALID`. For every other DID, looks up its key store entry; if any is missing, fails before creating a single proof, since the proofs must be submitted together.
3. Creates a proof of possession per DID with its assertion key, exactly as `pop create` does: `kid` from the DID's published log, `iss` = DID, `nonce` = the challenge's nonce, `exp = iat + ttl`.
4. With `--dry-run`, stops here. Otherwise submits all proofs in one request and prints the per-DID status.
5. If the submission's `status` is still `UNSUBMITTED`, says that the application must be submitted in the portal: accepting the proofs does not submit it. If a submitted DID did not come back as `VALID`, exits with an error naming it.

### `swiyu-cli trust vqps submit`

```
swiyu-cli trust vqps submit --input <file> [--did <did-or-hash>] [--out <file>] [--force]
                      [--no-wait] [--wait-timeout <seconds>] [--dry-run]
                      [--trust-registry-api-url <url>] [--trust-registry-url <url>]
```

Publishes a [verification query public statement](#verification-query-public-statement-vqps) for a verifier. The trust registry signs it with the DID of the public transparency statement issuer; no key of the verifier is needed. A published vqPS cannot be revoked, it only expires.

The verifier DID must have passed the trust onboarding.

The input file:

```json
{
  "sub": "did:webvh:QmdPxn…",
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

| Field | Rules |
|---|---|
| `sub` | The verifier DID, `did:webvh`. May be left out if `--did` is given. |
| `purpose_name`, `purpose_description` | A map with a `default` text and any number of translations, whose keys are language tags. No text may be empty. At most 40 characters per name and 1000 per description. |
| `scope` | The OpenID4VP scope by which presentation requests refer to the query. Not empty, no whitespace. |
| `query` | The DCQL query. At least one credential query, each with `id`, `format` and a non-empty `meta.vct_values`. Other members are passed on unchanged. |

It is the request body of the API without `waitForPublication`. That field and any unknown one are rejected.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--input <file>` | — | required | The content of the vqPS. |
| `--did <did-or-hash>` | — | `sub` of the file | The verifier DID. If the file has a `sub`, both must be the same DID. |
| `--out <file>` | — | — | Write the signed JWT to this file. Without it, the JWT is the last line of stdout. |
| `--force` | — | off | Overwrite an existing `--out` file. |
| `--no-wait` | — | off | Return as soon as the registry has accepted the submission. Not together with `--out` or `--wait-timeout`. |
| `--wait-timeout <seconds>` | — | `120` | How long to wait for the publication. |
| `--dry-run` | — | off | Check the file and print the request body; submit nothing. Needs no credentials. |
| `--trust-registry-api-url <url>` | `SWIYU_TRUST_REGISTRY_API_URL` | — | Base URL of the authenticated trust registry API. Required, except with `--dry-run`. |
| `--trust-registry-url <url>` | `SWIYU_TRUST_REGISTRY_URL` | — | Base URL of the public trust registry, for the check for a vqPS with the same scope. Without it, the check is skipped with a warning. |
| _(no flag)_ | see [SWIYU API credentials](#swiyu-api-credentials) | — | The trust registry credentials, as for `trust onboard`. |

What `trust vqps submit` does:

1. Reads and checks the input file, and checks that `--out` can be written. A submission cannot be undone, so nothing that can fail before it is left for later.
2. Looks for active vqPS of the DID with the same scope and warns about each on stderr. It submits nevertheless: the registry allows several, and replacing one is a good reason to submit again.
3. `POST <api-url>/api/v1/trust/vqps-submissions` with `waitForPublication: false`, and prints the submission id. If the registry waited itself, a timeout would leave the user without the id.
4. Asks for the status with `GET <api-url>/api/v1/trust/vqps-submissions/<id>` every 2 seconds until it is no longer `ACCEPTED` or `--wait-timeout` has passed. Network failures, 429 and 5xx only cause a warning and another try.
5. Checks that `sub`, `scope` and `query` of the published vqPS are the submitted ones, and writes the JWT. If `purpose_name` or `purpose_description` differ in any language, it only warns on stderr. The signature is not checked; `trust verify --jwt-file` does that.

```
Submitted vqPS for did:webvh:QmdPxn…
  submission:   f8a8ced4-d11e-4a05-ac76-57f95eba36cd (version 0)
  scope:        ch.example.shop.age_over_18.v1
  status:       PUBLICATION_SUCCEEDED
  id (jti):     07f289d5-8b1f-4604-bf72-53bdcb71ee05
  expires:      2027-06-23T10:15:00Z
JWT written to vqps.jwt
Check it with: swiyu-cli trust verify --jwt-file vqps.jwt
```

Exit codes: `0` published, or accepted with `--no-wait`; `1` any error, including a failed publication and a timeout.

### `swiyu-cli trust vqps status`

```
swiyu-cli trust vqps status --id <submission-id> [--wait] [--wait-timeout <seconds>]
                      [--out <file>] [--force] [--trust-registry-api-url <url>]
```

Shows one submission: version, status (`ACCEPTED`, `PUBLICATION_SUCCEEDED` or `PUBLICATION_FAILED`), when it was created and updated, and the `jti` and expiry of the vqPS or the reason of the failure.

`--wait` waits like `submit`, for `--wait-timeout` seconds (default `120`). `--out` writes the JWT of a published submission, e.g. after `submit --no-wait`.

Exit codes: `0` the submission was read, whatever its status; `1` on error. With `--wait` or `--out`, a submission that is not published is an error, too.

### `swiyu-cli trust vqps submissions`

```
swiyu-cli trust vqps submissions [--trust-registry-api-url <url>]
```

Lists all submissions of the business partner, the last updated first, with their status, version, id and the `jti` of the vqPS. The registry does not say which DID or scope a submission is for; `trust lookup --type verification-query` shows that for the published ones.

# Output conventions

- Normal output (key material, lists) goes to **stdout**.
- Error messages go to **stderr**.
- The process exits with code `0` on success, non-zero on failure.
- PEM is the only key output format.
- Control characters and bidirectional formatting characters in text from a server, a DID log or a JWT are shown as JSON escape sequences (`\u001b`, `\n`), so that they cannot change what the terminal displays or fake a line. `didlog show` and `didlog entry` do this only if stdout is a terminal; a pipe or a file gets the exact content.
- A response body may have at most 1 MiB, and a decompressed status list at most 16 MiB.

# Error handling

Errors are reported as a single human-readable message on stderr followed by a non-zero exit
code. No stack traces or internal details are shown to the user.

| Condition                              | Exit code | Message                                                        |
|----------------------------------------|-----------|----------------------------------------------------------------|
| Entry not found in key store           | 1         | `error: no entry found for '<hash|did>'`                       |
| Ambiguous hash prefix (future)         | 1         | `error: ambiguous hash '<hash>'`                               |
| Key store directory not accessible     | 1         | `error: cannot open key store: <io error>`                     |
| Home directory not found               | 1         | `error: cannot resolve home directory`                         |
| I/O error writing export file          | 1         | `error: cannot write '<file>': <io error>`                     |
| Wrong key type for role                | 1         | `error: --<role>-key: expected <expected> key, got <actual>`   |
| authentication and assertion keys identical | 1    | `error: --authentication-key and --assertion-key must differ`  |
| No `NOT_INITIALIZED` identifier entry  | 1         | `error: no NOT_INITIALIZED identifier entry: …; pass --allocate to create a new one (it counts against your DID quota)` |
| `--entry-id` unknown                   | 1         | `error: identifier entry <id> not found for this business partner` |
| `--entry-id` already holds a DID       | 1         | `error: identifier entry <id> is INITIALIZED (holds <did>), not NOT_INITIALIZED` |
| No SWIYU credentials configured        | 1         | `error: no SWIYU credentials for the identifier registry: set …` |
| Credential set incomplete              | 1         | `error: incomplete credential set: <var> is set but <var> is not` |
| `SWIYU_TOKEN_URL` not set              | 1         | `error: SWIYU_TOKEN_URL is not set`                            |
| Supplied access token expired, no credential set | 1 | `error: the access token in <var> expired at <time>; …`   |
| Cached refresh token rejected          | 1         | `error: refresh token rejected: …; put a new bootstrap refresh token from the portal into <var>` |
| Token cache unreadable                 | 1         | `error: token cache <path>: <reason>`                          |
| SWIYU API request failed               | 1         | `error: registry API error: HTTP <status>`                     |
| DID created locally but registry upload failed | 1 | `error: DID created and saved locally, but registry upload failed (HTTP <status>) — retry manually with the file at <path>` |
| Both `--did` and `--input` given (except `pop create`) | 2 | usage error of the argument parser                 |
| `--force` without `--out`              | 2         | usage error of the argument parser                             |
| `--did` value is neither a DID nor a 12-char hex hash | 1 | `error: '<value>' is neither a DID nor a 12-character hex hash` |
| Hash given to `--did` not in key store | 1         | `error: no entry found for '<hash>'`                           |
| HTTPS fetch failed (network/DNS/TLS)   | 1         | `error: cannot fetch '<url>': <reason>`                        |
| HTTPS response is non-2xx              | 1         | `error: '<url>' returned <status>: <body>`                     |
| Response exceeds size cap              | 1         | `error: response from '<url>' exceeds <bytes> bytes`           |
| SWIYU API response exceeds size cap    | 1 (2 for `trust lookup`, `trust verify`, `trust non-compliance` and `trust protected-issuance`) | `error: response exceeds <bytes> bytes` |
| Token endpoint response exceeds size cap | 1       | `error: cannot read the response of the token endpoint: response exceeds <bytes> bytes` |
| `trust verify`: decompressed status list exceeds size cap | 2 | `error: decompressed 'lst' exceeds <bytes> bytes` |
| Log file is not valid JSONL            | 1         | `error: '<source>': line <n>: <parse error>`                   |
| DID log entry has a field that did:webvh 1.0 does not define | 1 | `error: DID log parse error: line <n>: unknown field: <name>` |
| DID log proof has another type than `DataIntegrityProof` or another purpose than `assertionMethod` | 1 | `error: DID log failed verification: entry <n>: malformed proof: <reason>` |
| Latest DID document in the log has no `id` | 1 | `error: the DID log cannot be verified: its latest DID document has no id` |
| DID log is empty (`did rotate`, `did deactivate`, `pop create`, `pop verify`) | 1 | `error: the DID log is empty` |
| `--at` selector matches no entry       | 1         | `error: no entry matches '<selector>'`                         |
| Both `--raw` and `--pretty` given      | 2         | usage error of the argument parser                             |
| `--ttl` is zero or negative            | 1         | `error: --ttl must be a positive integer`                      |
| Role's verification method missing in latest snapshot | 1 | `error: no '<role>' verification method in latest snapshot`    |
| Both `--jwt` and `--jwt-file` given    | 2         | usage error of the argument parser                             |
| Neither `--jwt` nor `--jwt-file` given | 1         | `error: provide one of --jwt or --jwt-file`                    |
| JWT not 3 base64url parts              | 1         | `error: JWT is malformed: <reason>`                            |
| Unsupported `alg` (incl. `none`)       | 1         | `error: unsupported alg '<alg>'; expected EdDSA or ES256`      |
| `alg` and key type disagree            | 1         | `error: alg '<alg>' does not match key type <key-type>`        |
| Signature verification failed          | 1         | `error: signature verification failed`                         |
| `iss` disagrees with expected DID      | 1         | `error: payload.iss '<iss>' does not match expected '<did>'`   |
| `did:key` PoP without `--did`/`--input` | 1 | `error: the PoP is signed with a did:key, which does not prove that it belongs to the DID in payload.iss; pass --did or --input` |
| `did:key` multikey not in `parameters.updateKeys` | 1 | `error: did:key multikey is not present in the latest entry's parameters.updateKeys of '<did>'` |
| `trust lookup`: no statements (registry returned an empty `content`) | 1 | (none — empty stdout, message on stderr) |
| `trust lookup`: `--trust-registry-url` and `SWIYU_TRUST_REGISTRY_URL` both unset | 2 | `error: --trust-registry-url or SWIYU_TRUST_REGISTRY_URL is required` |
| `trust lookup`: trust registry HTTPS fetch failed | 2 | `error: transport error: <reason>` |
| `trust lookup`: trust registry returned non-`2xx` (including `404`) | 2 | `error: registry returned HTTP <status>: <body>` |
| `trust lookup`: response is not a paged list of JWT strings, or has more than 50 pages | 2 | `error: could not decode registry response: <reason>` |
| `trust lookup`: trust statement is malformed | 2 | `error: <type> #<n> is malformed: <reason>`, e.g. `identity trust statement #1` |
| `trust verify`: `--trust-issuer` and `SWIYU_TRUST_ISSUER_DID` both unset | 2 | `error: --trust-issuer or SWIYU_TRUST_ISSUER_DID is required` |
| `trust verify`: `--transparency-issuer` and `SWIYU_TRANSPARENCY_ISSUER_DID` both unset | 2 | `error: --transparency-issuer or SWIYU_TRANSPARENCY_ISSUER_DID is required to verify verification query public statements` |
| `trust verify`: none of `--did`, `--jwt`, `--jwt-file` given | 2 | `error: provide one of --did, --jwt or --jwt-file` |
| `trust verify`: `--jwt-file` cannot be read | 2 | `error: cannot read '<file>': <io error>` |
| `trust verify`: the JWT is malformed or not a supported statement type | 2 | `error: cannot verify the JWT: <reason>` |
| `trust verify`: cannot fetch the DID log of the verified DID | 2 | `error: cannot load the DID log of '<did>': <reason>` |
| `trust verify`: cannot resolve issuer DID log | 2 | `error: cannot resolve issuer DID log for '<did>': <reason>` |
| `trust verify`: the issuer DID is deactivated | 2 | `error: the DID of issuer '<did>' is deactivated; its keys are no longer valid` |
| `trust verify`: status-list HTTPS fetch failed | 2 | `error: cannot fetch status list '<url>': <reason>` |
| `trust verify`: status-list JWT malformed | 2 | `error: status list at '<url>' is malformed: <reason>` |
| `trust verify`: status list expired, not yet valid, or issued for another URL | 2 | `error: status list at '<url>' cannot be used: <reason>` |
| `trust verify`: status-list signature invalid | 2 | `error: status list signature verification failed` |
| `trust verify`: status-list bitstring decompression failed | 2 | `error: status list at '<url>' bitstring decompression failed: <reason>` |
| `trust verify`: `idx` out of range in bitstring | 2 | `error: status list idx <n> exceeds bitstring length` |
| `trust verify`: `--did` together with the JWT of a trust list | 2 | `error: a trust list is not about a DID; remove --did` |
| `trust verify`, `trust non-compliance`, `trust protected-issuance`: a trust list is malformed (not with `--jwt`) | 2 | `error: the <list> is malformed: <reason>`, e.g. `non-compliance trust list` |
| `trust verify`: the non-compliance trust list fails a check | 2 | `error: the non-compliance trust list cannot be used: <check>: <reason>` |
| `trust verify`: the protected issuance trust list cannot be fetched or fails a check | (no influence) | `warning: the protected issuance trust list is not used: <reason>` |
| `trust non-compliance`, `trust protected-issuance`: URL or issuer unset (the issuer is not needed with `--json` or `--jwt`), fetch failed, or the issuer DID or a status list cannot be used | 2 | as for `trust lookup` and `trust verify` |
| `trust non-compliance`, `trust protected-issuance`: the list fails a check | 1 | (none — verdict line on stdout) |
| `trust verify`: zero trusted identity trust statements, the DID is not active or is on the non-compliance list, or the given JWT is not valid | 1 | (none — verdict line on stdout) |
| `trust vqps`: `--trust-registry-api-url` and `SWIYU_TRUST_REGISTRY_API_URL` both unset | 1 | `error: --trust-registry-api-url or SWIYU_TRUST_REGISTRY_API_URL is required` |
| `trust vqps submit`: input file is not valid JSON, lacks a field or has an unknown one | 1 | `error: '<file>' is not the content of a vqPS: <reason>` |
| `trust vqps submit`: input file has `waitForPublication` | 1 | `error: remove 'waitForPublication' from the input file; …` |
| `trust vqps submit`: neither `--did` nor `sub` | 1 | `error: no verifier DID; provide --did or 'sub' in the input file` |
| `trust vqps submit`: `--did` and `sub` differ | 1 | `error: --did is <did>, but 'sub' in the input file is <did>` |
| `trust vqps submit`: scope is empty or has whitespace | 1 | `error: scope '<scope>' must not be empty or contain whitespace` |
| `trust vqps submit`: text too long | 1 | `error: <field> has <n> characters, more than the <max> allowed` |
| `trust vqps submit`: the registry rejected the submission | 1 | `error: registry returned HTTP <status>: <body>` |
| `trust vqps submit`: no usable answer to the submission (network failure, 5xx) | 1 | `error: <reason>; the submission may exist nevertheless, so check with 'swiyu-cli trust vqps submissions' before submitting again` |
| `trust vqps submit`, `status --wait`: not published in time | 1 | `error: submission <id> is not published after <n> seconds; keep waiting with 'swiyu-cli trust vqps status --id <id> --wait'` |
| `trust vqps submit`, `status --wait`: publication failed | 1 | `error: the publication of submission <id> failed: <reason>` |
| `trust vqps submit`: the published vqPS differs | 1 | `error: submission <id>: the <claim> of the published statement is not the submitted one` |
| `trust vqps status --out`: not published | 1 | `error: submission <id> has no published statement; its status is <status>` |
| JWT expired                            | 1         | `error: JWT expired at <iso8601> (<delta> ago)`                |
| `iat` further than 60s in the future   | 1         | `error: JWT has iat in the future (<delta> ahead)`             |
| `--nonce` mismatch                     | 1         | `error: payload.nonce '<actual>' does not match expected '<expected>'` |
| `kid` not in `authentication` or `assertionMethod` | 1 | `error: no verification method with id '<kid>' in authentication or assertionMethod of the DID document` |
| DID derived from kid disagrees with `--did`/`--input` | 1 | `error: DID '<source>' does not match kid's DID '<kid-did>'` |
| `pop create` with `--role authentication`/`assertion`, `pop verify` with `--did`/`--input`: the DID is deactivated | 1 | `error: DID '<did>' is deactivated; its keys are no longer valid` |
| `did:key` multikey decoding failed     | 1         | `error: cannot decode did:key multikey: <reason>`              |

# Logging

`tracing` and `tracing-subscriber` are used for diagnostic output. A global `--verbose` flag
controls the log level:

- **Default (no flag):** no log output. Errors are reported via `error: …` on stderr and a
  non-zero exit code, as described above.
- **`--verbose`:** enables `DEBUG`-level output to stderr. One line per meaningful step,
  prefixed with `DEBUG`.

Example:

```
$ swiyu-cli did create https://example.com/.well-known/did.jsonl \
    --authorized-key ./my-key.pem --verbose
DEBUG imported authorized Ed25519 key from ./my-key.pem
DEBUG derived authorized public key
DEBUG generated authentication P-256 key pair
DEBUG generated assertion P-256 key pair
DEBUG built genesis DID document
DEBUG derived SCID
DEBUG wrote DID log to did.jsonl
DEBUG committed keys to key store (hash: 3f7a2c91b04e)
did:webvh:Qm…:example.com
```

`--verbose` is a global flag and applies to all subcommands. For the `key` subcommands it
surfaces steps such as which directory a key was loaded from.
