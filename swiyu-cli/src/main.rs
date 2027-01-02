mod cmd;
mod oauth2;
mod swiyu;
mod terminal;
mod unix_time;

use std::error::Error;
use std::num::{NonZeroU64, ParseIntError};
use std::path::PathBuf;
use std::process;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use swiyu_core::did::DID;

use cmd::trust::TrustListKind;
use cmd::trust::show_list::{self, ShowListArgs, ShowListOutcome, ShowListOutput};
use cmd::trust::vqps::{self, VqpsError};

// The key store and crypto core live in the library crate. Re-importing them
// here puts `keystore` and `crypto` in the crate root so the `cmd` submodules
// keep resolving `crate::keystore` / `crate::crypto` unchanged.
use swiyu_cli::crypto;
use swiyu_cli::keystore::{self, DIDTarget, KeyRole, KeyStore};

#[derive(Parser)]
#[command(
    name = "swiyu-cli",
    version,
    about = "Manage did:webvh identities in the SWIYU trust infrastructure"
)]
struct Cli {
    /// Path to the key store root directory (overrides SWIYU_CLI_KEYSTORE and the default).
    #[arg(long, env = "SWIYU_CLI_KEYSTORE", global = true)]
    keystore: Option<PathBuf>,

    /// Enable DEBUG-level log output to stderr.
    #[arg(long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the DID lifecycle (create, rotate, deactivate) and list the DID spaces.
    Did {
        #[command(subcommand)]
        command: DidCommand,
    },
    /// Read a DID's log file (list, show, entry).
    Didlog {
        #[command(subcommand)]
        command: DidlogCommand,
    },
    /// Manage the key store.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Generate or verify Proof-of-Possession (PoP) JWTs.
    Pop {
        #[command(subcommand)]
        command: PopCommand,
    },
    /// Inspect or verify the SWIYU trust granted to a DID.
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
}

#[derive(Subcommand)]
enum DidCommand {
    /// Create a new DID via the SWIYU identifier registry, generate key pairs, write the initial
    /// DID log, and (unless --no-publish) publish the log to the registry.
    Create {
        #[command(flatten)]
        registry: SwiyuRegistryArgs,
        /// ID of the identifier entry (DID space) to use. Default: the oldest entry that holds no
        /// DID yet.
        #[arg(long, conflicts_with = "allocate")]
        entry_id: Option<String>,
        /// Create a new identifier entry instead of using an existing one. Each new entry counts
        /// against the business partner's DID quota.
        #[arg(long)]
        allocate: bool,
        /// Path to write the initial DID log (default: did.jsonl in the current directory).
        #[arg(long, default_value = "did.jsonl")]
        out: PathBuf,
        /// Allow `--out` to overwrite an existing file.
        #[arg(long)]
        force: bool,
        /// Existing Ed25519 private key to use for the authorized role (PEM). Generated if omitted.
        #[arg(long)]
        authorized_key: Option<PathBuf>,
        /// Existing P-256 private key to use for the authentication role (PEM). Generated if
        /// omitted.
        #[arg(long)]
        authentication_key: Option<PathBuf>,
        /// Existing P-256 private key to use for the assertion role (PEM). Generated if omitted.
        #[arg(long)]
        assertion_key: Option<PathBuf>,
        #[command(flatten)]
        next_keys: NextKeyOptions,
    },
    /// Append a new entry to an existing DID log, rotating one or more keys.
    Rotate {
        #[command(flatten)]
        source: DidOrInputArgs,
        /// Generate fresh keys for the named role(s). Repeatable. Values: authorized,
        /// authentication, assertion, all.
        #[arg(long, value_enum)]
        role: Vec<cmd::did::RotateRole>,
        /// Existing Ed25519 private key to install as the new authorized key (PEM). With key
        /// pre-rotation: the prepared next key, which signs the new entry.
        #[arg(long)]
        authorized_key: Option<PathBuf>,
        /// Existing P-256 private key to install as the new authentication key (PEM).
        #[arg(long)]
        authentication_key: Option<PathBuf>,
        /// Existing P-256 private key to install as the new assertion key (PEM).
        #[arg(long)]
        assertion_key: Option<PathBuf>,
        #[command(flatten)]
        next_keys: NextKeyOptions,
        /// Stop using key pre-rotation.
        #[arg(long, conflicts_with_all = ["next_key_out", "next_public_key"])]
        end_pre_rotation: bool,
        /// Write the full updated log to this file. With --input or the default `did.jsonl`, the
        /// source file is updated in place if --out is omitted; with --did the new log is not
        /// written locally unless --out is given (persistence is via registry publish).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Allow `--out` to overwrite an existing file.
        #[arg(long, requires = "out")]
        force: bool,
        #[command(flatten)]
        registry: SwiyuRegistryArgs,
    },
    /// Mark a DID as deactivated by appending a final entry to its log.
    Deactivate {
        #[command(flatten)]
        source: DidOrInputArgs,
        /// The prepared next key of a DID with key pre-rotation (Ed25519 private key, PEM), which
        /// signs the deactivation.
        #[arg(long)]
        authorized_key: Option<PathBuf>,
        /// Write the full updated log to this file. With --input or the default `did.jsonl`, the
        /// source file is updated in place if --out is omitted; with --did the new log is not
        /// written locally unless --out is given (persistence is via registry publish).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Allow `--out` to overwrite an existing file.
        #[arg(long, requires = "out")]
        force: bool,
        #[command(flatten)]
        registry: SwiyuRegistryArgs,
    },
    /// List the DID spaces (identifier entries) of the business partner and the DIDs they hold.
    Spaces {
        #[command(flatten)]
        registry: IdentifierRegistryArgs,
    },
}

#[derive(Subcommand)]
enum PopCommand {
    /// Create a Proof of Possession (PoP) JWT signed with one of the DID's keys. A deactivated DID
    /// is refused, except with --role authorized, which does not read the DID log.
    Create {
        /// Full DID string or 12-character BLAKE3 hash.
        #[arg(long, required = true)]
        did: DIDTarget,
        /// Local DID log to take the key id (`kid`) from. Default: fetch the DID's published log
        /// over HTTPS. Not needed for --role authorized.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Which key to sign the PoP with.
        #[arg(long, value_enum, default_value = "assertion")]
        role: Role,
        /// Nonce embedded in the JWT. If omitted, a 128-bit random nonce is generated and printed
        /// to stderr.
        #[arg(long)]
        nonce: Option<String>,
        /// Validity in seconds from now, at least 1. The default of 24 hours matches the PoPs the
        /// DID Toolbox creates for the SWIYU Trust Registry.
        #[arg(long, default_value = "86400")]
        ttl: NonZeroU64,
        /// Snapshot version (defaults to latest).
        #[arg(long)]
        version: Option<u32>,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Verify a Proof of Possession (PoP) JWT against a DID's keys. A PoP signed with the
    /// authorized key needs --did or --input.
    Verify {
        /// The JWT to verify, passed inline.
        #[arg(long, conflicts_with = "jwt_file")]
        jwt: Option<String>,
        /// Path to a file containing the JWT.
        #[arg(long)]
        jwt_file: Option<PathBuf>,
        #[command(flatten)]
        source: DidOrInputArgs,
        /// Expected nonce; if given, payload.nonce must match exactly. Without it, a replayed PoP
        /// is not detected.
        #[arg(long)]
        nonce: Option<String>,
        /// Skip the `exp` freshness check.
        #[arg(long)]
        allow_expired: bool,
    },
}

/// Shared options of `did create` and `did rotate` for key pre-rotation.
#[derive(Args)]
struct NextKeyOptions {
    /// Use key pre-rotation: generate the next authorized key, publish its hash and write the
    /// private key to this new file (PEM). Keep the file safe and apart from the key store. Without
    /// it, the DID can neither be changed nor deactivated. Repeatable: each file gets its own key,
    /// and any one of them can be used next.
    #[arg(long)]
    next_key_out: Vec<PathBuf>,
    /// Use key pre-rotation with a next key generated elsewhere: file with its Ed25519 public key
    /// (PEM), whose hash is published. Repeatable, e.g. for a spare key.
    #[arg(long)]
    next_public_key: Vec<PathBuf>,
}

impl From<NextKeyOptions> for cmd::did::NextKeyArgs {
    fn from(options: NextKeyOptions) -> Self {
        Self {
            key_outs: options.next_key_out,
            public_keys: options.next_public_key,
        }
    }
}

/// Shared `--no-publish`, `--partner-id`, `--registry-url` options for the
/// subcommands that publish to the SWIYU identifier registry.
#[derive(Args)]
struct SwiyuRegistryArgs {
    /// Skip the registry update; produce only the local files.
    #[arg(long)]
    no_publish: bool,
    #[command(flatten)]
    registry: IdentifierRegistryArgs,
}

/// Shared `--partner-id`, `--registry-url` options for the subcommands that
/// interact with the SWIYU identifier registry.
#[derive(Args)]
struct IdentifierRegistryArgs {
    /// SWIYU business partner ID (overrides SWIYU_PARTNER_ID).
    #[arg(long, env = "SWIYU_PARTNER_ID", value_parser = parse_partner_id)]
    partner_id: Option<String>,
    /// SWIYU identifier registry base URL (overrides SWIYU_IDENTIFIER_REGISTRY_URL).
    #[arg(long, env = "SWIYU_IDENTIFIER_REGISTRY_URL", value_parser = parse_https_url)]
    registry_url: Option<String>,
}

/// Shared `--did` / `--input` mutex pair for subcommands that load a DID log,
/// either by resolving a DID over HTTPS or by reading a local JSONL file.
#[derive(Args)]
struct DidOrInputArgs {
    /// Full DID string or 12-character BLAKE3 hash; resolved to an HTTPS URL and fetched.
    #[arg(long, conflicts_with = "input")]
    did: Option<DIDTarget>,
    /// Local DID log file (defaults to `did.jsonl`).
    #[arg(long)]
    input: Option<PathBuf>,
}

/// Shared `--out` / `--force` options for the subcommands that print their output to stdout by
/// default.
#[derive(Args)]
struct OutputArgs {
    /// Write the output to this file instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Allow `--out` to overwrite an existing file.
    #[arg(long, requires = "out")]
    force: bool,
}

#[derive(Subcommand)]
enum DidlogCommand {
    /// List every entry in the DID log, one row per entry.
    List {
        #[command(flatten)]
        source: DidOrInputArgs,
    },
    /// Output the full DID log.
    Show {
        #[command(flatten)]
        source: DidOrInputArgs,
        #[command(flatten)]
        output: OutputArgs,
        /// Force raw JSONL output (default with `--out`).
        #[arg(long, conflicts_with = "pretty")]
        raw: bool,
        /// Force pretty-printed output (default to stdout).
        #[arg(long)]
        pretty: bool,
    },
    /// Output a single entry from the DID log.
    Entry {
        #[command(flatten)]
        source: DidOrInputArgs,
        /// Entry selector: `latest` (default) or a 1-based numeric index.
        #[arg(long, default_value = "latest")]
        at: cmd::didlog::Selector,
        #[command(flatten)]
        output: OutputArgs,
        /// Force raw JSONL output (default with `--out`).
        #[arg(long, conflicts_with = "pretty")]
        raw: bool,
        /// Force pretty-printed output (default to stdout).
        #[arg(long)]
        pretty: bool,
    },
}

#[derive(Subcommand)]
enum TrustCommand {
    /// Look up the statements the SWIYU trust registry holds for a DID and display them, without
    /// verifying them.
    Lookup {
        /// Subject DID — full DID string or 12-character BLAKE3 hash.
        #[arg(long, required = true)]
        did: DIDTarget,
        /// Only statements of this type. Repeatable. Default: all types.
        #[arg(long = "type", value_enum)]
        statement_types: Vec<cmd::trust::StatementType>,
        /// Only verification query public statements with this OpenID4VP scope. Other statement
        /// types are not affected.
        #[arg(long)]
        scope: Option<String>,
        /// Also look up statements that are not active anymore, e.g. expired ones.
        #[arg(long)]
        include_inactive: bool,
        /// Base URL of the SWIYU trust registry.
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_URL", value_parser = parse_https_url)]
        trust_registry_url: Option<String>,
        /// Print the statements as received instead of a human-readable summary: a JSON object with
        /// one array of JWTs per statement type.
        #[arg(long)]
        raw: bool,
    },
    /// Verify the statements the SWIYU trust registry holds for a DID and check the non-compliance
    /// list, or verify a single statement or trust list given as JWT.
    Verify {
        /// Subject DID — full DID string or 12-character BLAKE3 hash. With --jwt or --jwt-file: the
        /// DID the statement must be about.
        #[arg(long)]
        did: Option<DIDTarget>,
        /// Verify this statement or trust list instead of those in the trust registry.
        #[arg(long, conflicts_with = "jwt_file")]
        jwt: Option<String>,
        /// Verify the statement or trust list in this file instead of those in the trust registry.
        #[arg(long)]
        jwt_file: Option<PathBuf>,
        /// Consider only the verification query public statements with this OpenID4VP scope for the
        /// trust marker Transparent Verification.
        #[arg(long, conflicts_with_all = ["jwt", "jwt_file"])]
        scope: Option<String>,
        /// Base URL of the SWIYU trust registry.
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_URL", value_parser = parse_https_url)]
        trust_registry_url: Option<String>,
        /// DID of the SWIYU trust statement issuer. Every statement except the verification query
        /// public statements must be signed by it (the DID in its `kid`), and so must the status
        /// list the statement points to.
        #[arg(long, env = "SWIYU_TRUST_ISSUER_DID")]
        trust_issuer: Option<DID>,
        /// DID of the SWIYU public transparency statement issuer. Every verification query public
        /// statement must be signed by it.
        #[arg(long, env = "SWIYU_TRANSPARENCY_ISSUER_DID")]
        transparency_issuer: Option<DID>,
    },
    /// Fetch, verify and show the non-compliance trust list: the actors known to break the rules of
    /// the ecosystem, and why. The list covers the whole ecosystem, not one DID; to check a DID
    /// against it, use `trust verify`.
    NonCompliance(TrustListOptions),
    /// Fetch, verify and show the protected issuance trust list: the protected credential types,
    /// which only an authorized issuer may issue. The list covers the whole ecosystem, not one DID;
    /// for the authorizations of a DID, use `trust lookup` or `trust verify`.
    ProtectedIssuance(TrustListOptions),
    /// Trust onboarding: fetch a challenge for each DID selected in the SWIYU Service Portal, sign
    /// a proof of possession per DID with its assertion key, and submit them all in one request.
    /// The application itself is still submitted in the portal.
    Onboard {
        /// Base URL of the authenticated SWIYU trust registry API (not the public trust registry).
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_API_URL", value_parser = parse_https_url)]
        trust_registry_api_url: Option<String>,
        /// Validity of each proof of possession in seconds. The Trust Registry expects 24 hours.
        #[arg(long, default_value = "86400")]
        ttl: NonZeroU64,
        /// Fetch the challenges and create the proofs of possession, but do not submit them.
        #[arg(long)]
        dry_run: bool,
    },
    /// Publish verification query public statements (vqPS): what a verifier asks holders for, and
    /// why.
    Vqps {
        #[command(subcommand)]
        command: VqpsCommand,
    },
}

#[derive(Args)]
struct TrustListOptions {
    /// Base URL of the SWIYU trust registry.
    #[arg(long, env = "SWIYU_TRUST_REGISTRY_URL", value_parser = parse_https_url)]
    trust_registry_url: Option<String>,
    /// DID of the SWIYU trust statement issuer, which must have signed the list. Not needed with
    /// --json or --jwt.
    #[arg(long, env = "SWIYU_TRUST_ISSUER_DID")]
    trust_issuer: Option<DID>,
    /// Print the decoded JWT of the list as JSON, without verifying it.
    ///
    /// The JSON object has the parts `header`, `payload` and `signature`. It is for reading the
    /// content or processing it with `jq`. The signature cannot be verified from this output,
    /// because it covers the encoded header and payload exactly as received; use --jwt to store,
    /// pass on or verify the list.
    #[arg(long, conflicts_with = "jwt")]
    json: bool,
    /// Print the signed JWT of the list as received, without verifying it.
    ///
    /// Use it to store, pass on or verify the list: save the output to a file and check it with
    /// `trust verify --jwt-file <FILE>`. Takes no value: it selects the output, unlike
    /// `trust verify --jwt <JWT>`, which takes a JWT as input.
    #[arg(long)]
    jwt: bool,
}

impl TrustListOptions {
    fn output(&self) -> ShowListOutput {
        if self.json {
            ShowListOutput::Json
        } else if self.jwt {
            ShowListOutput::Jwt
        } else {
            ShowListOutput::Verified
        }
    }
}

#[derive(Subcommand)]
enum VqpsCommand {
    /// Submit a vqPS and wait until the trust registry has signed and published it. A published
    /// vqPS cannot be revoked; it only expires.
    Submit {
        /// JSON file with the content of the vqPS: sub, purpose_name, purpose_description, scope
        /// and query.
        #[arg(long)]
        input: PathBuf,
        /// Verifier DID — full DID string or 12-character BLAKE3 hash. Default: `sub` of the input
        /// file. If the file has a `sub`, both must be the same DID.
        #[arg(long)]
        did: Option<DIDTarget>,
        #[command(flatten)]
        output: OutputArgs,
        /// Do not wait for the publication; print the submission id for `trust vqps status`.
        #[arg(long, conflicts_with_all = ["out", "wait_timeout"])]
        no_wait: bool,
        /// How long to wait for the publication, in seconds.
        #[arg(long, default_value = "120", value_parser = parse_seconds)]
        wait_timeout: Duration,
        /// Check the input file and print the request, but do not submit it.
        #[arg(long)]
        dry_run: bool,
        /// Base URL of the authenticated SWIYU trust registry API (not the public trust registry).
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_API_URL", value_parser = parse_https_url)]
        trust_registry_api_url: Option<String>,
        /// Base URL of the public SWIYU trust registry, to warn about an active vqPS with the same
        /// scope.
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_URL", value_parser = parse_https_url)]
        trust_registry_url: Option<String>,
    },
    /// Show a submission.
    Status {
        /// Id of the submission.
        #[arg(long, value_parser = parse_submission_id)]
        id: String,
        /// Wait until the submission is published or has failed.
        #[arg(long)]
        wait: bool,
        /// How long to wait with --wait, in seconds.
        #[arg(long, default_value = "120", value_parser = parse_seconds, requires = "wait")]
        wait_timeout: Duration,
        /// Write the signed JWT to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Allow `--out` to overwrite an existing file.
        #[arg(long, requires = "out")]
        force: bool,
        /// Base URL of the authenticated SWIYU trust registry API (not the public trust registry).
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_API_URL", value_parser = parse_https_url)]
        trust_registry_api_url: Option<String>,
    },
    /// List all submissions of the business partner, the last updated first.
    Submissions {
        /// Base URL of the authenticated SWIYU trust registry API (not the public trust registry).
        #[arg(long, env = "SWIYU_TRUST_REGISTRY_API_URL", value_parser = parse_https_url)]
        trust_registry_api_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeyCommand {
    /// List all entries in the key store.
    List,
    /// List the snapshot versions stored for one DID.
    Versions {
        /// Full DID string or 12-character BLAKE3 hash.
        #[arg(long, required = true)]
        did: DIDTarget,
    },
    /// Display public key(s) for an entry.
    Show {
        /// Full DID string or 12-character BLAKE3 hash.
        #[arg(long, required = true)]
        did: DIDTarget,
        /// Show only the key for this role; omit to show all three.
        #[arg(long)]
        role: Option<Role>,
        /// Snapshot version (defaults to latest).
        #[arg(long)]
        version: Option<u32>,
    },
    /// Export a key to a file in PEM format.
    Export {
        /// Full DID string or 12-character BLAKE3 hash.
        #[arg(long, required = true)]
        did: DIDTarget,
        /// The key role to export.
        #[arg(long, required = true)]
        role: Role,
        /// Output file path.
        #[arg(long, required = true)]
        out: PathBuf,
        /// Allow `--out` to overwrite an existing file.
        #[arg(long)]
        force: bool,
        /// Export the private key (default: exports the public key).
        #[arg(long)]
        private: bool,
        /// Snapshot version (defaults to latest).
        #[arg(long)]
        version: Option<u32>,
    },
}

/// A key role, for use as a CLI argument.
#[derive(Clone, ValueEnum)]
enum Role {
    Authorized,
    Authentication,
    Assertion,
}

impl From<Role> for KeyRole {
    fn from(r: Role) -> KeyRole {
        match r {
            Role::Authorized => KeyRole::Authorized,
            Role::Authentication => KeyRole::Authentication,
            Role::Assertion => KeyRole::Assertion,
        }
    }
}

fn main() {
    let cli = Cli::parse();

    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_target(false)
            .without_time()
            .init();
    }

    if let Err(e) = run(cli) {
        eprintln!("error: {}", terminal::escape(&e.to_string()));
        process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    let store = match cli.keystore {
        Some(path) => KeyStore::open_or_create(&path)?,
        None => KeyStore::open_default()?,
    };
    match cli.command {
        Command::Did { command } => match command {
            DidCommand::Create {
                registry:
                    SwiyuRegistryArgs {
                        no_publish,
                        registry:
                            IdentifierRegistryArgs {
                                partner_id,
                                registry_url,
                            },
                    },
                entry_id,
                allocate,
                out,
                force,
                authorized_key,
                authentication_key,
                assertion_key,
                next_keys,
            } => cmd::did::cmd_create(
                &store,
                cmd::did::CreateArgs {
                    log_url: None,
                    partner_id,
                    registry_url,
                    entry_id,
                    allocate,
                    no_publish,
                    out,
                    force,
                    authorized_key,
                    authentication_key,
                    assertion_key,
                    next_keys: next_keys.into(),
                },
            )
            .map_err(|e| e.into()),
            DidCommand::Rotate {
                source: DidOrInputArgs { did, input },
                role,
                authorized_key,
                authentication_key,
                assertion_key,
                next_keys,
                end_pre_rotation,
                out,
                force,
                registry:
                    SwiyuRegistryArgs {
                        no_publish,
                        registry:
                            IdentifierRegistryArgs {
                                partner_id,
                                registry_url,
                            },
                    },
            } => cmd::did::cmd_rotate(
                &store,
                cmd::did::RotateArgs {
                    log: cmd::did::LogUpdateArgs {
                        did,
                        input,
                        out,
                        force,
                        no_publish,
                        partner_id,
                        registry_url,
                    },
                    rotate: role,
                    authorized_key,
                    authentication_key,
                    assertion_key,
                    next_keys: next_keys.into(),
                    end_pre_rotation,
                },
            )
            .map_err(|e| e.into()),
            DidCommand::Deactivate {
                source: DidOrInputArgs { did, input },
                authorized_key,
                out,
                force,
                registry:
                    SwiyuRegistryArgs {
                        no_publish,
                        registry:
                            IdentifierRegistryArgs {
                                partner_id,
                                registry_url,
                            },
                    },
            } => cmd::did::cmd_deactivate(
                &store,
                cmd::did::DeactivateArgs {
                    log: cmd::did::LogUpdateArgs {
                        did,
                        input,
                        out,
                        force,
                        no_publish,
                        partner_id,
                        registry_url,
                    },
                    authorized_key,
                },
            )
            .map_err(|e| e.into()),
            DidCommand::Spaces {
                registry:
                    IdentifierRegistryArgs {
                        partner_id,
                        registry_url,
                    },
            } => cmd::did::cmd_spaces(partner_id, registry_url).map_err(|e| e.into()),
        },
        Command::Didlog { command } => match command {
            DidlogCommand::List {
                source: DidOrInputArgs { did, input },
            } => cmd::didlog::cmd_list(&store, cmd::didlog::ListArgs { did, input })
                .map_err(|e| e.into()),
            DidlogCommand::Show {
                source: DidOrInputArgs { did, input },
                output: OutputArgs { out, force },
                raw,
                pretty,
            } => cmd::didlog::cmd_show(
                &store,
                cmd::didlog::ShowArgs {
                    did,
                    input,
                    out,
                    force,
                    raw,
                    pretty,
                },
            )
            .map_err(|e| e.into()),
            DidlogCommand::Entry {
                source: DidOrInputArgs { did, input },
                at,
                output: OutputArgs { out, force },
                raw,
                pretty,
            } => cmd::didlog::cmd_entry(
                &store,
                cmd::didlog::EntryArgs {
                    did,
                    input,
                    at,
                    out,
                    force,
                    raw,
                    pretty,
                },
            )
            .map_err(|e| e.into()),
        },
        Command::Key { command } => match command {
            KeyCommand::List => cmd::key::cmd_list(&store).map_err(|e| e.into()),
            KeyCommand::Versions { did } => {
                cmd::key::cmd_versions(&store, &did).map_err(|e| e.into())
            }
            KeyCommand::Show { did, role, version } => {
                cmd::key::cmd_show(&store, &did, role.map(Into::into), version)
                    .map_err(|e| e.into())
            }
            KeyCommand::Export {
                did,
                role,
                out,
                force,
                private,
                version,
            } => cmd::key::cmd_export(&store, &did, role.into(), out, private, version, force)
                .map_err(|e| e.into()),
        },
        Command::Pop { command } => match command {
            PopCommand::Create {
                did,
                input,
                role,
                nonce,
                ttl,
                version,
                output: OutputArgs { out, force },
            } => cmd::pop::cmd_create_pop(
                &store,
                cmd::pop::CreatePopArgs {
                    did,
                    input,
                    role: role.into(),
                    nonce,
                    ttl,
                    version,
                    out,
                    force,
                },
            )
            .map_err(|e| e.into()),
            PopCommand::Verify {
                jwt,
                jwt_file,
                source: DidOrInputArgs { did, input },
                nonce,
                allow_expired,
            } => cmd::pop::cmd_verify_pop(
                &store,
                cmd::pop::VerifyPopArgs {
                    jwt,
                    jwt_file,
                    did,
                    input,
                    nonce,
                    allow_expired,
                },
            )
            .map_err(|e| e.into()),
        },
        Command::Trust { command } => match command {
            TrustCommand::Lookup {
                did,
                statement_types,
                scope,
                include_inactive,
                trust_registry_url,
                raw,
            } => match cmd::trust::lookup::cmd_lookup(
                &store,
                cmd::trust::lookup::LookupArgs {
                    did,
                    statement_types,
                    scope,
                    include_inactive,
                    trust_registry_url,
                    raw,
                },
            ) {
                Ok(cmd::trust::lookup::LookupOutcome::Found) => Ok(()),
                Ok(cmd::trust::lookup::LookupOutcome::NoStatements) => process::exit(1),
                Err(e) => {
                    eprintln!("error: {}", terminal::escape(&e.to_string()));
                    process::exit(2);
                }
            },
            TrustCommand::Verify {
                did,
                jwt,
                jwt_file,
                scope,
                trust_registry_url,
                trust_issuer,
                transparency_issuer,
            } => match cmd::trust::verify::cmd_verify(
                &store,
                cmd::trust::verify::VerifyArgs {
                    did,
                    jwt,
                    jwt_file,
                    scope,
                    trust_registry_url,
                    trust_issuer,
                    transparency_issuer,
                },
            ) {
                Ok(cmd::trust::verify::VerifyOutcome::Trusted) => Ok(()),
                Ok(cmd::trust::verify::VerifyOutcome::Untrusted) => process::exit(1),
                Err(e) => {
                    eprintln!("error: {}", terminal::escape(&e.to_string()));
                    process::exit(2);
                }
            },
            TrustCommand::NonCompliance(options) => {
                run_show_list(TrustListKind::NonCompliance, options)
            }
            TrustCommand::ProtectedIssuance(options) => {
                run_show_list(TrustListKind::ProtectedIssuance, options)
            }
            TrustCommand::Onboard {
                trust_registry_api_url,
                ttl,
                dry_run,
            } => cmd::trust::onboard::cmd_onboard(
                &store,
                cmd::trust::onboard::OnboardArgs {
                    trust_registry_api_url,
                    ttl,
                    dry_run,
                },
            )
            .map_err(|e| e.into()),
            TrustCommand::Vqps { command } => run_vqps(&store, command).map_err(|e| e.into()),
        },
    }
}

fn run_show_list(kind: TrustListKind, options: TrustListOptions) -> Result<(), Box<dyn Error>> {
    let output = options.output();
    match show_list::cmd_show_list(ShowListArgs {
        kind,
        trust_registry_url: options.trust_registry_url,
        trust_issuer: options.trust_issuer,
        output,
    }) {
        Ok(ShowListOutcome::Valid | ShowListOutcome::Fetched) => Ok(()),
        Ok(ShowListOutcome::Invalid) => process::exit(1),
        Err(e) => {
            eprintln!("error: {}", terminal::escape(&e.to_string()));
            process::exit(2);
        }
    }
}

fn run_vqps(store: &KeyStore, command: VqpsCommand) -> Result<(), VqpsError> {
    match command {
        VqpsCommand::Submit {
            input,
            did,
            output: OutputArgs { out, force },
            no_wait,
            wait_timeout,
            dry_run,
            trust_registry_api_url,
            trust_registry_url,
        } => vqps::submit::cmd_submit(
            store,
            vqps::submit::SubmitArgs {
                input,
                did,
                out,
                force,
                wait_timeout: if no_wait { None } else { Some(wait_timeout) },
                dry_run,
                trust_registry_api_url,
                trust_registry_url,
            },
        ),
        VqpsCommand::Status {
            id,
            wait,
            wait_timeout,
            out,
            force,
            trust_registry_api_url,
        } => vqps::status::cmd_status(vqps::status::StatusArgs {
            id,
            wait_timeout: if wait { Some(wait_timeout) } else { None },
            out,
            force,
            trust_registry_api_url,
        }),
        VqpsCommand::Submissions {
            trust_registry_api_url,
        } => vqps::status::cmd_submissions(trust_registry_api_url),
    }
}

fn parse_seconds(s: &str) -> Result<Duration, ParseIntError> {
    s.parse().map(Duration::from_secs)
}

fn parse_submission_id(s: &str) -> Result<String, String> {
    if is_uuid(s) {
        Ok(s.to_string())
    } else {
        Err(format!("not a valid UUID: '{s}'"))
    }
}

fn parse_partner_id(s: &str) -> Result<String, String> {
    if s.is_empty() {
        Err("required — provide --partner-id or set SWIYU_PARTNER_ID".to_string())
    } else if is_uuid(s) {
        Ok(s.to_string())
    } else {
        Err(format!("not a valid UUID: '{s}'"))
    }
}

fn parse_https_url(s: &str) -> Result<String, String> {
    if s.is_empty() {
        Err("required (value is empty)".to_string())
    } else if is_https_url(s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "must use https:// scheme and have a non-empty host: '{s}'"
        ))
    }
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    let mut hex_positions = (0..36).filter(|&i| ![8, 13, 18, 23].contains(&i));
    let dash_positions = [8usize, 13, 18, 23];
    dash_positions.iter().all(|&i| b[i] == b'-') && hex_positions.all(|i| b[i].is_ascii_hexdigit())
}

pub(crate) fn is_https_url(s: &str) -> bool {
    s.strip_prefix("https://")
        .map(|rest| !rest.split('/').next().unwrap_or("").is_empty())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn version_flag_prints_the_crate_version() {
        let error = Cli::try_parse_from(["swiyu-cli", "--version"])
            .err()
            .unwrap();

        assert_eq!(error.kind(), ErrorKind::DisplayVersion);
        assert_eq!(
            error.to_string(),
            format!("swiyu-cli {}\n", env!("CARGO_PKG_VERSION"))
        );
    }

    fn parses(arguments: &str) -> bool {
        Cli::try_parse_from(arguments.split(' ')).is_ok()
    }

    #[test]
    fn force_needs_out() {
        for command in [
            "did rotate",
            "did deactivate",
            "didlog show",
            "didlog entry",
            "pop create --did 0a1b2c3d4e5f",
            "trust vqps submit --input vqps.json",
            "trust vqps status --id f8a8ced4-d11e-4a05-ac76-57f95eba36cd",
        ] {
            let command = format!("swiyu-cli {command}");
            assert!(
                parses(&format!("{command} --out file --force")),
                "{command}"
            );
            assert!(!parses(&format!("{command} --force")), "{command}");
        }
    }

    // The commands rely on this check and do not repeat it.
    #[test]
    fn options_that_exclude_each_other() {
        let did = "did:webvh:QmAbc123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com";
        for command in [
            "did rotate",
            "did deactivate",
            "didlog list",
            "didlog show",
            "didlog entry",
            "pop verify --jwt a.b.c",
        ] {
            let command = format!("swiyu-cli {command}");
            assert!(parses(&format!("{command} --did {did}")), "{command}");
            assert!(parses(&format!("{command} --input did.jsonl")), "{command}");
            assert!(
                !parses(&format!("{command} --did {did} --input did.jsonl")),
                "{command}"
            );
        }
        for command in ["didlog show", "didlog entry"] {
            assert!(!parses(&format!("swiyu-cli {command} --raw --pretty")));
        }
        for command in ["pop verify", "trust verify"] {
            assert!(!parses(&format!(
                "swiyu-cli {command} --jwt a.b.c --jwt-file pop.jwt"
            )));
        }
    }

    #[test]
    fn vqps_options_that_exclude_or_need_each_other() {
        let submit = "swiyu-cli trust vqps submit --input vqps.json";
        assert!(parses(submit));
        assert!(parses(&format!("{submit} --no-wait")));
        assert!(!parses(&format!("{submit} --no-wait --out vqps.jwt")));
        assert!(!parses(&format!("{submit} --no-wait --wait-timeout 5")));

        let status = "swiyu-cli trust vqps status --id f8a8ced4-d11e-4a05-ac76-57f95eba36cd";
        assert!(parses(status));
        assert!(parses(&format!("{status} --wait --wait-timeout 5")));
        assert!(!parses(&format!("{status} --wait-timeout 5")));
        assert!(!parses("swiyu-cli trust vqps status --id ../other"));
    }

    #[test]
    fn each_trust_list_has_its_own_command() {
        for list in ["non-compliance", "protected-issuance"] {
            let command = format!("swiyu-cli trust {list}");
            assert!(parses(&command));
            assert!(parses(&format!(
                "{command} --trust-registry-url https://trust-reg.example.com"
            )));
            assert!(!parses(&format!("{command} other")));
        }
        assert!(!parses("swiyu-cli trust lists"));
    }

    fn trust_list_output(arguments: &str) -> Result<ShowListOutput, ErrorKind> {
        let cli = Cli::try_parse_from(arguments.split(' ')).map_err(|error| error.kind())?;
        match cli.command {
            Command::Trust {
                command:
                    TrustCommand::NonCompliance(options) | TrustCommand::ProtectedIssuance(options),
            } => Ok(options.output()),
            _ => panic!("not a trust list command: {arguments}"),
        }
    }

    #[test]
    fn output_flags_of_the_trust_lists() {
        for list in ["non-compliance", "protected-issuance"] {
            let command = format!("swiyu-cli trust {list}");
            let output = |flags: &str| trust_list_output(&format!("{command}{flags}"));

            assert_eq!(output(""), Ok(ShowListOutput::Verified));
            assert_eq!(output(" --json"), Ok(ShowListOutput::Json));
            assert_eq!(output(" --jwt"), Ok(ShowListOutput::Jwt));
            assert_eq!(output(" --json --jwt"), Err(ErrorKind::ArgumentConflict));
            assert_eq!(output(" --jwt --json"), Err(ErrorKind::ArgumentConflict));
            assert_eq!(
                output(" --jwt e30.e30.e30"),
                Err(ErrorKind::UnknownArgument)
            );
            assert_eq!(output(" --raw"), Err(ErrorKind::UnknownArgument));
        }
    }
}
