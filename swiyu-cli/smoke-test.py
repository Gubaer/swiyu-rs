#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Smoke test: runs the real swiyu-cli against the SWIYU Sandbox.

Without options, it runs the commands that read public data and need no login.

With --lifecycle, it also logs in, creates a DID, rotates its keys and deactivates it. Every such
run USES UP ONE DID SPACE of the business partner for good. It needs SWIYU_PARTNER_ID and the login
variables described in swiyu-cli/.env.example.

The configuration comes from the environment only. To use an .env file, let uv load it:

    uv run --env-file swiyu-cli/.env swiyu-cli/smoke-test.py --lifecycle
"""

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

# The public values of the Sandbox, as in .env.example. The environment can override them.
SANDBOX_SETTINGS = {
    "SWIYU_IDENTIFIER_REGISTRY_URL": "https://identifier-reg-api.trust-infra.swiyu-int.admin.ch",
    "SWIYU_TRUST_REGISTRY_URL": "https://trust-reg.trust-infra.swiyu-int.admin.ch",
    "SWIYU_TRUST_REGISTRY_API_URL": "https://trust-reg-api.trust-infra.swiyu-int.admin.ch",
    "SWIYU_TRUST_ISSUER_DID": (
        "did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5"
        ":identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did"
        ":4c131dc4-ced1-454b-bbd4-9401c7512e37"
    ),
    "SWIYU_TRANSPARENCY_ISSUER_DID": (
        "did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp"
        ":identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did"
        ":5e5de412-0e7d-4982-a0ed-bd55a0f25a04"
    ),
    "SWIYU_TOKEN_URL": (
        "https://keymanager-prd.api.admin.ch/keycloak/realms/APIGW/protocol/openid-connect/token"
    ),
}

# The "Beta Credential Service" of the Sandbox, which has an identity trust statement.
DEFAULT_KNOWN_DID = (
    "did:webvh:QmdPxnNc9MzGYZ6qcHuvi8YpDVYWW7mmefnCTPcKapNEL5"
    ":identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did"
    ":5f8a3c95-1772-4ebf-ada0-c88bafb258e1"
)

# Only for a program that hangs; its own HTTP timeouts are much shorter. Stopping it while it
# refreshes the login would lose the new refresh token.
TIMEOUT_SECONDS = 300

ERROR_LINES_SHOWN = 20

ROLES = ["authorized", "authentication", "assertion"]

SECRET_VARIABLE_ENDINGS = (
    "_CUSTOMER_KEY",
    "_CUSTOMER_SECRET",
    "_BOOTSTRAP_REFRESH_TOKEN",
    "_ACCESS_TOKEN",
)


class CheckFailed(Exception):
    """A check did not give the expected result. The message says why."""


@dataclass
class CommandResult:
    arguments: tuple
    exit_code: int | None  # None: the program did not start or did not finish in time.
    stdout: str
    stderr: str


@dataclass
class CheckOutcome:
    passed: bool = False


def main():
    options = parse_options()
    # A character that the terminal cannot show must not stop the script.
    sys.stdout.reconfigure(errors="replace")

    program = find_program(options.swiyu_cli)
    if program is None:
        return 1

    smoke_test = SmokeTest(program, options.did)
    smoke_test.install_stop_handler()
    try:
        run_public_checks(smoke_test)
        if options.lifecycle:
            run_lifecycle_checks(smoke_test)
    except KeyboardInterrupt:
        smoke_test.fail("smoke test", "interrupted, the remaining checks did not run")
    finally:
        smoke_test.clean_up()

    say("")
    say(
        f"{smoke_test.ok_count} ok, {smoke_test.fail_count} failed, {smoke_test.skip_count} skipped"
    )
    if smoke_test.fail_count > 0:
        return 1
    return 0


def parse_options():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--lifecycle",
        action="store_true",
        help="also log in, create a DID, rotate its keys and deactivate it; "
        "uses up one DID space of the business partner for good",
    )
    parser.add_argument(
        "--swiyu-cli",
        metavar="PATH",
        type=Path,
        help="the program to test (default: the one in target/debug)",
    )
    parser.add_argument(
        "--did",
        default=DEFAULT_KNOWN_DID,
        help="a DID with trust statements, for the commands that only read "
        "(default: the Beta Credential Service of the Sandbox)",
    )
    return parser.parse_args()


def find_program(given_path):
    if given_path is not None:
        program = given_path
        hint = "Check the path given with --swiyu-cli."
    else:
        file_name = "swiyu-cli.exe" if os.name == "nt" else "swiyu-cli"
        repository = Path(__file__).resolve().parent.parent
        program = repository / "target" / "debug" / file_name
        hint = "Build it with `cargo build -p swiyu-cli`, or pass its path with --swiyu-cli."
    if not program.is_file():
        say(f"There is no program at {program}. {hint}")
        return None
    return program.resolve()


# ── Checks without login ─────────────────────────────────────────────────────


def run_public_checks(smoke_test):
    say("Commands that need no login")
    smoke_test.environment = public_environment(smoke_test.key_store)
    did = smoke_test.known_did

    with smoke_test.check("swiyu-cli --version"):
        version = smoke_test.run("--version").stdout.strip()
        say(f"       {version} ({smoke_test.program})")

    check_did_log_commands(smoke_test, did)

    with smoke_test.check("trust lookup"):
        result = smoke_test.run("trust", "lookup", "--did", did)
        expect(did in result.stdout, "the output does not name the DID")

    with smoke_test.check("trust verify"):
        smoke_test.run("trust", "verify", "--did", did)

    check_trust_list(smoke_test, "non-compliance", "non_compliant_actors")
    check_trust_list(smoke_test, "protected-issuance", "vct_values")
    check_vqps_dry_run(smoke_test, did)


def check_did_log_commands(smoke_test, did):
    with smoke_test.check("didlog list"):
        expect(count_listed_entries(smoke_test, did) >= 1, "no log entries listed")

    with smoke_test.check("didlog show"):
        result = smoke_test.run("didlog", "show", "--did", did, "--raw")
        entries = [json.loads(line) for line in result.stdout.split("\n") if line.strip()]
        expect(len(entries) >= 1, "no log entries shown")
        expect(entries[-1]["state"]["id"] == did, "the DID document is not that of the DID")

    with smoke_test.check("didlog entry"):
        result = smoke_test.run("didlog", "entry", "--did", did, "--at", "1", "--raw")
        version_id = json.loads(result.stdout)["versionId"]
        expect(version_id.startswith("1-"), "the output is not the first log entry")


def check_trust_list(smoke_test, command, entries_name):
    with smoke_test.check(f"trust {command}"):
        smoke_test.run("trust", command)

    with smoke_test.check(f"trust {command} --json"):
        trust_list = json.loads(smoke_test.run("trust", command, "--json").stdout)
        entries = trust_list["payload"][entries_name]
        expect(isinstance(entries, list), f"{entries_name} is not a list")

    list_file = smoke_test.directory / f"{command}.jwt"
    with smoke_test.check(f"trust {command} --jwt") as saving:
        jwt = smoke_test.run("trust", command, "--jwt").stdout.strip()
        expect(re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", jwt), "the output is not a signed JWT")
        list_file.write_text(jwt, encoding="utf-8")

    verify_name = f"trust verify --jwt-file (saved {command} list)"
    if saving.passed:
        with smoke_test.check(verify_name):
            smoke_test.run("trust", "verify", "--jwt-file", str(list_file))
    else:
        smoke_test.skip(verify_name, "the list was not saved")


def check_vqps_dry_run(smoke_test, did):
    statement = {
        "sub": did,
        "purpose_name": {"default": "Smoke test"},
        "purpose_description": {"default": "Technical test, never submitted."},
        "scope": "test.swiyu-cli.smoke-test",
        "query": {
            "credentials": [
                {
                    "id": "betaid",
                    "format": "dc+sd-jwt",
                    "meta": {"vct_values": ["urn:vct:ch.admin.bcs.betaid"]},
                    "claims": [{"path": ["age_over_18"]}],
                }
            ]
        },
    }
    input_file = smoke_test.directory / "vqps.json"
    input_file.write_text(json.dumps(statement), encoding="utf-8")

    with smoke_test.check("trust vqps submit --dry-run"):
        result = smoke_test.run(
            "trust", "vqps", "submit", "--input", str(input_file), "--dry-run"
        )
        request = json.loads(result.stdout)
        for name, value in statement.items():
            expect(request[name] == value, f"`{name}` of the request differs from the input file")


# ── Checks with login ────────────────────────────────────────────────────────


def run_lifecycle_checks(smoke_test):
    say("")
    say("Life cycle of a DID, with login")
    smoke_test.environment = login_environment(smoke_test.key_store)

    if not check_login(smoke_test):
        smoke_test.skip("life cycle of a DID", "no DID is created without a working login")
        return

    did = create_did(smoke_test)
    if did is None:
        smoke_test.skip("life cycle of the new DID", "did create failed")
        return

    check_new_did(smoke_test, did)
    check_rotation(smoke_test, did)
    check_trust_of_new_did(smoke_test, did)
    check_deactivation(smoke_test, did)


def check_login(smoke_test):
    """Returns whether a DID may be created."""
    with smoke_test.check("SWIYU_PARTNER_ID is set") as partner_id:
        expect("SWIYU_PARTNER_ID" in smoke_test.environment, "the variable is missing or empty")
    if not partner_id.passed:
        return False

    with smoke_test.check("did spaces") as spaces:
        smoke_test.run("did", "spaces")

    # Does not decide about the DID: the partner may have no subscription for the trust API.
    with smoke_test.check("trust vqps submissions"):
        smoke_test.run("trust", "vqps", "submissions")

    return spaces.passed


def create_did(smoke_test):
    """Returns the new DID, or None."""
    registry_url = smoke_test.environment["SWIYU_IDENTIFIER_REGISTRY_URL"]
    say("")
    say(f"Now creating a DID at {registry_url}.")
    say("This uses up one DID space of the business partner for good.")
    say(f"Its keys are in {smoke_test.key_store} until it is deactivated.")
    say("")

    did = None
    smoke_test.did_may_exist = True
    with smoke_test.check("did create --allocate"):
        result = smoke_test.run(
            "did", "create", "--allocate", "--out", str(smoke_test.created_log)
        )
        found = re.search(r"did:webvh:\S+", result.stdout)
        expect(found, "the output does not name the new DID")
        did = found.group()
    return did


def check_new_did(smoke_test, did):
    with smoke_test.check("didlog list: 1 entry"):
        expect_count(count_listed_entries(smoke_test, did), 1, "log entries")

    with smoke_test.check("key list"):
        expect(did in smoke_test.run("key", "list").stdout, "the new DID is not listed")

    with smoke_test.check("key versions: 1 version"):
        expect_count(count_key_versions(smoke_test, did), 1, "key versions")

    with smoke_test.check("key show"):
        result = smoke_test.run("key", "show", "--did", did)
        expect_count(result.stdout.count("BEGIN PUBLIC KEY"), len(ROLES), "public keys")

    for role in ROLES:
        check_key_export(smoke_test, did, role, "public")
        check_key_export(smoke_test, did, role, "private")

    for role in ROLES:
        check_proof_of_possession(smoke_test, did, role, "first")


def check_key_export(smoke_test, did, role, visibility):
    key_file = smoke_test.directory / f"exported-{role}-{visibility}.pem"
    command = ["key", "export", "--did", did, "--role", role, "--out", str(key_file)]
    if visibility == "private":
        command.append("--private")
    with smoke_test.check(f"key export: {role}, {visibility}"):
        smoke_test.run(*command)
        expected_start = f"-----BEGIN {visibility.upper()} KEY-----"
        is_key = key_file.read_text(encoding="utf-8").startswith(expected_start)
        expect(is_key, f"the file does not hold a {visibility} key")


def check_proof_of_possession(smoke_test, did, role, key_generation):
    """`key_generation` tells the keys before and after the rotation apart."""
    jwt_file = smoke_test.directory / f"pop-{role}-{key_generation}.jwt"
    nonce = f"smoke-test-{role}-{key_generation}"
    label = f"{role}, {key_generation} key"

    with smoke_test.check(f"pop create: {label}") as creation:
        smoke_test.run(
            "pop", "create", "--did", did, "--role", role, "--nonce", nonce, "--out", str(jwt_file)
        )

    if creation.passed:
        with smoke_test.check(f"pop verify: {label}"):
            smoke_test.run(
                "pop", "verify", "--did", did, "--nonce", nonce, "--jwt-file", str(jwt_file)
            )
    else:
        smoke_test.skip(f"pop verify: {label}", "pop create failed")


def check_rotation(smoke_test, did):
    with smoke_test.check("did rotate --role all") as rotation:
        smoke_test.run(
            "did", "rotate", "--did", did, "--role", "all", "--out", str(smoke_test.rotated_log)
        )
    if not rotation.passed:
        smoke_test.skip("log entries, key versions and PoP after the rotation", "did rotate failed")
        return

    with smoke_test.check("didlog list: 2 entries"):
        expect_count(count_listed_entries(smoke_test, did), 2, "log entries")

    with smoke_test.check("key versions: 2 versions"):
        expect_count(count_key_versions(smoke_test, did), 2, "key versions")

    check_proof_of_possession(smoke_test, did, "assertion", "rotated")


def check_trust_of_new_did(smoke_test, did):
    # Exit code 1 means "no statements" or "untrusted"; an error would be 2.
    with smoke_test.check("trust lookup: no statements for the new DID"):
        result = smoke_test.run("trust", "lookup", "--did", did, expected_exit_code=1)
        expect(result.stdout.strip() == "", "the output is not empty")

    with smoke_test.check("trust verify: the new DID is not trusted"):
        smoke_test.run("trust", "verify", "--did", did, expected_exit_code=1)


def check_deactivation(smoke_test, did):
    with smoke_test.check("did deactivate") as deactivation:
        smoke_test.run(
            "did", "deactivate", "--did", did, "--out", str(smoke_test.deactivated_log)
        )
        smoke_test.did_may_exist = False
    if not deactivation.passed:
        smoke_test.skip("commands that refuse a deactivated DID", "did deactivate failed")
        return

    with smoke_test.check("the published log says that the DID is deactivated"):
        result = smoke_test.run("didlog", "entry", "--did", did, "--raw")
        expect(is_deactivation(result.stdout), "the latest log entry is not a deactivation")

    for role in ["assertion", "authentication"]:
        with smoke_test.check(f"pop create is refused: {role}"):
            jwt_file = smoke_test.directory / f"refused-{role}.jwt"
            command = ["pop", "create", "--did", did, "--role", role, "--out", str(jwt_file)]
            result = smoke_test.run(*command, expected_exit_code=1)
            expect_refused_as_deactivated(result)

    with smoke_test.check("did rotate is refused"):
        log_file = smoke_test.directory / "refused-rotation.jsonl"
        command = ["did", "rotate", "--did", did, "--role", "all", "--out", str(log_file)]
        result = smoke_test.run(*command, expected_exit_code=1)
        expect_refused_as_deactivated(result)


# ── Helpers for the checks ───────────────────────────────────────────────────


def expect(condition, reason):
    if not condition:
        raise CheckFailed(reason)


def expect_count(actual, expected, what):
    expect(actual == expected, f"expected {expected} {what}, got {actual}")


def expect_refused_as_deactivated(result):
    expect("deactivated" in result.stderr, "the error does not say that the DID is deactivated")


def count_listed_entries(smoke_test, did):
    result = smoke_test.run("didlog", "list", "--did", did)
    # The line of an entry starts with its version id, such as `1-QmaXEE...`.
    return len(re.findall(r"^\d+-\w+", result.stdout, re.MULTILINE))


def count_key_versions(smoke_test, did):
    result = smoke_test.run("key", "versions", "--did", did)
    return len(result.stdout.splitlines())


def is_deactivation(log_entry):
    return json.loads(log_entry)["parameters"].get("deactivated") is True


# ── Environment of the program ───────────────────────────────────────────────


def public_environment(key_store):
    """Without any SWIYU variable but the public ones, to prove that no login is needed."""
    environment = {}
    for name, value in os.environ.items():
        if not name.startswith("SWIYU_"):
            environment[name] = value
    for name in SANDBOX_SETTINGS:
        if name not in ("SWIYU_TOKEN_URL", "SWIYU_TRUST_REGISTRY_API_URL"):
            environment[name] = setting(name)
    environment["SWIYU_CLI_KEYSTORE"] = str(key_store)
    return environment


def login_environment(key_store):
    """With everything the user has set, also the location of the token cache.

    SWIYU replaces the refresh token on every login. With a token cache of its own, the smoke test
    would invalidate the token in the user's cache.
    """
    environment = {}
    for name, value in os.environ.items():
        # swiyu-cli refuses some of the variables if they are empty, as they are in .env.example.
        if not name.startswith("SWIYU_") or value.strip():
            environment[name] = value
    for name in SANDBOX_SETTINGS:
        environment[name] = setting(name)
    environment["SWIYU_CLI_KEYSTORE"] = str(key_store)
    return environment


def setting(name):
    value = os.environ.get(name, "")
    if value.strip():
        return value
    return SANDBOX_SETTINGS[name]


# ── Output ───────────────────────────────────────────────────────────────────


def say(text):
    try:
        print(text, flush=True)
    except OSError:
        # The terminal or pipe is gone. The DID must still be deactivated.
        pass


def command_line(arguments):
    """The command as text, quoted for the shell of this system."""
    if os.name == "nt":
        return subprocess.list2cmdline(arguments)
    return shlex.join(arguments)


def without_secrets(text):
    for name, value in os.environ.items():
        is_secret = name.startswith("SWIYU_") and name.endswith(SECRET_VARIABLE_ENDINGS)
        if is_secret and value.strip():
            text = text.replace(value.strip(), f"<{name}>")
    private_key = r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    text = re.sub(private_key, "<private key>", text, flags=re.DOTALL)
    text = re.sub(r"eyJ[\w-]+\.[\w-]+(\.[\w-]*)?", "<JWT>", text)
    return re.sub(r'(_token\\?"\s*:\s*\\?")[^"\\]+', r"\1<token>", text)


# ── Running commands, reporting, cleaning up ─────────────────────────────────


class SmokeTest:
    def __init__(self, program, known_did):
        self.program = program
        self.known_did = known_did
        self.environment = {}

        self.directory = Path(tempfile.mkdtemp(prefix="swiyu-cli-smoke-test-"))
        self.key_store = self.directory / "keys"
        self.created_log = self.directory / "created.jsonl"
        self.rotated_log = self.directory / "rotated.jsonl"
        self.deactivated_log = self.directory / "deactivated.jsonl"

        self.ok_count = 0
        self.fail_count = 0
        self.skip_count = 0
        self.last_result = None
        self.stop_requested = False
        # True from the start of `did create` until `did deactivate` has succeeded.
        self.did_may_exist = False

    # --- Running commands ---

    def install_stop_handler(self):
        """Ctrl+C lets the running command finish and stops the test after it.

        Stopping `did create` or `did rotate` halfway could leave a DID without its keys.
        """
        for name in ["SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"]:
            # Not every system has all of them.
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), self.request_stop)

    def request_stop(self, _signal_number, _frame):
        self.stop_requested = True
        try:
            # print() must not be used in a signal handler.
            os.write(2, b"\nStopping after the running command, then cleaning up ...\n")
        except OSError:
            pass

    def run(self, *arguments, expected_exit_code=0):
        """Runs swiyu-cli as part of a check, which fails if the exit code is not as expected."""
        self.stop_if_requested()
        result = self.execute(*arguments)
        self.last_result = result
        self.stop_if_requested()
        if result.exit_code is None:
            raise CheckFailed("the program did not finish")
        if result.exit_code != expected_exit_code:
            raise CheckFailed(f"expected exit code {expected_exit_code}, got {result.exit_code}")
        return result

    def stop_if_requested(self):
        if self.stop_requested:
            raise KeyboardInterrupt

    def execute(self, *arguments):
        """Runs swiyu-cli and returns the result, whatever it is."""
        # In a process group of its own, the program does not receive the Ctrl+C of the terminal.
        if os.name == "nt":
            own_group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        else:
            own_group = {"start_new_session": True}
        try:
            completed = subprocess.run(
                [str(self.program), *arguments],
                env=self.environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=TIMEOUT_SECONDS,
                **own_group,
            )
        except subprocess.TimeoutExpired:
            message = f"stopped, because it did not finish within {TIMEOUT_SECONDS} seconds"
            return CommandResult(arguments, None, "", message)
        except OSError as error:
            return CommandResult(arguments, None, "", f"cannot run the program: {error}")
        return CommandResult(
            arguments, completed.returncode, completed.stdout, completed.stderr
        )

    # --- Reporting ---

    @contextmanager
    def check(self, name):
        """Reports the indented block after `with` as one check. A failure does not stop the test.

        `with ... as outcome` gives access to `outcome.passed` after the block.
        """
        outcome = CheckOutcome()
        self.last_result = None
        try:
            yield outcome
        except CheckFailed as error:
            self.fail(name, str(error), self.last_result)
        except Exception as error:
            # For example, the output is not JSON or lacks a field.
            self.fail(name, f"unexpected output: {error!r}", self.last_result)
        else:
            outcome.passed = True
            self.ok(name)

    def ok(self, name):
        self.ok_count += 1
        say(f"[ok]   {name}")

    def skip(self, name, reason):
        self.skip_count += 1
        say(f"[skip] {name}: {reason}")

    def fail(self, name, reason, result=None):
        self.fail_count += 1
        say(f"[fail] {name}: {without_secrets(reason)}")
        if result is None:
            return
        say(f"       command:   {command_line(['swiyu-cli', *result.arguments])}")
        say(f"       exit code: {result.exit_code}")
        # Some commands, such as `trust verify`, explain a negative result on stdout.
        output = result.stderr.strip() or result.stdout.strip()
        for line in without_secrets(output).splitlines()[-ERROR_LINES_SHOWN:]:
            say(f"       | {line}")

    # --- Cleaning up ---

    def clean_up(self):
        """Deletes the temporary directory, unless it holds the keys of a DID that is active."""
        if self.did_may_exist and not self.deactivate_remaining_did():
            return
        try:
            shutil.rmtree(self.directory)
        except OSError as error:
            self.fail("clean-up", f"cannot delete {self.directory}: {error}")

    def deactivate_remaining_did(self):
        """Returns whether the keys are not needed anymore."""
        say("")
        say("Cleaning up: looking for a DID to deactivate ...")
        # Not taken from the output of `did create`, which may have failed after writing the keys.
        listing = self.execute("key", "list")
        if listing.exit_code != 0:
            self.fail("clean-up", "cannot read the temporary key store", listing)
            say(f"It may hold the keys of a DID, so it was kept: {self.key_store}")
            return False
        found = re.search(r"did:webvh:\S+", listing.stdout)
        if found is None:
            # `did create` writes the keys before it publishes the DID.
            say("No DID was published, so there is nothing to deactivate. A new DID space may")
            say("exist without a DID; `did create` without --allocate can use it.")
            return True

        did = found.group()
        commands = self.deactivation_commands(did)
        for command in commands:
            result = self.execute(*command)
            if result.exit_code == 0 or self.is_deactivated(did):
                self.ok("clean-up: the DID is deactivated")
                return True

        self.fail("clean-up", "the DID could not be deactivated", result)
        say("")
        say(f"THE DID IS PROBABLY STILL ACTIVE: {did}")
        say(f"Its keys were kept in {self.key_store}")
        say("Do not delete them: without the keys, the DID can never be deactivated.")
        say("To deactivate it, set the same environment variables as for this run, then run the")
        say("first command, and the second one only if the first one fails:")
        for command in commands:
            by_hand = [str(self.program), "--keystore", str(self.key_store), *command]
            say(f"  {command_line(by_hand)}")
        say(f"After that, delete {self.directory}")
        return False

    def deactivation_commands(self, did):
        """The ways to deactivate the DID, in the order to try them."""
        # If the upload of `did create` or `did rotate` failed, the published log is missing or does
        # not know the latest keys. Then only the local log fits the keys in the key store.
        local_log = self.rotated_log if self.rotated_log.exists() else self.created_log
        # Without --out, a failed upload would change the local log, and a second attempt would find
        # the DID already deactivated.
        output = ["--out", str(self.deactivated_log), "--force"]
        return [
            ["did", "deactivate", "--did", did, *output],
            ["did", "deactivate", "--input", str(local_log), *output],
        ]

    def is_deactivated(self, did):
        result = self.execute("didlog", "entry", "--did", did, "--raw")
        try:
            return result.exit_code == 0 and is_deactivation(result.stdout)
        except (ValueError, KeyError):
            # Not a log entry. The clean-up must go on.
            return False


if __name__ == "__main__":
    sys.exit(main())
