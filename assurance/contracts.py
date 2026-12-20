"""Verification contracts for collected formal evidence.

A contract is research stored in this source tree. It is selected by the
SHA-256 digest of the prover file that was executed. A version string is
not a lookup key. The contract is not written back into coverage,
assumptions, or a dependency digest.

Each registry entry is one immutable revision. The active entry for a
digest is the highest revision. Older revisions stay in the registry.
Their composite fingerprint is the lookup for a verdict that names them.

Canonical content encoding `arcf-contract-content-v1`:
The bytes are the domain `arcf-contract-content-v1` and a trailing NUL,
then the fields below. A string is a big-endian uint64 byte length and
then UTF-8 bytes. An integer is a big-endian uint64. A bool is one byte,
1 or 0. A sequence is a big-endian uint64 count and then the items.
An optional string is one tag byte, 0 for null, or 1 and then a string.
The fields, in order, are contract id, contract schema version, prover
name, version string, builds, document schema version, required keys,
input paths, checks, result rows, coverage kind, coverage domains,
assumptions recorded flag, documented assumptions, dependency model,
dependency material, dependencies not identified, and the invocation.
Schema version 1 stops there. Schema version 2 appends the reuse
eligibility string, the claim scope, the trusted-host assumptions, and
the collector assumptions. A schema 1 entry does not encode those
fields, so revisions 1 and 2 keep the bytes published with them.
A build is digest algorithm, digest text, platform, optional archive
digest, source revision, and sources. A result row is the result name,
its exit codes, reusable, and authorizes. An invocation token is a kind
string and a value string. A token without a value stores an empty value.
This encoding does not include the revision, the content digest, or the
fingerprint.

Composite fingerprint encoding `arcf-contract-fingerprint-v1`:
The bytes are the domain `arcf-contract-fingerprint-v1` and a trailing
NUL, then the contract id as a length-prefixed string, the revision as a
big-endian uint64, and the content digest as 32 raw bytes. The fingerprint
is the SHA-256 hex of those bytes. The three fields are not concatenated
as text, and the two digests are not added.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace

_SHA256 = re.compile(r"^[0-9a-f]{64}$")

# Measured macOS file inside openshell-prover-aarch64-apple-darwin.tar.gz
# at tag v0.1.12. The archive digest and the tag commit are recorded on
# the build. They are not lookup keys.
RELEASE_PROVER_DIGEST = "c8028d3cfb6c93f2d3fd0422516208834896eedbda6c00eac17f1c030dd68c9b"
RELEASE_ARCHIVE_DIGEST = "3803eab0272f3613de84fd1b74b66fd3aa894cc07a05269ea7938318a7f2f50a"
RELEASE_SOURCE_REVISION = "2b9b535669d7348d109ca3193a8114eb30d53435"

STATIC_DOMAINS = (
    "filesystem",
    "network_l4",
    "network_rest",
    "process",
    "landlock",
)

# Limits already written in ARCF_Verification_Contract_Review.md.
# This tuple does not add a limit.
DOCUMENTED_ASSUMPTIONS = (
    ("policies-under-comparison", "The two files are the policies under comparison."),
    ("no-gateway", "The prover does not fetch gateway state."),
    ("hostnames-unresolved", "Hostnames are not resolved."),
    (
        "binary-identity",
        "Network containment is solved with binary-identity enforcement both off and on.",
    ),
    ("landlock-setting", "Landlock is compared as a setting."),
    (
        "image-questions-unsupported",
        "Image-dependent questions are unsupported rather than assumed safe.",
    ),
)


@dataclass(frozen=True)
class ContractBuild:
    digest_algorithm: str
    digest: str
    platform: str
    archive_digest: object
    source_revision: str
    sources: tuple


@dataclass(frozen=True)
class ContractDocument:
    schema_version: int
    required_keys: tuple
    input_paths: tuple


@dataclass(frozen=True)
class ContractResult:
    result: str
    exit_codes: tuple
    reusable: bool
    authorizes: bool


@dataclass(frozen=True)
class ContractCoverage:
    kind: str
    domains: tuple


@dataclass(frozen=True)
class ContractAssumptions:
    recorded_by_prover: bool
    documented: tuple


@dataclass(frozen=True)
class ContractDependencies:
    model: str
    material: tuple
    not_identified: tuple


@dataclass(frozen=True)
class ContractAcceptanceRequirements:
    """Statements a request must repeat before reuse is eligible.

    claim_scope is one string. trusted_host and collector are the
    assumptions the requester accepts. None is not an entry in either
    tuple. These statements are not a measurement of the host.
    """

    claim_scope: str
    trusted_host: tuple
    collector: tuple


@dataclass(frozen=True)
class VerificationContract:
    contract_id: str
    contract_schema_version: int
    prover_name: str
    version_string: str
    builds: tuple
    document: ContractDocument
    checks: tuple
    results: tuple
    coverage: ContractCoverage
    assumptions: ContractAssumptions
    dependencies: ContractDependencies
    revision: int
    invocation: tuple
    content_digest: str
    fingerprint: str
    reuse_eligibility: object = None
    acceptance: object = None


# Positional command for the measured OpenShell 0.1.12 collector.
# Revision 1 recorded no positional invocation. Revision 2 requires this
# sequence and no other arguments.
OPEN_SHELL_CHECK_INVOCATION = (
    ("prover_snapshot",),
    ("literal", "check"),
    ("candidate_snapshot",),
    ("literal", "--boundary"),
    ("boundary_snapshot",),
    ("literal", "--output"),
    ("literal", "json"),
    ("literal", "--timeout"),
    ("recorded_timeout",),
)

# Reuse is eligible only when the contract names this requirement and its
# not_identified tuple is empty. Naming the requirement does not identify
# a dependency. The host facts below are assumptions, not digests.
REUSE_REQUIRES_DEPENDENCY_CLOSURE = "dependency_closure"
SYNTHETIC_TRUSTED_HOST = (
    "host_kernel",
    "collector_user",
)
RELEASE_TRUSTED_HOST = (
    "host_kernel",
    "collector_user",
    "dyld",
    "shared_cache",
)
COLLECTOR_ACCEPTANCE = (
    "owner_or_root_can_clear_uf_immutable",
    "in_process_trust_is_not_a_process_boundary",
    "snapshot_does_not_include_dyld_or_shared_cache",
)

_CONTENT_DOMAIN = b"arcf-contract-content-v1\x00"
_FINGERPRINT_DOMAIN = b"arcf-contract-fingerprint-v1\x00"


def _u64(value):
    if type(value) is not int or value < 0 or value > 2**64 - 1:
        raise ValueError("canonical integer is out of range")
    return value.to_bytes(8, "big")


def _text(value):
    if not isinstance(value, str):
        raise ValueError("canonical text is not a string")
    raw = value.encode("utf-8")
    return _u64(len(raw)) + raw


def _optional_text(value):
    if value is None:
        return b"\x00"
    return b"\x01" + _text(value)


def _flag(value):
    if type(value) is not bool:
        raise ValueError("canonical flag is not a bool")
    return b"\x01" if value else b"\x00"


def _sequence(items, encode):
    return _u64(len(items)) + b"".join(encode(item) for item in items)


def contract_content_bytes(contract):
    """Return the versioned content encoding. Identity fields are excluded."""

    def build(item):
        return b"".join(
            (
                _text(item.digest_algorithm),
                _text(item.digest),
                _text(item.platform),
                _optional_text(item.archive_digest),
                _text(item.source_revision),
                _sequence(item.sources, _text),
            )
        )

    def result(item):
        return b"".join(
            (
                _text(item.result),
                _sequence(item.exit_codes, _u64),
                _flag(item.reusable),
                _flag(item.authorizes),
            )
        )

    def assumption(item):
        return _text(item[0]) + _text(item[1])

    def material(item):
        return _text(item[0]) + _text(item[1])

    def token(item):
        kind = item[0]
        value = item[1] if len(item) > 1 else ""
        return _text(kind) + _text(value)

    document = contract.document
    coverage = contract.coverage
    assumptions = contract.assumptions
    dependencies = contract.dependencies
    encoded = b"".join(
        (
            _CONTENT_DOMAIN,
            _text(contract.contract_id),
            _u64(contract.contract_schema_version),
            _text(contract.prover_name),
            _text(contract.version_string),
            _sequence(contract.builds, build),
            _u64(document.schema_version),
            _sequence(document.required_keys, _text),
            _sequence(document.input_paths, _text),
            _sequence(contract.checks, _text),
            _sequence(contract.results, result),
            _text(coverage.kind),
            _sequence(coverage.domains, _text),
            _flag(assumptions.recorded_by_prover),
            _sequence(assumptions.documented, assumption),
            _text(dependencies.model),
            _sequence(dependencies.material, material),
            _sequence(dependencies.not_identified, _text),
            _sequence(contract.invocation, token),
        )
    )
    if contract.contract_schema_version >= 2:
        acceptance = contract.acceptance
        encoded += b"".join(
            (
                _text(contract.reuse_eligibility),
                _text(acceptance.claim_scope),
                _sequence(acceptance.trusted_host, _text),
                _sequence(acceptance.collector, _text),
            )
        )
    return encoded


def contract_content_digest(contract):
    """SHA-256 hex of the canonical contract content."""

    return hashlib.sha256(contract_content_bytes(contract)).hexdigest()


def contract_fingerprint_preimage(contract_id, revision, content_digest):
    """Domain-separated fingerprint input. The digest argument is lowercase hex."""

    if not isinstance(content_digest, str) or _SHA256.fullmatch(content_digest) is None:
        raise ValueError("content digest is not lowercase sha256")
    return b"".join(
        (
            _FINGERPRINT_DOMAIN,
            _text(contract_id),
            _u64(revision),
            bytes.fromhex(content_digest),
        )
    )


def contract_fingerprint(contract_id, revision, content_digest):
    """SHA-256 hex of contract id, revision, and content digest."""

    preimage = contract_fingerprint_preimage(contract_id, revision, content_digest)
    return hashlib.sha256(preimage).hexdigest()


def _seal(contract):
    digest = contract_content_digest(contract)
    fingerprint = contract_fingerprint(contract.contract_id, contract.revision, digest)
    return replace(contract, content_digest=digest, fingerprint=fingerprint)


def contract_for_digest(digest, contracts):
    """Return the highest revision whose build digest is this string, or None.

    The argument is a digest. A version string does not match.
    """

    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        return None
    if contracts is None:
        return None
    matches = []
    for contract in contracts:
        for build in contract.builds:
            if (
                isinstance(build.digest, str)
                and build.digest_algorithm == "sha256"
                and build.digest == digest
            ):
                matches.append(contract)
                break
    if not matches:
        return None
    return max(matches, key=lambda item: item.revision)


def resolve_contract_revision(contract_id, revision, contracts):
    """Return the one registry entry with this id and revision, or None."""

    if not isinstance(contract_id, str) or type(revision) is not int or contracts is None:
        return None
    matches = [
        contract
        for contract in contracts
        if contract.contract_id == contract_id and contract.revision == revision
    ]
    if len(matches) != 1:
        return None
    return matches[0]


def static_acceptance_requirements(trusted_host):
    """The claim scope and assumption tuples a static-domain contract publishes."""

    return ContractAcceptanceRequirements(
        claim_scope="static_modeled_domains",
        trusted_host=tuple(trusted_host),
        collector=COLLECTOR_ACCEPTANCE,
    )


def _openshell_0_1_12_semantics(
    digest,
    contract_id,
    platform,
    archive_digest,
    source_revision,
    sources,
    revision,
    invocation,
    not_identified,
    contract_schema_version,
    reuse_eligibility,
    acceptance,
):
    """One static-domain reading of OpenShell Policy Prover 0.1.12.

    Callers that need a fixture pass their own digest and contract id.
    That call does not insert the fixture into DEFAULT_CONTRACTS.
    """

    return _seal(
        VerificationContract(
            contract_id=contract_id,
            contract_schema_version=contract_schema_version,
            prover_name="openshell-prover",
            version_string="0.1.12",
            builds=(
                ContractBuild(
                    digest_algorithm="sha256",
                    digest=digest,
                    platform=platform,
                    archive_digest=archive_digest,
                    source_revision=source_revision,
                    sources=tuple(sources),
                ),
            ),
            document=ContractDocument(
                schema_version=1,
                required_keys=(
                    "schema_version",
                    "prover_version",
                    "check",
                    "result",
                    "exit_code",
                    "coverage",
                    "inputs",
                ),
                input_paths=("candidate", "boundary"),
            ),
            checks=("boundary",),
            results=(
                ContractResult("within_boundary", (0,), True, False),
                ContractResult("exceeds_boundary", (1,), True, False),
                ContractResult("error", (2,), False, False),
                ContractResult("unsupported", (3,), False, False),
                ContractResult("inconclusive", (3, 130), False, False),
            ),
            coverage=ContractCoverage("static_modeled_domains", STATIC_DOMAINS),
            assumptions=ContractAssumptions(False, DOCUMENTED_ASSUMPTIONS),
            dependencies=ContractDependencies(
                model="arcf-host-prover-v1",
                material=(
                    ("child_environment", "digest"),
                    ("dynamic_linker", "digest"),
                    ("direct_shared_libraries", "digest"),
                    ("sandbox_image", "absence"),
                    ("gateway_configuration", "absence"),
                ),
                not_identified=tuple(not_identified),
            ),
            revision=revision,
            invocation=tuple(invocation),
            content_digest="",
            fingerprint="",
            reuse_eligibility=reuse_eligibility,
            acceptance=acceptance,
        )
    )


def openshell_static_contract(
    digest,
    contract_id,
    platform="aarch64-apple-darwin",
    archive_digest=None,
    source_revision="",
    sources=(),
    revision=1,
    invocation=OPEN_SHELL_CHECK_INVOCATION,
    not_identified=("dyld_shared_cache",),
    contract_schema_version=1,
    reuse_eligibility=None,
    acceptance=None,
):
    """A 0.1.12-shaped contract for an explicit digest.

    Tests use this for a synthetic digest. The default registry does not
    contain that digest. The default invocation is the positional check
    command. A historical revision passes an empty invocation.
    """

    return _openshell_0_1_12_semantics(
        digest,
        contract_id,
        platform,
        archive_digest,
        source_revision,
        sources,
        revision,
        invocation,
        not_identified,
        contract_schema_version,
        reuse_eligibility,
        acceptance,
    )


_RELEASE_CONTRACT_ID = "openshell-policy-prover-0.1.12-aarch64-apple-darwin"
_RELEASE_SOURCES = (
    "ARCF_Verification_Contract_Review.md",
    "crates/openshell-prover-cli/src/main.rs",
    "crates/openshell-prover/src/containment.rs",
    "docs/how-it-works/policies/prover.mdx",
)


def _release_contract(revision, invocation):
    return openshell_static_contract(
        RELEASE_PROVER_DIGEST,
        _RELEASE_CONTRACT_ID,
        archive_digest=RELEASE_ARCHIVE_DIGEST,
        source_revision=RELEASE_SOURCE_REVISION,
        sources=_RELEASE_SOURCES,
        revision=revision,
        invocation=invocation,
    )


def _release_contract_revision_3():
    """Revision 3 states reuse eligibility and the acceptance statements.

    The positional command and the unidentified shared cache are unchanged.
    Revisions 1 and 2 stay in the registry with their published bytes.
    """

    return openshell_static_contract(
        RELEASE_PROVER_DIGEST,
        _RELEASE_CONTRACT_ID,
        archive_digest=RELEASE_ARCHIVE_DIGEST,
        source_revision=RELEASE_SOURCE_REVISION,
        sources=_RELEASE_SOURCES,
        revision=3,
        invocation=OPEN_SHELL_CHECK_INVOCATION,
        contract_schema_version=2,
        reuse_eligibility=REUSE_REQUIRES_DEPENDENCY_CLOSURE,
        acceptance=static_acceptance_requirements(RELEASE_TRUSTED_HOST),
    )


# Revision 1 is the registry entry published before positional invocation
# was part of the contract. Revision 2 adds that command. Revision 3 adds
# reuse eligibility and the acceptance statements. None of these entries
# is removed when another is added. Revision 3 is the active entry. Its
# not_identified tuple still names dyld_shared_cache, so the closure
# requirement is not satisfied.
DEFAULT_CONTRACTS = (
    _release_contract(1, ()),
    _release_contract(2, OPEN_SHELL_CHECK_INVOCATION),
    _release_contract_revision_3(),
)


def _exact_int(value):
    return type(value) is int


def _nonempty_text(value):
    return isinstance(value, str) and value != ""


def _text_tuple(value):
    return (
        isinstance(value, tuple)
        and len(value) > 0
        and all(_nonempty_text(item) for item in value)
        and len(set(value)) == len(value)
    )


def contract_schema_problem(contract):
    """Return a reason when a registry entry is not a canonical contract.

    This checks the entry's own fields and recomputes its content digest
    and composite fingerprint. It does not authenticate a publisher, and
    it does not constrain other code running in this process.
    """

    if not isinstance(contract, VerificationContract):
        return "verification contract schema is not valid"
    if not _nonempty_text(contract.contract_id) or not _nonempty_text(contract.prover_name):
        return "verification contract schema is not valid"
    if not _nonempty_text(contract.version_string):
        return "verification contract schema is not valid"
    if not _exact_int(contract.revision) or contract.revision < 1:
        return "verification contract schema is not valid"
    if contract.contract_schema_version not in (1, 2) or not _exact_int(contract.contract_schema_version):
        return "verification contract schema is not valid"
    if not isinstance(contract.builds, tuple) or len(contract.builds) == 0:
        return "verification contract schema is not valid"
    for build in contract.builds:
        if not isinstance(build, ContractBuild):
            return "verification contract schema is not valid"
        if build.digest_algorithm != "sha256" or _SHA256.fullmatch(build.digest or "") is None:
            return "verification contract schema is not valid"
        if not _nonempty_text(build.platform) or not isinstance(build.source_revision, str):
            return "verification contract schema is not valid"
        if build.archive_digest is not None and _SHA256.fullmatch(build.archive_digest) is None:
            return "verification contract schema is not valid"
        if not isinstance(build.sources, tuple) or any(not _nonempty_text(item) for item in build.sources):
            return "verification contract schema is not valid"
    document = contract.document
    if (
        not isinstance(document, ContractDocument)
        or not _exact_int(document.schema_version)
        or not isinstance(document.required_keys, tuple)
        or any(not _nonempty_text(item) for item in document.required_keys)
        or not isinstance(document.input_paths, tuple)
        or any(not _nonempty_text(item) for item in document.input_paths)
    ):
        return "verification contract schema is not valid"
    if not isinstance(contract.checks, tuple) or any(not _nonempty_text(item) for item in contract.checks):
        return "verification contract schema is not valid"
    if not isinstance(contract.results, tuple) or len(contract.results) == 0:
        return "verification contract schema is not valid"
    for row in contract.results:
        if (
            not isinstance(row, ContractResult)
            or not _nonempty_text(row.result)
            or not isinstance(row.exit_codes, tuple)
            or len(row.exit_codes) == 0
            or any(not _exact_int(code) for code in row.exit_codes)
            or type(row.reusable) is not bool
            or type(row.authorizes) is not bool
        ):
            return "verification contract schema is not valid"
    coverage = contract.coverage
    if (
        not isinstance(coverage, ContractCoverage)
        or not _nonempty_text(coverage.kind)
        or not isinstance(coverage.domains, tuple)
        or any(not _nonempty_text(item) for item in coverage.domains)
    ):
        return "verification contract schema is not valid"
    assumptions = contract.assumptions
    if not isinstance(assumptions, ContractAssumptions) or type(assumptions.recorded_by_prover) is not bool:
        return "verification contract schema is not valid"
    if not isinstance(assumptions.documented, tuple):
        return "verification contract schema is not valid"
    for item in assumptions.documented:
        if (
            not isinstance(item, tuple)
            or len(item) != 2
            or not _nonempty_text(item[0])
            or not isinstance(item[1], str)
        ):
            return "verification contract schema is not valid"
    dependencies = contract.dependencies
    if not isinstance(dependencies, ContractDependencies) or not _nonempty_text(dependencies.model):
        return "verification contract schema is not valid"
    if not isinstance(dependencies.material, tuple):
        return "verification contract schema is not valid"
    for item in dependencies.material:
        if (
            not isinstance(item, tuple)
            or len(item) != 2
            or not _nonempty_text(item[0])
            or not _nonempty_text(item[1])
        ):
            return "verification contract schema is not valid"
    unidentified = dependencies.not_identified
    if not isinstance(unidentified, tuple) or any(not _nonempty_text(item) for item in unidentified):
        return "verification contract schema is not valid"
    if len(set(unidentified)) != len(unidentified):
        return "verification contract schema is not valid"
    if not isinstance(contract.invocation, tuple):
        return "verification contract schema is not valid"
    for token in contract.invocation:
        if not isinstance(token, tuple) or len(token) == 0 or len(token) > 2 or not _nonempty_text(token[0]):
            return "verification contract schema is not valid"
        if len(token) == 2 and not isinstance(token[1], str):
            return "verification contract schema is not valid"
    if contract.contract_schema_version == 1:
        if contract.reuse_eligibility is not None or contract.acceptance is not None:
            return "verification contract schema is not valid"
    else:
        if contract.reuse_eligibility != REUSE_REQUIRES_DEPENDENCY_CLOSURE:
            return "verification contract schema is not valid"
        acceptance = contract.acceptance
        if (
            not isinstance(acceptance, ContractAcceptanceRequirements)
            or acceptance.claim_scope != coverage.kind
            or not _text_tuple(acceptance.trusted_host)
            or not _text_tuple(acceptance.collector)
        ):
            return "verification contract schema is not valid"
    try:
        digest = contract_content_digest(contract)
        fingerprint = contract_fingerprint(contract.contract_id, contract.revision, digest)
    except (TypeError, ValueError, AttributeError):
        return "verification contract schema is not valid"
    if (
        not isinstance(contract.content_digest, str)
        or not isinstance(contract.fingerprint, str)
        or contract.content_digest != digest
        or contract.fingerprint != fingerprint
    ):
        return "verification contract identity is inconsistent"
    return None


def verified_contract_for_digest(digest, contracts):
    """Return the one usable contract for a digest, and a registry reason.

    The reason is None when the digest is simply absent. A present reason
    means the registry cannot be used. The selected entry's id and
    revision occur once, and its stored digest and fingerprint match a
    fresh calculation. This is not publisher authentication.
    """

    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        return None, None
    if isinstance(contracts, (str, bytes)) or not isinstance(contracts, (tuple, list)):
        return None, "verification contract selection is ambiguous"
    if len(contracts) == 0:
        return None, None
    for contract in contracts:
        problem = contract_schema_problem(contract)
        if problem:
            return None, problem
    identities = [(contract.contract_id, contract.revision) for contract in contracts]
    if len(set(identities)) != len(identities):
        return None, "verification contract registry has conflicting revisions"
    fingerprints = [contract.fingerprint for contract in contracts]
    if len(set(fingerprints)) != len(fingerprints):
        return None, "verification contract selection is ambiguous"
    matches = []
    for contract in contracts:
        for build in contract.builds:
            if build.digest_algorithm == "sha256" and build.digest == digest:
                matches.append(contract)
                break
    if not matches:
        return None, None
    if len({contract.contract_id for contract in matches}) != 1:
        return None, "verification contract selection is ambiguous"
    highest = max(contract.revision for contract in matches)
    chosen = [contract for contract in matches if contract.revision == highest]
    if len(chosen) != 1:
        return None, "verification contract selection is ambiguous"
    selected = chosen[0]
    resolved = [
        contract
        for contract in contracts
        if contract.contract_id == selected.contract_id and contract.revision == selected.revision
    ]
    if len(resolved) != 1 or resolved[0].fingerprint != selected.fingerprint:
        return None, "verification contract registry has conflicting revisions"
    return selected, None
