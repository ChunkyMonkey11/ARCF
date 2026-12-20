"""Verification contracts for collected formal evidence.

A contract is research stored in this source tree. It is selected by the
SHA-256 digest of the prover file that was executed. A version string is
not a lookup key. The contract is not written back into coverage,
assumptions, or a dependency digest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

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


def contract_for_digest(digest, contracts):
    """Return the contract whose build digest is this string, or None.

    The argument is a digest. A version string does not match.
    """

    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        return None
    if contracts is None:
        return None
    for contract in contracts:
        for build in contract.builds:
            if (
                isinstance(build.digest, str)
                and build.digest_algorithm == "sha256"
                and build.digest == digest
            ):
                return contract
    return None


def _openshell_0_1_12_semantics(digest, contract_id, platform, archive_digest, source_revision, sources):
    """One static-domain reading of OpenShell Policy Prover 0.1.12.

    Callers that need a fixture pass their own digest and contract id.
    That call does not insert the fixture into DEFAULT_CONTRACTS.
    """

    return VerificationContract(
        contract_id=contract_id,
        contract_schema_version=1,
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
            not_identified=("dyld_shared_cache",),
        ),
    )


def openshell_static_contract(
    digest,
    contract_id,
    platform="aarch64-apple-darwin",
    archive_digest=None,
    source_revision="",
    sources=(),
):
    """A 0.1.12-shaped contract for an explicit digest.

    Tests use this for a synthetic digest. The default registry does not
    contain that digest.
    """

    return _openshell_0_1_12_semantics(
        digest,
        contract_id,
        platform,
        archive_digest,
        source_revision,
        sources,
    )


DEFAULT_CONTRACTS = (
    openshell_static_contract(
        RELEASE_PROVER_DIGEST,
        "openshell-policy-prover-0.1.12-aarch64-apple-darwin",
        archive_digest=RELEASE_ARCHIVE_DIGEST,
        source_revision=RELEASE_SOURCE_REVISION,
        sources=(
            "ARCF_Verification_Contract_Review.md",
            "crates/openshell-prover-cli/src/main.rs",
            "crates/openshell-prover/src/containment.rs",
            "docs/how-it-works/policies/prover.mdx",
        ),
    ),
)
