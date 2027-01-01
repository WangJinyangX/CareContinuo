"""Exact Go1.27.5 distribution-scoped auxiliary-tool applicability only.

The ordinary Go module versions in the vendor manifests do not describe the
patched Go distribution alone. Nothing here removes an original OSV row or
claims that an external module, product runtime or unfixed code is safe.
"""
from copy import deepcopy
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import go_norm_alias_scope as norm

POLICY_SHA = "849dbbea0c38425b66998cf266a6c2d41a3b8719f84ee578dbeea826b9e51c0d"
POLICY = Path(__file__).with_name("go-vendor-reviewed-scope-v1.json")
ARCHIVE_SHA = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
HEX = re.compile(r"[a-f0-9]{64}")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
ROOTS = {"trivy": "/opt/go", "syft": "/usr/local/go"}
STAGES = {"trivy": "scanner-tools", "syft": "build"}
# Exact full path/type/mode/body-SHA256 commitments obtained from the verified
# official 70,771,336-byte linux/amd64 release tar. Includes ordinary directories,
# both vendor trees, actual stdlib HTTP2/Unicode and all ten Go executables.
TREE_SPECS = {
    "src/vendor": (270, 231, 39, "a991f16f44e13e8d8ba6e29de9192a7884e83e6c2adcf6cc3aa707f5e67bff15"),
    "src/cmd/vendor": (1023, 854, 169, "0b143e1958983b1dadfbad3f40061071831fbb85b81c08cd238adbc22e874a3e"),
    "src/net/http/internal/http2": (43, 42, 1, "fd9136774bfb4729861d7db0952d97e8ce68b748666a37f78dd5357933c8c210"),
    "src/unicode/tables.go": (1, 1, 0, "fc331c4c8e47c76122ac92fd7cae3c926bd9e792d164d11bfcc72a23d8aed25f"),
    "bin": (3, 2, 1, "99eeff47131a9379f15ce05fcf7060d088f1767a0e3f9cbb6612a6f689cb77bb"),
    "pkg/tool/linux_amd64": (9, 8, 1, "d0b2ed6f840f7999e9f8137afa01de2f2a755f56ffb8ca784fd6441ac18994ab"),
}
KINDS = {"absent-vendor-implementation": 7, "official-vendor-backport": 4,
         "official-stdlib-backport-external-implementation-absent": 6,
         "official-go127-unicode17-scope": 1, "actual-unremediated": 1}
UNFIXED = "GO-2026-5970"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def policy_document():
    raw = POLICY.read_bytes()
    if sha(raw) != POLICY_SHA:
        raise ValueError("Reviewed Go vendor scope policy changed")
    doc = json.loads(raw)
    rows = doc["onlyExactReviewedToolVendorCoordinates"]
    keys = {(*r["coordinate"], r["id"]) for r in rows}
    if (len(rows) != len(keys) or len(rows) != 19 or Counter(r["kind"] for r in rows) != KINDS
            or len({k[:2] for k in keys}) != 4
            or [r["id"] for r in rows if r["kind"] == "actual-unremediated"] != [UNFIXED]):
        raise ValueError("Incomplete reviewed Go vendor scope policy")
    return doc


def tree_identity(entries):
    """Only ordinary files/directories, exact mode, canonical parent topology."""
    if type(entries) is not dict or "." not in entries or len(entries) > 25000:
        raise ValueError("Invalid Go source tree roster")
    counts = Counter()
    for name, row in entries.items():
        if (type(name) is not str or not name or "\\" in name or name.startswith("/")
                or (name != "." and (str(PurePosixPath(name)) != name or any(p in ("", ".", "..") for p in name.split("/"))))
                or type(row) is not list or len(row) not in (2, 3) or type(row[1]) is not int or not 0 <= row[1] <= 0o7777):
            raise ValueError("Invalid Go source tree member")
        kind = row[0]
        if not ((kind == "directory" and len(row) == 2) or (kind == "file" and len(row) == 3 and type(row[2]) is str and HEX.fullmatch(row[2]))):
            raise ValueError("Nonordinary Go source tree member")
        if name != ".":
            parent = str(PurePosixPath(name).parent)
            if entries.get(parent, [None])[0] != "directory":
                raise ValueError("Invalid Go source tree parent")
        counts[kind] += 1
    return {"entries": len(entries), "files": counts["file"], "directories": counts["directory"], "sha256": sha(canonical(entries))}


def expected_tree(spec):
    count, files, dirs, digest = spec
    return {"entries": count, "files": files, "directories": dirs, "sha256": digest}


def image_identity(image):
    names = ("id", "platformId", "configDigest", "platform", "layers")
    identity = {k: deepcopy(image[k]) for k in names}
    if (identity["platform"] != "linux/amd64" or not all(type(identity[k]) is str and DIGEST.fullmatch(identity[k]) for k in names[:3])
            or type(identity["layers"]) is not list or not identity["layers"] or any(type(v) is not str or not DIGEST.fullmatch(v) for v in identity["layers"])):
        raise ValueError("Invalid measured Go builder identity")
    return identity


def collect_proof(tool, stage, inventory):
    # Caller binds each stopped archive export to this immutable image before
    # and after reading. Only typed hashes/counts join existing build inputs.
    return {"tool": tool, "officialDistributionSHA256": ARCHIVE_SHA, "stage": image_identity(stage),
            "sourceRoot": ROOTS[tool], "trees": {name: tree_identity(inventory(ROOTS[tool] + "/" + name)) for name in TREE_SPECS}}


def proof_matches(tool, stage, proof, measured):
    if not isinstance(proof, dict) or not isinstance(measured, dict):
        return False
    try:
        wanted = image_identity(stage)
        return (proof == {"tool": tool, "officialDistributionSHA256": ARCHIVE_SHA, "stage": wanted, "sourceRoot": ROOTS[tool],
                          "trees": {name: expected_tree(spec) for name, spec in TREE_SPECS.items()}}
                and measured.get("status") == "measured" and tool + ":" + STAGES[tool] in measured.get("consumers", [])
                and image_identity(measured["image"]) == wanted
                and measured["image"].get("archiveCoverage", {}).get("verifiedDiffIDs") == wanted["layers"])
    except (KeyError, TypeError, ValueError):
        return False


TRIVY_VENDOR_ROLE = {"selected": False, "downloaded": False, "presentBeforeExhaustiveAudit": False,
                    "auditOnlyDownload": False, "goToolVendor": True, "compiled": False, "tested": False, "buildTool": False}
SYFT_EXTERNAL_ROLE = {k: False for k in ("selected", "compiled", "tests", "linked", "actualDownloadBeforeAudit",
                                          "additionalVerifiedDownloadForAudit", "actualMetadataOnly", "isolatedAuditMetadataOnly")}
NO_MATERIALS = {"info": None, "mod": None, "zip": None}


def role_matches(tool, row):
    if tool == "syft" and row is None:
        return True  # actual vendor coordinates come from separate physical Go base proof
    role = TRIVY_VENDOR_ROLE if tool == "trivy" else SYFT_EXTERNAL_ROLE
    return (type(row) is dict and set(row) == {"sourceRoles", "beforeMaterialSHA256", "isolatedAuditMaterialSHA256"}
            and row["sourceRoles"] == role and all(type(v) is bool for v in row["sourceRoles"].values())
            and row["beforeMaterialSHA256"] == row["isolatedAuditMaterialSHA256"] == NO_MATERIALS)


def apply_scope(tool, disposition, records, actual_rows, replacements, actual_vendor, official_vendor, stage, proof, measured, norm_provider_proof=None):
    """Require entire current 20-row provider snapshot and physical role scope.

    Do not alter original evidence. Any extra/new vendor record, missing/changed
    revision, external copy, graph/replacement or physical mismatch retains all
    current vendor positives unresolved by this additional rule.
    """
    policy = policy_document()
    rows = policy["onlyExactReviewedToolVendorCoordinates"]
    expected = {(*r["coordinate"], r["id"]): r["providerModified"] for r in rows}
    norm_provider_proof=norm.provider_proof(records,tool) if norm_provider_proof is None else norm_provider_proof
    current = {key: value for key, value in records.items() if key[:2] in official_vendor}
    target=(*norm.VENDOR,norm.GHSA_ID)
    required_keys=set(expected)|{target}
    fixed_keys={k for k in expected if k!=(*norm.VENDOR,norm.GO_ID)}
    unexplained = {(*r["coordinate"], r["id"]): r["modified"] for r in disposition["unresolvedOriginalRows"]}
    result = deepcopy(disposition)
    physical_match = proof_matches(tool, stage, proof, measured)
    coordinate_match = (actual_vendor == official_vendor and set(current)==required_keys and
                        all(current[k]==expected[k] for k in fixed_keys) and norm.exact_pair(current,norm_provider_proof,norm.VENDOR)
                        and all(unexplained.get(k)==v for k,v in current.items()))
    roles_match = coordinate_match and all(role_matches(tool, actual_rows.get(k[:2])) for k in required_keys)
    names = {name for name, _ in official_vendor}
    no_replacement = not any(n == k or n.startswith(k + "/") or k.startswith(n + "/") for n in names for k in replacements)
    matched = disposition["actualIdentityMatches"] is True and physical_match and coordinate_match and roles_match and no_replacement
    classified = []
    if matched:
        for row in rows:
            key = (*row["coordinate"], row["id"])
            if row["kind"] == "actual-unremediated":
                continue
            classified.append({"coordinate": row["coordinate"], "id": row["id"], "modified": expected[key],
                               "reviewedRole": "exact actual auxiliary Go distribution vendor, not an external module",
                               "method": row["kind"], "supportingOfficialIDs": [row["id"]],
                               "ownOfficialRecordSHA256": row["officialDetailSHA256"]})
    ids = {(*r["coordinate"], r["id"]) for r in classified}
    result["matchedOriginalRows"] += classified
    result["unresolvedOriginalRows"] = [r for r in result["unresolvedOriginalRows"] if (*r["coordinate"], r["id"]) not in ids]
    # Existing aggregate field describes applicability of the original module-
    # version advisory to the actual patched distribution, NOT zero risks or a
    # claim that the external module itself was patched. Distinguish methods.
    result["matchedReviewedNotApplicable"] = len(result["matchedOriginalRows"])
    result["unresolvedFindings"] = len(result["unresolvedOriginalRows"])
    if result["rawOriginalFindings"] != result["matchedReviewedNotApplicable"] + result["unresolvedFindings"]:
        raise ValueError("Go vendor applicability does not account for all original records")
    result["goVendorScopeDisposition"] = {"policySHA256": POLICY_SHA, "officialDistributionSHA256": ARCHIVE_SHA,
        "actualPhysicalIdentityMatches": physical_match, "currentExactVendorProviderRosterMatches": coordinate_match,
        "actualVendorRolesMatch": roles_match, "noReplacementOverlap": no_replacement, "matched": matched,
        "rawVendorOriginalFindings": len(current), "matchedAbsentImplementation": sum(r["method"] == "absent-vendor-implementation" for r in classified),
        "matchedOfficialGoPatchedScope": sum(r["method"] != "absent-vendor-implementation" for r in classified),
        "unresolvedVendorOriginalFindings": len(current) - len(classified), "matchedRows": classified,
        "unfixedGO5970NotDisposedByThisRule": True,"normAliasScopeSHA256":norm.POLICY_SHA256,
        "currentNormTwoOriginalRecords":[{"coordinate":list(norm.VENDOR),"id":i,"modified":current.get((*norm.VENDOR,i))}
                                         for i in sorted(norm.IDS)] if matched else [],
        "currentNormLiveDetailEvidence":norm_provider_proof["liveDetailEvidence"]}
    return result


# The generic aggregate gate is unchanged. Diagnostics are fixed numeric or
# boolean values only, never names, raw rows, source text, paths or other free
# values. An unknown shape reports incomplete, not a favorable zero.
DEPENDENCY_SCOPES = ("go-build", "jiter-maintained-locked-source", "maven-build", "maven-ci", "maven-launcher", "node-embedded-npm", "node-host-os", "npm-build", "npm-ci", "npm-lock", "python-ci", "python-lock", "python-native-wheel", "python-runtime", "python-toolchain", "syft-tool", "trivy-tool")

HOST_SCOPES = frozenset(("maven-ci", "node-embedded-npm", "node-host-os", "npm-ci"))
VERIFY_ONLY_SCOPES = frozenset(("python-ci",))
COMMON_SCOPES = frozenset(DEPENDENCY_SCOPES) - HOST_SCOPES - VERIFY_ONLY_SCOPES
SEVERITIES = frozenset(("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"))


def required_dependency_scopes(hosted, preprod):
    if type(hosted) is not bool or type(preprod) is not bool:
        raise ValueError("Unknown aggregate dependency scope mode")
    return COMMON_SCOPES | (HOST_SCOPES if hosted else set()) | (VERIFY_ONLY_SCOPES if hosted and not preprod else set())


def count(value):
    return value if type(value) is int and 0 <= value < 2**31 else None


def safe_gate_projection(source, dependency, native, maven, vendor_gaps, gosu, expired, base, stages, scope_summary, *, hosted=False, preprod=False):
    required = required_dependency_scopes(hosted, preprod)
    result = {"sourceFindings": count(source), "dependencyUnresolvedAtResolution": count(dependency), "incompleteNative": count(native),
              "incompleteGoVendorScope": count(vendor_gaps),
              "incompleteMavenArchives": count(maven), "incompleteGosu": gosu is not False, "riskWindowExpired": expired is not False,
              "baseUnresolved": count(base.get("unresolvedOriginalFindings")), "baseIncomplete": count(base.get("incompleteBaseCount")),
              "stageCount": count(len(stages)), "stageIncomplete": count(sum(r.get("status") != "measured" for r in stages.values())),
              "dependencyScopes": {}, "unknownDependencyScopeCount": count(len(set(scope_summary) - set(DEPENDENCY_SCOPES))),
              "missingDependencyScopeCount": count(len(required - set(scope_summary))),
              "unexpectedKnownDependencyScopeCount": count(len((set(scope_summary) & set(DEPENDENCY_SCOPES)) - required))}
    for name in DEPENDENCY_SCOPES:
        if name not in scope_summary:
            continue
        item = scope_summary[name]
        result["dependencyScopes"][name] = {"raw": count(item.get("findings")), "unresolved": count(item.get("unresolvedFindings", item.get("findings"))),
            "acceptedRisk": count(item.get("acceptedRiskDisposition", {}).get("acceptedRiskFindings", 0))}
    final_counts = [row["unresolved"] for row in result["dependencyScopes"].values()]
    result["dependencyUnresolvedFinalSummary"] = (count(sum(final_counts)) if result["unknownDependencyScopeCount"] == result["missingDependencyScopeCount"] == result["unexpectedKnownDependencyScopeCount"] == 0
        and all(v is not None for v in final_counts) else None)
    # Independent fixed stage groups; a mixed consumer contributes to each
    # applicable group; an unrecognized group is counted, not printed.
    groups = {g: {"measured": 0, "incomplete": 0, "raw": 0, "unresolved": 0, "unknownCount": 0} for g in ("base", "application", "syft", "trivy", "identity-provider", "unknown")}
    for row in stages.values():
        consumers = row.get("consumers", [])
        roles = set()
        for c in consumers:
            if type(c) is not str:
                roles.add("unknown")
            elif c.startswith("base:"):
                roles.add("base")
            elif c.startswith("syft:"):
                roles.add("syft")
            elif c.startswith("trivy:"):
                roles.add("trivy")
            elif c == "preprod:idp":
                roles.add("identity-provider")
            elif c.split(":", 1)[0] in ("api", "web", "agent", "postgres", "redis", "gateway"):
                roles.add("application")
            else:
                roles.add("unknown")
        findings = row.get("findings")
        # An incomplete scan may fail before producing any raw severity counts.
        # Missing/extra/invalid severities are unknown, not a measured zero.
        numbers = [count(v) for v in findings.values()] if type(findings) is dict and set(findings) == SEVERITIES else None
        raw = count(sum(numbers)) if numbers is not None and all(v is not None for v in numbers) else None
        unresolved = count(row.get("acceptedRiskDisposition", {}).get("unresolvedFindings", raw))
        for g in roles or {"unknown"}:
            target = groups[g]
            target["measured" if row.get("status") == "measured" else "incomplete"] += 1
            if raw is None or unresolved is None:
                target["unknownCount"] += 1
            else:
                target["raw"] += raw
                target["unresolved"] += unresolved
    result["stageGroups"] = groups
    return result
