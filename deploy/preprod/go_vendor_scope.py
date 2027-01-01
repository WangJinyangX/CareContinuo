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
    result["remainingToolRows"] = public_remaining_tool_rows(scope_summary)
    return result


# Diagnostic only, never a new acceptance gate. No arbitrary free-form reason or filesystem path is emitted.
PUBLIC_TOOL_REASONS = {
    "no exact reviewed scope":"no-reviewed-scope",
    "current actual tool, recipe, or source provenance differs from reviewed identities":"tool-identity-difference",
    "actual Syft compiler vendor scope requires independent applicability decision":"vendor-scope",
    "reviewed module scope intersects actual replacement namespace":"replacement-scope",
    "current exact Go norm historical source absence or two-official-record scope differs":"norm-historical-scope",
    "current exact historical metadata code, provider or physical layer source absence differs":"historical-metadata-scope",
    "actual code/metadata role or physical identities changed":"actual-role-difference",
    "official reviewed scope, package, or current advisory revision differs":"official-record-difference",
    "actual source ZIP present in independent audit; proved not used by target build/test/link, separate scope decision still required":"audit-source-only",
    "current precise official import/reciprocal alias/parent-version evidence not sufficient":"official-scope-insufficient",
}
PUBLIC_GO_MODULE=re.compile(r"(?:stdlib|toolchain|(?:[a-z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z0-9-]+/[a-zA-Z0-9_.~+-]+(?:/[a-zA-Z0-9_.~+-]+)*)")
PUBLIC_GO_VERSION=re.compile(r"[vV]?[0-9][0-9A-Za-z.+~_-]{0,100}")
PUBLIC_ADVISORY=re.compile(r"(?:GO|CVE)-[0-9]{4}-[0-9]{3,12}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")

PUBLIC_TOOL_COORDINATES = {
    'syft-tool': frozenset((
        ('github.com/docker/distribution', '2.8.3+incompatible'),
        ('github.com/gobwas/ws', '1.2.1'),
        ('github.com/gogo/protobuf', '1.1.1'),
        ('github.com/golang/glog', '0.0.0-20160126235308-23def4e6c14b'),
        ('github.com/grpc-ecosystem/grpc-gateway', '1.16.0'),
        ('github.com/hashicorp/go-retryablehttp', '0.5.3'),
        ('github.com/klauspost/compress', '1.4.1'),
        ('github.com/miekg/dns', '1.0.14'),
        ('github.com/pkg/sftp', '1.10.1'),
        ('github.com/prometheus/client_golang', '0.9.1'),
        ('github.com/prometheus/client_golang', '1.0.0'),
        ('github.com/prometheus/client_golang', '1.4.0'),
        ('github.com/sirupsen/logrus', '1.2.0'),
        ('github.com/sirupsen/logrus', '1.4.2'),
        ('github.com/sirupsen/logrus', '1.7.0'),
        ('github.com/ulikunitz/xz', '0.5.8'),
        ('github.com/yuin/goldmark', '1.1.25'),
        ('github.com/yuin/goldmark', '1.1.27'),
        ('github.com/yuin/goldmark', '1.1.32'),
        ('github.com/yuin/goldmark', '1.2.1'),
        ('github.com/yuin/goldmark', '1.3.5'),
        ('github.com/yuin/goldmark', '1.4.13'),
        ('go.etcd.io/etcd/client/pkg/v3', '3.5.1'),
        ('go.opentelemetry.io/otel/exporters/otlp/otlptrace', '1.48.0'),
        ('golang.org/x/crypto', '0.0.0-20180904163835-0709b304e793'),
        ('golang.org/x/crypto', '0.0.0-20181029021203-45a5f77698d3'),
        ('golang.org/x/crypto', '0.0.0-20190308221718-c2843e01d9a2'),
        ('golang.org/x/crypto', '0.0.0-20190510104115-cbcb75029529'),
        ('golang.org/x/crypto', '0.0.0-20190605123033-f99c8df09eb5'),
        ('golang.org/x/crypto', '0.0.0-20190820162420-60c769a6c586'),
        ('golang.org/x/crypto', '0.0.0-20190923035154-9ee001bba392'),
        ('golang.org/x/crypto', '0.0.0-20191011191535-87dc89f01550'),
        ('golang.org/x/crypto', '0.0.0-20200622213623-75b288015ac9'),
        ('golang.org/x/crypto', '0.0.0-20210817164053-32db794688a5'),
        ('golang.org/x/crypto', '0.0.0-20210921155107-089bfa567519'),
        ('golang.org/x/crypto', '0.0.0-20220622213112-05595931fe9d'),
        ('golang.org/x/crypto', '0.13.0'),
        ('golang.org/x/crypto', '0.19.0'),
        ('golang.org/x/crypto', '0.23.0'),
        ('golang.org/x/crypto', '0.33.0'),
        ('golang.org/x/crypto', '0.52.1-0.20260526024921-9beb694f9766'),
        ('golang.org/x/image', '0.0.0-20190227222117-0694c2d4d067'),
        ('golang.org/x/image', '0.0.0-20190802002840-cff245a6509b'),
        ('golang.org/x/mod', '0.0.0-20190513183733-4bf6d317e70e'),
        ('golang.org/x/mod', '0.1.0'),
        ('golang.org/x/mod', '0.1.1-0.20191105210325-c90efee705ee'),
        ('golang.org/x/mod', '0.1.1-0.20191107180719-034126e5016b'),
        ('golang.org/x/mod', '0.12.0'),
        ('golang.org/x/mod', '0.15.0'),
        ('golang.org/x/mod', '0.17.0'),
        ('golang.org/x/mod', '0.2.0'),
        ('golang.org/x/mod', '0.3.0'),
        ('golang.org/x/mod', '0.36.1-0.20261204171627-32bf2f0c693c'),
        ('golang.org/x/mod', '0.4.0'),
        ('golang.org/x/mod', '0.4.1'),
        ('golang.org/x/mod', '0.4.2'),
        ('golang.org/x/mod', '0.5.0'),
        ('golang.org/x/mod', '0.6.0-dev.0.20220419223038-86c51ed26bb4'),
        ('golang.org/x/mod', '0.8.0'),
        ('golang.org/x/net', '0.0.0-20180724234803-3673e40ba225'),
        ('golang.org/x/net', '0.0.0-20180826012351-8a410e7b638d'),
        ('golang.org/x/net', '0.0.0-20181023162649-9b4f9f5ad519'),
        ('golang.org/x/net', '0.0.0-20181114220301-adae6a3d119a'),
        ('golang.org/x/net', '0.0.0-20190108225652-1e06a53dbb7e'),
        ('golang.org/x/net', '0.0.0-20190213061140-3a22650c66bd'),
        ('golang.org/x/net', '0.0.0-20190311183353-d8887717615a'),
        ('golang.org/x/net', '0.0.0-20190404232315-eb5bcb51f2a3'),
        ('golang.org/x/net', '0.0.0-20190501004415-9ce7a6920f09'),
        ('golang.org/x/net', '0.0.0-20190503192946-f4e77d36d62c'),
        ('golang.org/x/net', '0.0.0-20190603091049-60506f45cf65'),
        ('golang.org/x/net', '0.0.0-20190613194153-d28f0bde5980'),
        ('golang.org/x/net', '0.0.0-20190620200207-3b0461eec859'),
        ('golang.org/x/net', '0.0.0-20190628185345-da137c7871d7'),
        ('golang.org/x/net', '0.0.0-20190724013045-ca1201d0de80'),
        ('golang.org/x/net', '0.0.0-20190923162816-aa69164e4478'),
        ('golang.org/x/net', '0.0.0-20191209160850-c0dbc17a3553'),
        ('golang.org/x/net', '0.0.0-20200114155413-6afb5195e5aa'),
        ('golang.org/x/net', '0.0.0-20200202094626-16171245cfb2'),
        ('golang.org/x/net', '0.0.0-20200222125558-5a598a2470a0'),
        ('golang.org/x/net', '0.0.0-20200226121028-0de0cce0169b'),
        ('golang.org/x/net', '0.0.0-20200301022130-244492dfa37a'),
        ('golang.org/x/net', '0.0.0-20200324143707-d3edc9973b7e'),
        ('golang.org/x/net', '0.0.0-20200501053045-e0ff5e5a1de5'),
        ('golang.org/x/net', '0.0.0-20200506145744-7e3656a0809f'),
        ('golang.org/x/net', '0.0.0-20200513185701-a91f0712d120'),
        ('golang.org/x/net', '0.0.0-20200520182314-0ba52f642ac2'),
        ('golang.org/x/net', '0.0.0-20200625001655-4c5254603344'),
        ('golang.org/x/net', '0.0.0-20200707034311-ab3426394381'),
        ('golang.org/x/net', '0.0.0-20200822124328-c89045814202'),
        ('golang.org/x/net', '0.0.0-20201021035429-f5854403a974'),
        ('golang.org/x/net', '0.0.0-20201031054903-ff519b6c9102'),
        ('golang.org/x/net', '0.0.0-20201110031124-69a78807bb2b'),
        ('golang.org/x/net', '0.0.0-20201209123823-ac852fbbde11'),
        ('golang.org/x/net', '0.0.0-20210119194325-5f4716e94777'),
        ('golang.org/x/net', '0.0.0-20210226172049-e18ecbb05110'),
        ('golang.org/x/net', '0.0.0-20210316092652-d523dce5a7f4'),
        ('golang.org/x/net', '0.0.0-20210405180319-a5a99cb37ef4'),
        ('golang.org/x/net', '0.0.0-20210410081132-afb366fc7cd1'),
        ('golang.org/x/net', '0.0.0-20210503060351-7fd8e65b6420'),
        ('golang.org/x/net', '0.0.0-20210813160813-60bc85c4be6d'),
        ('golang.org/x/net', '0.0.0-20211112202133-69e39bad7dc2'),
        ('golang.org/x/net', '0.0.0-20220722155237-a158d28d115b'),
        ('golang.org/x/net', '0.10.0'),
        ('golang.org/x/net', '0.15.0'),
        ('golang.org/x/net', '0.21.0'),
        ('golang.org/x/net', '0.25.0'),
        ('golang.org/x/net', '0.55.1-0.20261201025511-4a8894ccf416'),
        ('golang.org/x/net', '0.6.0'),
        ('golang.org/x/net', '0.63.0'),
        ('golang.org/x/net', '0.7.0'),
        ('golang.org/x/oauth2', '0.0.0-20180821212333-d2e6202438be'),
        ('golang.org/x/oauth2', '0.0.0-20190226205417-e64efc72b421'),
        ('golang.org/x/oauth2', '0.0.0-20190604053449-0f29369cfe45'),
        ('golang.org/x/oauth2', '0.0.0-20191202225959-858c2ad4c8b6'),
        ('golang.org/x/oauth2', '0.0.0-20200107190931-bf48bf16ab8d'),
        ('golang.org/x/oauth2', '0.0.0-20200902213428-5d25da1a8d43'),
        ('golang.org/x/oauth2', '0.0.0-20201109201403-9fd604954f58'),
        ('golang.org/x/oauth2', '0.0.0-20201208152858-08078c50e5b5'),
        ('golang.org/x/oauth2', '0.0.0-20210218202405-ba52d332ba99'),
        ('golang.org/x/oauth2', '0.0.0-20210220000619-9bb904979d93'),
        ('golang.org/x/oauth2', '0.0.0-20210313182246-cd4f82c27b84'),
        ('golang.org/x/oauth2', '0.0.0-20210514164344-f6687ab2804c'),
        ('golang.org/x/oauth2', '0.0.0-20210628180205-a41e5a781914'),
        ('golang.org/x/oauth2', '0.0.0-20210805134026-6f1e6394065a'),
        ('golang.org/x/oauth2', '0.0.0-20210819190943-2bc19b11175f'),
        ('golang.org/x/oauth2', '0.0.0-20211005180243-6b3c2da341f1'),
        ('golang.org/x/oauth2', '0.0.0-20211104180415-d3ed0bb246c8'),
        ('golang.org/x/sys', '0.0.0-20180823144017-11551d06cbcc'),
        ('golang.org/x/sys', '0.0.0-20180830151530-49385e6e1522'),
        ('golang.org/x/sys', '0.0.0-20180905080454-ebe1bf3edb33'),
        ('golang.org/x/sys', '0.0.0-20181026203630-95b1ffbd15a5'),
        ('golang.org/x/sys', '0.0.0-20181116152217-5ac8a444bdc5'),
        ('golang.org/x/sys', '0.0.0-20190215142949-d0b11bdaac8a'),
        ('golang.org/x/sys', '0.0.0-20190222072716-a9d3bda3a223'),
        ('golang.org/x/sys', '0.0.0-20190312061237-fead79001313'),
        ('golang.org/x/sys', '0.0.0-20190412213103-97732733099d'),
        ('golang.org/x/sys', '0.0.0-20190422165155-953cdadca894'),
        ('golang.org/x/sys', '0.0.0-20190502145724-3ef323f4f1fd'),
        ('golang.org/x/sys', '0.0.0-20190507160741-ecd444e8653b'),
        ('golang.org/x/sys', '0.0.0-20190606165138-5da285871e9c'),
        ('golang.org/x/sys', '0.0.0-20190624142023-c5567b49c5d0'),
        ('golang.org/x/sys', '0.0.0-20190726091711-fc99dfbffb4e'),
        ('golang.org/x/sys', '0.0.0-20190922100055-0a153f010e69'),
        ('golang.org/x/sys', '0.0.0-20190924154521-2837fb4f24fe'),
        ('golang.org/x/sys', '0.0.0-20191001151750-bb3f8db39f24'),
        ('golang.org/x/sys', '0.0.0-20191008105621-543471e840be'),
        ('golang.org/x/sys', '0.0.0-20191026070338-33540a1f6037'),
        ('golang.org/x/sys', '0.0.0-20191204072324-ce4227a45e2e'),
        ('golang.org/x/sys', '0.0.0-20191228213918-04cbcbbfeed8'),
        ('golang.org/x/sys', '0.0.0-20200113162924-86b910548bc1'),
        ('golang.org/x/sys', '0.0.0-20200116001909-b77594299b42'),
        ('golang.org/x/sys', '0.0.0-20200122134326-e047566fdf82'),
        ('golang.org/x/sys', '0.0.0-20200124204421-9fbb57f87de9'),
        ('golang.org/x/sys', '0.0.0-20200202164722-d101bd2416d5'),
        ('golang.org/x/sys', '0.0.0-20200212091648-12a6c2dcc1e4'),
        ('golang.org/x/sys', '0.0.0-20200223170610-d5e6a3e2c0ae'),
        ('golang.org/x/sys', '0.0.0-20200302150141-5c8b2ff67527'),
        ('golang.org/x/sys', '0.0.0-20200323222414-85ca7c5b95cd'),
        ('golang.org/x/sys', '0.0.0-20200331124033-c3d80250170d'),
        ('golang.org/x/sys', '0.0.0-20200501052902-10377860bb8e'),
        ('golang.org/x/sys', '0.0.0-20200511232937-7e40ca221e25'),
        ('golang.org/x/sys', '0.0.0-20200515095857-1151b9dac4a9'),
        ('golang.org/x/sys', '0.0.0-20200523222454-059865788121'),
        ('golang.org/x/sys', '0.0.0-20200803210538-64077c9b5642'),
        ('golang.org/x/sys', '0.0.0-20200905004654-be1d3432aa8f'),
        ('golang.org/x/sys', '0.0.0-20200930185726-fdedc70b468f'),
        ('golang.org/x/sys', '0.0.0-20201119102817-f84b799fce68'),
        ('golang.org/x/sys', '0.0.0-20201201145000-ef89a241ccb3'),
        ('golang.org/x/sys', '0.0.0-20210104204734-6f8348627aad'),
        ('golang.org/x/sys', '0.0.0-20210119212857-b64e53b001e4'),
        ('golang.org/x/sys', '0.0.0-20210124154548-22da62e12c0c'),
        ('golang.org/x/sys', '0.0.0-20210220050731-9a76102bfb43'),
        ('golang.org/x/sys', '0.0.0-20210303074136-134d130e1a04'),
        ('golang.org/x/sys', '0.0.0-20210305230114-8fe3ee5dd75b'),
        ('golang.org/x/sys', '0.0.0-20210315160823-c6e025ad8005'),
        ('golang.org/x/sys', '0.0.0-20210320140829-1e4c9ba3b0c4'),
        ('golang.org/x/sys', '0.0.0-20210330210617-4fbd30eecc44'),
        ('golang.org/x/sys', '0.0.0-20210403161142-5e06dd20ab57'),
        ('golang.org/x/sys', '0.0.0-20210423082822-04245dca01da'),
        ('golang.org/x/sys', '0.0.0-20210510120138-977fb7262007'),
        ('golang.org/x/sys', '0.0.0-20210514084401-e8d321eab015'),
        ('golang.org/x/sys', '0.0.0-20210603125802-9665404d3644'),
        ('golang.org/x/sys', '0.0.0-20210615035016-665e8c7367d1'),
        ('golang.org/x/sys', '0.0.0-20210616094352-59db8d763f22'),
        ('golang.org/x/sys', '0.0.0-20210630005230-0f9fa26af87c'),
        ('golang.org/x/sys', '0.0.0-20210806184541-e5e7981a1069'),
        ('golang.org/x/sys', '0.0.0-20210809222454-d867a43fc93e'),
        ('golang.org/x/sys', '0.0.0-20210816183151-1e6c022a8912'),
        ('golang.org/x/sys', '0.0.0-20210823070655-63515b42dcdf'),
        ('golang.org/x/sys', '0.0.0-20210908233432-aa78b53d3365'),
        ('golang.org/x/sys', '0.0.0-20210927094055-39ccf1dd6fa6'),
        ('golang.org/x/sys', '0.0.0-20211007075335-d3039528d8ac'),
        ('golang.org/x/sys', '0.0.0-20211124211545-fe61309f8881'),
        ('golang.org/x/sys', '0.0.0-20211205182925-97ca703d548d'),
        ('golang.org/x/sys', '0.0.0-20220310020820-b874c991c1a5'),
        ('golang.org/x/sys', '0.0.0-20220408201424-a24fb2fb8a0f'),
        ('golang.org/x/sys', '0.0.0-20220520151302-bc2c85ada10a'),
        ('golang.org/x/sys', '0.0.0-20220715151400-c0bba94af5f8'),
        ('golang.org/x/sys', '0.0.0-20220722155257-8c9f86f7a55f'),
        ('golang.org/x/sys', '0.12.0'),
        ('golang.org/x/sys', '0.17.0'),
        ('golang.org/x/sys', '0.20.0'),
        ('golang.org/x/sys', '0.30.0'),
        ('golang.org/x/sys', '0.5.0'),
        ('golang.org/x/sys', '0.6.0'),
        ('golang.org/x/sys', '0.8.0'),
        ('golang.org/x/text', '0.0.0-20170915032832-14c0d48ead0c'),
        ('golang.org/x/text', '0.13.0'),
        ('golang.org/x/text', '0.14.0'),
        ('golang.org/x/text', '0.15.0'),
        ('golang.org/x/text', '0.22.0'),
        ('golang.org/x/text', '0.3.0'),
        ('golang.org/x/text', '0.3.1-0.20180807135948-17ff2d5776d2'),
        ('golang.org/x/text', '0.3.2'),
        ('golang.org/x/text', '0.3.3'),
        ('golang.org/x/text', '0.3.4'),
        ('golang.org/x/text', '0.3.5'),
        ('golang.org/x/text', '0.3.6'),
        ('golang.org/x/text', '0.3.7'),
        ('golang.org/x/text', '0.37.0'),
        ('golang.org/x/text', '0.7.0'),
        ('golang.org/x/text', '0.9.0'),
        ('google.golang.org/grpc', '1.19.0'),
        ('google.golang.org/grpc', '1.20.1'),
        ('google.golang.org/grpc', '1.21.1'),
        ('google.golang.org/grpc', '1.23.0'),
        ('google.golang.org/grpc', '1.25.1'),
        ('google.golang.org/grpc', '1.26.0'),
        ('google.golang.org/grpc', '1.27.0'),
        ('google.golang.org/grpc', '1.27.1'),
        ('google.golang.org/grpc', '1.28.0'),
        ('google.golang.org/grpc', '1.29.1'),
        ('google.golang.org/grpc', '1.30.0'),
        ('google.golang.org/grpc', '1.31.0'),
        ('google.golang.org/grpc', '1.31.1'),
        ('google.golang.org/grpc', '1.33.1'),
        ('google.golang.org/grpc', '1.33.2'),
        ('google.golang.org/grpc', '1.34.0'),
        ('google.golang.org/grpc', '1.35.0'),
        ('google.golang.org/grpc', '1.36.0'),
        ('google.golang.org/grpc', '1.36.1'),
        ('google.golang.org/grpc', '1.37.0'),
        ('google.golang.org/grpc', '1.37.1'),
        ('google.golang.org/grpc', '1.38.0'),
        ('google.golang.org/grpc', '1.39.0'),
        ('google.golang.org/grpc', '1.39.1'),
        ('google.golang.org/grpc', '1.40.0'),
        ('google.golang.org/grpc', '1.40.1'),
        ('google.golang.org/grpc', '1.42.0'),
        ('google.golang.org/protobuf', '0.0.0-20200109180630-ec00e32a8dfd'),
        ('google.golang.org/protobuf', '0.0.0-20200221191635-4d8936d0db64'),
        ('google.golang.org/protobuf', '0.0.0-20200228230310-ab0ca4ff8a60'),
        ('google.golang.org/protobuf', '1.20.1-0.20200309200217-e05f789c0967'),
        ('google.golang.org/protobuf', '1.21.0'),
        ('google.golang.org/protobuf', '1.22.0'),
        ('google.golang.org/protobuf', '1.23.0'),
        ('google.golang.org/protobuf', '1.23.1-0.20200526195155-81db48ad09cc'),
        ('google.golang.org/protobuf', '1.24.0'),
        ('google.golang.org/protobuf', '1.25.0'),
        ('google.golang.org/protobuf', '1.26.0'),
        ('google.golang.org/protobuf', '1.26.0-rc.1'),
        ('google.golang.org/protobuf', '1.27.1'),
        ('gopkg.in/yaml.v2', '2.2.1'),
        ('gopkg.in/yaml.v2', '2.2.2'),
        ('gopkg.in/yaml.v2', '2.2.3'),
        ('gopkg.in/yaml.v2', '2.2.4'),
        ('gopkg.in/yaml.v2', '2.2.5'),
        ('gopkg.in/yaml.v3', '3.0.0-20200313102051-9f266ea9e77c'),
        ('gopkg.in/yaml.v3', '3.0.0-20210107192922-496545a6307b'),
        ('rsc.io/pdf', '0.1.1'),
    )),
    'trivy-tool': frozenset((
        ('filippo.io/edwards25519', '1.1.0'),
        ('github.com/docker/distribution', '2.8.3+incompatible'),
        ('github.com/docker/docker', '28.5.2+incompatible'),
        ('github.com/gorilla/websocket', '1.4.2'),
        ('github.com/klauspost/compress', '1.4.1'),
        ('github.com/sirupsen/logrus', '1.7.0'),
        ('github.com/sirupsen/logrus', '1.8.1'),
        ('github.com/ulikunitz/xz', '0.5.8'),
        ('go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc', '1.47.0'),
        ('go.opentelemetry.io/otel/exporters/otlp/otlptrace', '1.47.0'),
        ('go.opentelemetry.io/otel/exporters/otlp/otlptrace', '1.48.0'),
        ('go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc', '1.47.0'),
        ('golang.org/x/crypto', '0.0.0-20190308221718-c2843e01d9a2'),
        ('golang.org/x/crypto', '0.0.0-20200622213623-75b288015ac9'),
        ('golang.org/x/crypto', '0.0.0-20210513164829-c07d793c2f9a'),
        ('golang.org/x/crypto', '0.0.0-20220622213112-05595931fe9d'),
        ('golang.org/x/crypto', '0.52.1-0.20260526024921-9beb694f9766'),
        ('golang.org/x/mod', '0.36.1-0.20261204171627-32bf2f0c693c'),
        ('golang.org/x/net', '0.0.0-20190311183353-d8887717615a'),
        ('golang.org/x/net', '0.0.0-20190404232315-eb5bcb51f2a3'),
        ('golang.org/x/net', '0.0.0-20190603091049-60506f45cf65'),
        ('golang.org/x/net', '0.0.0-20200301022130-244492dfa37a'),
        ('golang.org/x/net', '0.0.0-20201202161906-c7110b5ffcbb'),
        ('golang.org/x/net', '0.0.0-20210226172049-e18ecbb05110'),
        ('golang.org/x/net', '0.0.0-20211112202133-69e39bad7dc2'),
        ('golang.org/x/net', '0.0.0-20211123203042-d83791d6bcd9'),
        ('golang.org/x/net', '0.55.1-0.20261201025511-4a8894ccf416'),
        ('golang.org/x/net', '0.62.0'),
        ('golang.org/x/oauth2', '0.0.0-20180821212333-d2e6202438be'),
        ('golang.org/x/sys', '0.0.0-20190215142949-d0b11bdaac8a'),
        ('golang.org/x/sys', '0.0.0-20190222072716-a9d3bda3a223'),
        ('golang.org/x/sys', '0.0.0-20190412213103-97732733099d'),
        ('golang.org/x/sys', '0.0.0-20190916202348-b4ddaad3f8a3'),
        ('golang.org/x/sys', '0.0.0-20191008105621-543471e840be'),
        ('golang.org/x/sys', '0.0.0-20191010194322-b09406accb47'),
        ('golang.org/x/sys', '0.0.0-20191026070338-33540a1f6037'),
        ('golang.org/x/sys', '0.0.0-20200116001909-b77594299b42'),
        ('golang.org/x/sys', '0.0.0-20200202164722-d101bd2416d5'),
        ('golang.org/x/sys', '0.0.0-20200223170610-d5e6a3e2c0ae'),
        ('golang.org/x/sys', '0.0.0-20200831180312-196b9ba8737a'),
        ('golang.org/x/sys', '0.0.0-20200930185726-fdedc70b468f'),
        ('golang.org/x/sys', '0.0.0-20201119102817-f84b799fce68'),
        ('golang.org/x/sys', '0.0.0-20201204225414-ed752295db88'),
        ('golang.org/x/sys', '0.0.0-20210124154548-22da62e12c0c'),
        ('golang.org/x/sys', '0.0.0-20210423082822-04245dca01da'),
        ('golang.org/x/sys', '0.0.0-20210510120138-977fb7262007'),
        ('golang.org/x/sys', '0.0.0-20210615035016-665e8c7367d1'),
        ('golang.org/x/sys', '0.0.0-20210630005230-0f9fa26af87c'),
        ('golang.org/x/sys', '0.0.0-20220715151400-c0bba94af5f8'),
        ('golang.org/x/sys', '0.1.0'),
        ('golang.org/x/text', '0.3.0'),
        ('golang.org/x/text', '0.3.2'),
        ('golang.org/x/text', '0.3.3'),
        ('golang.org/x/text', '0.3.5'),
        ('golang.org/x/text', '0.3.6'),
        ('golang.org/x/text', '0.37.0'),
        ('gopkg.in/yaml.v2', '2.0.0-20160928153709-a5b47d31c556'),
        ('gopkg.in/yaml.v2', '2.2.2'),
        ('gopkg.in/yaml.v2', '2.2.3'),
        ('gopkg.in/yaml.v2', '2.2.4'),
        ('gopkg.in/yaml.v3', '3.0.0-20200313102051-9f266ea9e77c'),
    )),
}


def public_remaining_tool_rows(summary):
    out={}
    for scope in ("syft-tool","trivy-tool"):
        item=summary.get(scope,{}) if isinstance(summary,dict) else {}
        if not isinstance(item,dict):continue
        old=item.get("reviewedScopeDisposition",{}); accepted=item.get("acceptedRiskDisposition",{})
        if not isinstance(old,dict) or not isinstance(accepted,dict) or not isinstance(old.get("unresolvedOriginalRows"),list):continue
        def key(r):
            if not isinstance(r,dict) or not isinstance(r.get("coordinate"),list) or len(r["coordinate"])!=2:return None
            n,v=r["coordinate"]; ident=r.get("id")
            if not all(isinstance(x,str) for x in (n,v,ident)) or len(n)>250 or not PUBLIC_GO_MODULE.fullmatch(n) or any(part in (".","..") for part in n.split("/")) or not PUBLIC_GO_VERSION.fullmatch(v) or not PUBLIC_ADVISORY.fullmatch(ident):return None
            return (n,v,ident) if (n,v) in PUBLIC_TOOL_COORDINATES[scope] else None
        approved=accepted.get("acceptedUnremediatedRiskRows",[])
        if not isinstance(approved,list):continue
        removed={k for r in approved if (k:=key(r)) is not None}
        # Keep unknowns as counts, not arbitrary string projections.
        safe=[];unknown=0;seen=set()
        for r in old["unresolvedOriginalRows"]:
            k=key(r)
            if k is None or k in seen:unknown+=1;continue
            seen.add(k)
            if k in removed:continue
            safe.append({"package":k[0],"version":k[1],"id":k[2],"reason":PUBLIC_TOOL_REASONS.get(r.get("reason"),"other-or-unknown") if isinstance(r.get("reason"),str) else "other-or-unknown"})
        out[scope]={"remainingCount":count(item.get("unresolvedFindings")),"rows":safe,"unknownRows":unknown}
    return out


def public_unbound_native_rows(scopes):
    out=[];unknown=0
    if not isinstance(scopes,dict):return {"rows":[],"unknownRows":1}
    for scope,value in scopes.items():
        if scope not in ("runtime","ci") or not isinstance(value,dict):unknown+=1;continue
        rows=value.get("unboundBundledNativeMembers",[])
        if not isinstance(rows,list):unknown+=1;continue
        for r in rows:
            if (not isinstance(r,dict) or r.get("package") not in ("pydantic-core","jiter") or r.get("role")!="bundled-native-source-unbound"
                    or not isinstance(r.get("wheelSha256"),str) or not DIGEST.fullmatch(r["wheelSha256"]) or not isinstance(r.get("sha256"),str) or not HEX.fullmatch(r["sha256"])
                    or count(r.get("bytes")) is None or not isinstance(r.get("member"),str)):unknown+=1;continue
            out.append({"scope":scope,"package":r["package"],"wheelSHA256":r["wheelSha256"],"nativeMemberSHA256":r["sha256"],"bytes":r["bytes"],"memberIdentitySHA256":hashlib.sha256(r["member"].encode()).hexdigest(),"role":"bundled-native-source-unbound"})
    return {"rows":out,"unknownRows":unknown}


# Small diagnostic only. No exception message, path, PURL or arbitrary string is exposed.
IMAGE_COVERAGE_PHASES=frozenset(("image-identity","package-inventory","sbom-identity","component-set","root-apk-coverage","bundled-descriptor","foreign-descriptors","complete"))
def safe_image_coverage_diagnostic(row):
    d=row.get("coverageDiagnostic",{});d=d if isinstance(d,dict) else {}
    phase=d.get("phase");category=row.get("errorCategory")
    out={"phase":phase if isinstance(phase,str) and phase in IMAGE_COVERAGE_PHASES else None,"errorCategory":category if isinstance(category,str) and category in ("CalledProcessError","OSError","ValueError","KeyError") else None}
    for key in ("rootCount","reportedCount","extraCount","missingCount"):
        if key in d:out[key]=count(d[key])
    if "bundledMatched" in d:out["bundledMatched"]=d["bundledMatched"] if type(d["bundledMatched"]) is bool else None
    return out
