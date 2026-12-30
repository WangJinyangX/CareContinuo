"""Apply only frozen, independently evidenced Go build-tool applicability scopes.

Actual original OSV results remain intact. This is not a general advisory filter:
exact public review identity, actual code/metadata role and evidence must all match.
No scope is valid merely because a package was not linked or the scan reports zero.
"""
import base64
import hashlib
import json
from pathlib import Path
import re
import go_vendor_scope
import go_norm_alias_scope as norm
import historical_metadata_scope
import syft_maintenance

POLICY_SHA = "d7965c340e525745c1cee81bc72f9807a77a592af7e83a29b85a6c7c80adbd40"
POLICY = Path(__file__).with_name("reviewed-tool-code-scope-v1.json")
HEX = re.compile(r"[a-f0-9]{64}")
MATERIAL = re.compile(r"([a-f0-9]{64})  \./(.+)/@v/(v[^/]+)\.(mod|info|zip)")
TYPES = ("mod", "info", "zip")
PARENT = ("go.opentelemetry.io/otel/exporters/otlp/otlptrace", "1.48.0", "GHSA-fjhj-hvgg-j937")
PARENT_RAW = "fe0f2f5848fde663381fa2731a652938db1e11cb2e1b3fd903861545c3c68146"
# Actual official Go 1.27.5 vendor manifests contain these 14 module names.
# Syft has not retained a separate complete compiler-vendor identity inventory;
# never infer a non-executing role for these toolchain-owned namespaces there.
GO_TOOL_VENDOR_MODULES = frozenset(("github.com/google/pprof", "github.com/ianlancetaylor/demangle", "golang.org/x/arch", "golang.org/x/build", "golang.org/x/crypto", "golang.org/x/mod", "golang.org/x/net", "golang.org/x/sync", "golang.org/x/sys", "golang.org/x/telemetry", "golang.org/x/term", "golang.org/x/text", "golang.org/x/tools", "rsc.io/markdown"))
# Exact public official Go1.27.5 distribution source manifests. These bytes
# were independently matched to the official distribution and actual Trivy
# builder, but the Syft builder must provide its OWN verified layer identity.
# Verified exact Docker Official Image Go base from the two actual latest
# selected stage receipts and public registry raw index/platform manifests.
SYFT_GO_BASE_REFERENCE = "golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968"
SYFT_GO_BASE = {
    "rootDigest": "sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968",
    "platformManifestDigest": "sha256:36cfc34f83827376c65008785f9be4be7928cfc9ac6c211f891b5380c15e4f5c",
    "configDigest": "sha256:3eb57f1b6adebd88f6afa0ff32e7071071e3155c5bc6354b2997e993652b81dc",
    "layers": ["sha256:75f1d9657d880da5f75298e8f40e9928bb6e260c50d26f97af196845307e3064", "sha256:f3f7da6b00d689095d7198427f2b81713afb62eef2faa85ccad5249302a7f84c", "sha256:c62b0148386f88f9c74f756825345851d7fd5983873fdf5b46e9c7b27207496f", "sha256:0651554b39f1440ea7b1938dcb3ce317b9992a18b0cd95272330a2d4a30804d5", "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"],
    "packedLayerDigests": ["sha256:881fc932939efef04ca120ad44bbd2c0917851eb247aa4995428afb1e80ede17", "sha256:72f614bf3966409bd2ca80488bd492f9bf3a8f2d66f7d1b4404ded9f7ca83924", "sha256:690722e8f1df5048295007d73ea58a54f9aa14d3b57620d0c399b4aea0e5ad19", "sha256:9f2118ea6240aa9991ee11cc0aad94c98c666be58034065bbea453eef898e8ca", "sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1"],
}
GO_VENDOR_ROOTS = ("usr/local/go/src/vendor", "usr/local/go/src/cmd/vendor")


def reviewed_syft_vendor_base(base, stage):
    registry = base.get("registry", {})
    actual = {"rootDigest": registry.get("rootDigest"), "platformManifestDigest": registry.get("platformManifestDigest"),
              "configDigest": registry.get("configDigest"), "layers": base.get("layers"), "packedLayerDigests": registry.get("compressedLayers")}
    if (base.get("ref") != SYFT_GO_BASE_REFERENCE or actual != SYFT_GO_BASE or base.get("configDigest") != actual["configDigest"]
            or stage.get("platform") != base.get("platform") or stage.get("layers", [])[:len(actual["layers"])] != actual["layers"]):
        raise ValueError("Actual Syft compiler does not descend from the exact reviewed official Go base")
    return actual


def vendor_base_archive_proof(base, actual_layers, actual_packed):
    if not base or len(base.get("layers", [])) != len(base.get("packedLayerDigests", [])) or not base["layers"]:
        raise ValueError("Missing verified official Go base layer chain")
    count = len(base["layers"])
    if actual_layers[:count] != base["layers"] or actual_packed[:count] != base["packedLayerDigests"] or len(actual_layers) != len(actual_packed) or len(actual_layers) < count:
        raise ValueError("Actual Syft builder official Go layer prefix differs")
    return {"officialBase": base, "protectedVendorRoots": list(GO_VENDOR_ROOTS), "checkedLaterLayerCount": len(actual_layers) - count, "noLaterVendorTreeWritesOrWhiteoutsOrLinks": True}


GO_VENDOR_MANIFESTS = {
    "usr/local/go/src/vendor/modules.txt": (986, "94e8a66588033bd30b6547250898f776102314a08b2f6adbc05dc9caa0d0e65e", (
        ("golang.org/x/crypto", "0.52.1-0.20260526024921-9beb694f9766"), ("golang.org/x/net", "0.55.1-0.20261201025511-4a8894ccf416"), ("golang.org/x/sys", "0.45.0"), ("golang.org/x/text", "0.37.0"))),
    "usr/local/go/src/cmd/vendor/modules.txt": (5927, "24e177a9f6bd5a310e19d09fe1d5cee5f8fee24779f93e97d8db33bfbf72b228", (
        ("github.com/google/pprof", "0.0.0-20260507013755-92041b743c96"), ("github.com/ianlancetaylor/demangle", "0.0.0-20250417193237-f615e6bd150b"),
        ("golang.org/x/arch", "0.27.1-0.20260521044007-9c1a596a2c97"), ("golang.org/x/build", "0.0.0-20260522210304-d55d0041b921"),
        ("golang.org/x/mod", "0.36.1-0.20261204171627-32bf2f0c693c"), ("golang.org/x/sync", "0.20.0"), ("golang.org/x/sys", "0.45.0"),
        ("golang.org/x/telemetry", "0.0.0-20260519152614-eab6ae52b5e2"), ("golang.org/x/term", "0.43.0"), ("golang.org/x/text", "0.37.0"),
        ("golang.org/x/tools", "0.45.1-0.20260917185718-3dd9077b8066"), ("rsc.io/markdown", "0.0.0-20240306144322-0bf8f97ee8ef")))
}


def syft_vendor_expected():
    return GO_VENDOR_MANIFESTS


def vendor_manifest_identity(path, data, diff_id, packed, expected):
    size, digest, coords = expected[path]
    if len(data) != size or sha(data) != digest:
        raise ValueError("Actual Go compiler vendor manifest differs from official source")
    parsed = []
    for line in data.decode("utf-8").splitlines():
        if line.startswith("# "):
            match = re.fullmatch(r"# ([A-Za-z0-9._~+/-]+) (v[A-Za-z0-9.+-]+)", line)
            if not match:
                raise ValueError("Unidentified physical Go vendor coordinate")
            parsed.append((match[1], match[2].removeprefix("v")))
    if len(set(parsed)) != len(parsed) or sorted(parsed) != sorted(coords):
        raise ValueError("Actual Go vendor coordinate inventory differs")
    return {"bytes": size, "sha256": digest, "diffID": diff_id, "packedLayerDigest": packed, "coordinates": [list(pair) for pair in sorted(parsed)]}


def verify_syft_vendor_identity(image, expected_image, expected_base):
    """Actual Syft build-stage archive only; no borrowing Trivy's runtime result."""
    if any(image.get(k) != expected_image.get(k) for k in ("configDigest", "platformId", "layers")):
        raise ValueError("Actual Go vendor identity belongs to different build stage")
    archive = image.get("archiveCoverage", {})
    layers = archive.get("verifiedDiffIDs", [])
    packed = archive.get("packedLayerDigests", [])
    actual = archive.get("syftGoVendorManifests", {})
    if layers != expected_image["layers"] or len(layers) != len(packed) or not layers or set(actual) != set(GO_VENDOR_MANIFESTS):
        raise ValueError("Incomplete actual Syft Go vendor selected-layer identity")
    if expected_base != SYFT_GO_BASE or archive.get("syftGoVendorBaseProof") != vendor_base_archive_proof(expected_base, layers, packed):
        raise ValueError("Missing unchanged actual official compiler vendor source layer proof")
    count = len(expected_base["layers"])
    pairs = set(zip(layers[:count], packed[:count], strict=True))
    coords = set()
    for name, (size, digest, rows) in GO_VENDOR_MANIFESTS.items():
        a = actual[name]
        if set(a) != {"bytes", "sha256", "diffID", "packedLayerDigest", "coordinates"} or a["bytes"] != size or a["sha256"] != digest or (a["diffID"], a["packedLayerDigest"]) not in pairs or a["coordinates"] != [list(pair) for pair in sorted(rows)]:
            raise ValueError("Actual Syft Go vendor manifest physical identity differs")
        coords.update(rows)
    if {name for name, _ in coords} != GO_TOOL_VENDOR_MODULES:
        raise ValueError("Expected all actual Go vendor identities")
    return coords



def sha(data):
    return hashlib.sha256(data).hexdigest()


def policy_document():
    data = POLICY.read_bytes()
    if sha(data) != POLICY_SHA:
        raise ValueError("Reviewed tool scope policy identity differs")
    doc = json.loads(data)
    if doc.get("schema") != 1 or set(doc.get("tools", {})) != {"trivy", "syft"}:
        raise ValueError("Unrecognized reviewed scope policy")
    return doc


def original_records(doc, *, ecosystem="Go"):
    """Reconcile all complete querybatch records with the original official wire pages."""
    queries, responses = doc.get("queries"), doc.get("responses")
    if doc.get("complete") is not True or not isinstance(queries, list) or not queries or not isinstance(responses, list) or len(queries) != len(responses):
        raise ValueError("Complete original advisory query required")
    coords = []
    for q in queries:
        pkg = q.get("package", {})
        if pkg.get("ecosystem") != ecosystem or not isinstance(pkg.get("name"), str) or not isinstance(q.get("version"), str) or not pkg["name"] or not q["version"]:
            raise ValueError("Unexpected actual Go advisory coordinate")
        coords.append((pkg["name"], q["version"]))
    if len(set(coords)) != len(coords):
        raise ValueError("Duplicate Go advisory coordinate")

    def vulns(row):
        found = {}
        if not isinstance(row, dict) or not isinstance(row.get("vulns", []), list):
            raise ValueError("Unexpected official advisory row")
        for item in row.get("vulns", []):
            n, modified = item.get("id"), item.get("modified")
            if not isinstance(n, str) or not n or not isinstance(modified, str) or not modified or n in found:
                raise ValueError("Missing or duplicate official advisory identity")
            found[n] = modified
        return found

    wire = [{} for _ in queries]
    completed = set()
    duplicate_wire_occurrences = 0
    expected_tokens = {i: None for i in range(len(queries))}
    seen_tokens = {i: set() for i in range(len(queries))}
    for page in doc.get("originalPages", []):
        indices, page_queries = page["queryIndices"], page["queries"]
        raw = json.loads(base64.b64decode(page["responseBase64"], validate=True))
        if set(raw) != {"results"} or not isinstance(raw["results"], list) or len(indices) != len(page_queries) or len(indices) != len(raw["results"]):
            raise ValueError("Unbound original OSV response page")
        for i, q, result in zip(indices, page_queries, raw["results"], strict=True):
            if type(i) is not int or not 0 <= i < len(queries) or {k: v for k, v in q.items() if k != "page_token"} != queries[i]:
                raise ValueError("Original OSV query page changed")
            if i in completed or q.get("page_token") != expected_tokens[i] or set(result) - {"vulns", "next_page_token"}:
                raise ValueError("Original advisory continuation differs")
            token = result.get("next_page_token")
            if token is not None and token != "":
                if not isinstance(token, str) or not token or len(token) > 8192 or token in seen_tokens[i]:
                    raise ValueError("Invalid or cyclic original advisory continuation")
                seen_tokens[i].add(token)
                expected_tokens[i] = token
            else:
                completed.add(i)
            for n, modified in vulns(result).items():
                if n in wire[i]:
                    if wire[i][n] != modified:
                        raise ValueError("Inconsistent duplicate official response")
                    # Count the original wire occurrence; never silently reduce
                    # raw findings through a repeated ID on a later response page.
                    duplicate_wire_occurrences += 1
                wire[i][n] = modified
    if completed != set(range(len(queries))) or any(actual != vulns(r) for actual, r in zip(wire, responses, strict=True)):
        raise ValueError("Original official wire and merged records differ")
    if duplicate_wire_occurrences:
        # The full original wire pages are already retained by the scanner.
        # A fixed numeric diagnostic and hard failure preserve this discrepancy.
        raise ValueError(f"Duplicate original advisory wire occurrences: {duplicate_wire_occurrences}")
    return {(name, version, n): modified for (name, version), row in zip(coords, wire, strict=True) for n, modified in row.items()}


def physical(data):
    rows = {}
    for line in data.decode("ascii").splitlines():
        match = MATERIAL.fullmatch(line)
        if not match or any(p in ("", ".", "..") for p in match[2].split("/")):
            raise ValueError("Unexpected physical Go material identity")
        name = re.sub(r"!([a-z])", lambda m: m[1].upper(), match[2])
        key = (name, match[3].removeprefix("v"), match[4])
        if key in rows:
            raise ValueError("Duplicate actual Go material")
        rows[key] = match[1]
    if not rows:
        raise ValueError("Missing physical Go materials")
    return rows


def trivy_rows(roles):
    result = {}
    keys = ("selected", "downloaded", "presentBeforeExhaustiveAudit", "auditOnlyDownload", "goToolVendor", "compiled", "tested", "buildTool")
    for row in roles["modules"]:
        key = (row["path"], row["version"].removeprefix("v"))
        if key in result:
            raise ValueError("Duplicate actual Trivy role")
        result[key] = {"sourceRoles": {k: row[k] for k in keys}, "beforeMaterialSHA256": row["actualPhysicalMetadataAndContentSHA256"], "isolatedAuditMaterialSHA256": row["isolatedAuditMaterialSHA256"]}
    return result


def syft_rows(coverage, before_bytes, after_bytes, audit_bytes):
    before, after, audit = physical(before_bytes), physical(after_bytes), physical(audit_bytes)
    if before != after or before.items() - audit.items() or coverage.get("actualCacheUnchangedByIndependentAudit") is not True:
        raise ValueError("Actual Syft compiler material changed during audit")
    field_names = ("selected", "compiled", "tests", "linked", "actualDownloadBeforeAudit", "additionalVerifiedDownloadForAudit", "actualMetadataOnly", "isolatedAuditMetadataOnly")
    roles = {k: {tuple(pair) for pair in coverage[k]} for k in field_names}
    coords = {tuple(pair) for pair in coverage["allAdvisoryCoordinates"]}
    if not all(s <= coords for s in roles.values()):
        raise ValueError("Unexpected Syft role outside official coordinate coverage")
    result = {}
    for key in coords:
        result[key] = {"sourceRoles": {k: key in s for k, s in roles.items()},
                       "beforeMaterialSHA256": {kind: before.get((*key, kind)) for kind in TYPES},
                       "isolatedAuditMaterialSHA256": {kind: audit.get((*key, kind)) for kind in TYPES}}
    return result


def role_kind(tool, actual):
    r = actual["sourceRoles"]
    b, a = actual["beforeMaterialSHA256"], actual["isolatedAuditMaterialSHA256"]
    if set(b) != set(TYPES) or set(a) != set(TYPES) or any(x is not None and (not isinstance(x, str) or not HEX.fullmatch(x)) for x in (*b.values(), *a.values())) or any(type(v) is not bool for v in r.values()):
        return None
    same_before = all(x is None or a[k] == x for k, x in b.items())
    # Metadata may be read by the resolver; these roles establish absence of the
    # advisory's imported implementation, never absence of all tool exposure.
    if tool == "trivy":
        if r["compiled"] or r["tested"]:
            return "actualCompiledOrTested"
        if r["goToolVendor"] or r["buildTool"]:
            return None
        selected, actual_zip, post_zip = r["selected"], r["presentBeforeExhaustiveAudit"], r["auditOnlyDownload"]
        if r["downloaded"] != selected:
            return None
    else:
        if r["compiled"] or r["tests"] or r["linked"]:
            return None
        selected, actual_zip, post_zip = r["selected"], r["actualDownloadBeforeAudit"], r["additionalVerifiedDownloadForAudit"]
        if not r["actualMetadataOnly"]:
            return None
    if same_before and not actual_zip and b["zip"] is None and (b["mod"] or b["info"]):
        if not selected and not post_zip and a["zip"] is None and b == a:
            if tool == "trivy" or r["isolatedAuditMetadataOnly"]:
                return "HistoricalMetadataOnly"
        if selected and post_zip and all(a.values()):
            if tool == "trivy" or not r["isolatedAuditMetadataOnly"]:
                return "selectedPostAuditZIPOnly"
    return None


def matching_affected(doc, name):
    return [a for a in doc.get("affected", []) if a.get("package") == {"ecosystem": "Go", "name": name}]


def longest_module_owner(path, actual_module_names):
    current = path
    while current:
        if current in actual_module_names:
            return current
        current = current.rpartition("/")[0]
    return None


def direct_import_scope(doc, name, actual_module_names):
    rows = matching_affected(doc, name)
    return bool(rows) and all(row.get("affectedImportPaths") and all(isinstance(p, str) and (p == name or p.startswith(name + "/")) and longest_module_owner(p, actual_module_names) == name for p in row["affectedImportPaths"]) for row in rows)


def alias_scope_compatible(own, peer, name, actual_module_names):
    # A GHSA may identify only the package and range, not specific imports. It
    # must have exactly one unambiguous matching row, or independently support
    # the same complete import scope; do not choose a favorable row among many.
    rows = matching_affected(own, name)
    if len(rows) == 1 and not rows[0].get("affectedImportPaths"):
        return True
    return (direct_import_scope(own, name, actual_module_names) and
            {p for row in rows for p in row["affectedImportPaths"]} == {p for row in matching_affected(peer, name) for p in row["affectedImportPaths"]})


def selected_replacement_paths(data):
    paths = set()
    text = data.decode("utf-8")
    decoder = json.JSONDecoder()
    while text.strip():
        row, used = decoder.raw_decode(text.lstrip())
        text = text.lstrip()[used:]
        replacement = row.get("Replace")
        if replacement:
            for name in (row.get("Path"), replacement.get("Path")):
                if not isinstance(name, str) or not name or name.startswith(("/", ".")):
                    raise ValueError("Unexpected Go module replacement")
                paths.add(name)
    return paths


def current_detail(policy, key, records):
    doc = policy["advisories"].get(key[2])
    if (doc is None or not HEX.fullmatch(doc.get("rawSHA256", "")) or records.get(key) not in doc.get("currentProviderModified", []) or not matching_affected(doc, key[0])):
        return None
    return doc


def exact_parent(doc, key, actual):
    # Current raw OSV remains a positive. The independently verified 9-row GitHub
    # original distinguishes the actual parent from its nested transport modules.
    rows = matching_affected(doc, key[0])
    return (key == PARENT and doc["rawSHA256"] == PARENT_RAW and len(doc["affected"]) == 9 and rows == [{"officialRow": 6, "package": {"ecosystem": "Go", "name": key[0]}, "authoritativeGitHubRange": ">= 1.0.0-RC1, < 1.3.0", "firstPatched": None}]
            and actual["sourceRoles"]["compiled"] and actual["sourceRoles"]["selected"] and not actual["sourceRoles"]["goToolVendor"] and not actual["sourceRoles"]["buildTool"] and not actual["sourceRoles"]["auditOnlyDownload"] and actual["sourceRoles"]["presentBeforeExhaustiveAudit"]
            and all(actual["beforeMaterialSHA256"].values()) and actual["beforeMaterialSHA256"] == actual["isolatedAuditMaterialSHA256"])


def disposition(tool, policy, original, actual, identity_matches, replacement_paths=(), vendor_coords=None, metadata_policy=None, metadata_absent=(), norm_provider_proof=None):
    """Return counts AND exact rows; unmatched original reports remain unresolved."""
    records = original_records(original)
    frozen = policy["tools"][tool]
    entries = {}
    for row in frozen["reviewedCoordinateRows"]:
        coord = tuple(row["coordinate"])
        for finding in row["findings"]:
            key = (*coord, finding["id"])
            if key in entries:
                raise ValueError("Duplicate reviewed exact advisory scope")
            entries[key] = (row, finding)
    if len(entries) != frozen["expectedReviewedCandidateCount"]:
        raise ValueError("Incomplete fixed reviewed scope policy")
    metadata_entries=historical_metadata_scope.entries(metadata_policy,tool) if metadata_policy is not None else {}
    norm_provider_proof=norm.provider_proof(records,tool) if norm_provider_proof is None else norm_provider_proof
    norm_rows=norm.historical_rows(tool)
    matched, unresolved, audit_only = [], [], []
    module_names = {name for name, _ in actual}
    for key, modified in sorted(records.items()):
        n, v, id = key
        common = {"coordinate": [n, v], "id": id, "modified": modified}
        reason = "no exact reviewed scope"
        pair = entries.get(key)
        if not identity_matches:
            reason = "current actual tool, recipe, or source provenance differs from reviewed identities"
        elif tool == "syft" and ((vendor_coords is None and n in GO_TOOL_VENDOR_MODULES) or (vendor_coords is not None and (n, v) in vendor_coords)):
            reason = "actual Syft compiler vendor scope requires independent applicability decision"
        elif any(n == k or n.startswith(k + "/") or k.startswith(n + "/") for k in replacement_paths):
            reason = "reviewed module scope intersects actual replacement namespace"
        elif (key[:2] in norm_rows and id in norm.IDS and metadata_policy is not None and
              (id==norm.GHSA_ID or (*key[:2],norm.GHSA_ID) in records or current_detail(policy,key,records) is None)):
            # New two-record scope (including refreshed provider times) is
            # strict. An older snapshot containing only the original, then
            # current direct GO record remains subject to its existing rule.
            current=actual.get((n,v))
            item=norm.historical_disposition(tool,key,records,norm_provider_proof,current,role_kind(tool,current) if current is not None else None,metadata_absent)
            if item is not None:
                matched.append({**common,**item});continue
            reason="current exact Go norm historical source absence or two-official-record scope differs"
        elif key in metadata_entries:
            current=actual.get((n,v))
            item=historical_metadata_scope.exact_code_scope(metadata_policy,key,modified,current,role_kind(tool,current) if current is not None else None,metadata_absent,metadata_entries[key])
            if item is not None:
                matched.append({**common,**item});continue
            reason="current exact historical metadata code, provider or physical layer source absence differs"
        elif pair:
            prior, wanted = pair
            current = actual.get((n, v))
            doc = current_detail(policy, key, records)
            method = wanted["method"]
            required = {k: prior[k] for k in ("sourceRoles", "beforeMaterialSHA256", "isolatedAuditMaterialSHA256")}
            if current != required or role_kind(tool, current) != prior["reviewedRole"]:
                reason = "actual code/metadata role or physical identities changed"
            elif doc is None:
                reason = "official reviewed scope, package, or current advisory revision differs"
            else:
                inactive = prior["reviewedRole"] in ("HistoricalMetadataOnly", "selectedPostAuditZIPOnly")
                resolution = []
                if inactive and method == "officialGoImportScope" and direct_import_scope(doc, n, module_names):
                    resolution = [id]
                elif inactive and method == "reciprocalOfficialAliasSameCoordinate":
                    for alias in wanted["reciprocalOfficialAliases"]:
                        peer = current_detail(policy, (n, v, alias), records)
                        if peer and alias in doc.get("aliases", []) and id in peer.get("aliases", []) and direct_import_scope(peer, n, module_names) and alias_scope_compatible(doc, peer, n, module_names):
                            resolution.append(alias)
                elif tool == "trivy" and method == "exactReviewedOfficialParentVersionScope" and prior["reviewedRole"] == "actualCompiledOrTested" and exact_parent(doc, key, current):
                    resolution = [id]
                if resolution:
                    item = {**common, "reviewedRole": prior["reviewedRole"], "method": method, "supportingOfficialIDs": resolution, "ownOfficialRecordSHA256": doc["rawSHA256"]}
                    if prior["reviewedRole"] == "selectedPostAuditZIPOnly":
                        # The vulnerable implementation remains a real supplied
                        # audit input. Record the proved non-consumption but keep
                        # the original finding unresolved until its distinct
                        # all-stage scope is formally decided. No auto exception.
                        audit_only.append(item)
                        reason = "actual source ZIP present in independent audit; proved not used by target build/test/link, separate scope decision still required"
                    else:
                        matched.append(item)
                        continue
                else:
                    reason = "current precise official import/reciprocal alias/parent-version evidence not sufficient"
        unresolved.append({**common, "reason": reason})
    return {"scope": "Original raw positives preserved. Only precise previously independently reviewed code-scope evidence matched; all other records remain unresolved.",
            "policySHA256": POLICY_SHA, "priorRun": policy["reviewedPriorRun"], "actualIdentityMatches": identity_matches,
            "rawOriginalFindings": len(records), "matchedReviewedNotApplicable": len(matched), "auditOnlyNoBuildConsumptionStillUnresolved": len(audit_only), "unresolvedFindings": len(unresolved), "matchedOriginalRows": matched, "auditOnlyScopeEvidence": audit_only, "unresolvedOriginalRows": unresolved}


def current_tool_disposition(tool, directory, reports, build, project_root, vendor_coords=None):
    policy = policy_document()
    frozen = policy["tools"][tool]
    record = build["tools"][tool]
    raw = directory / (tool + "-tool")
    expected = frozen["stableRawEvidenceSHA256"]
    actual_identity_matches = (record["binarySha256"] == frozen["binarySHA256"] and record["recipeSha256"] == frozen["recipeSHA256"]
        and all(record["resolvedInputs"].get(n) == s and sha((raw / n).read_bytes()) == s for n, s in expected.items())
        and all(sha((project_root / n).read_bytes()) == s for n, s in frozen["helperGitContentSHA256"].items()))
    if tool=="syft" and record.get("maintenanceProfile")==syft_maintenance.PROFILE:
        actual_identity_matches=syft_maintenance.reviewed_identity_matches(record,raw,POLICY_SHA)
    if tool == "trivy":
        rows = trivy_rows(json.loads((reports / "trivy-tool-roles.json").read_bytes()))
        expected_coords = set(rows)
    else:
        coverage = json.loads((reports / "syft-tool-coverage.json").read_bytes())
        rows = syft_rows(coverage, (raw / "actual-module-materials.txt").read_bytes(), (raw / "actual-module-materials-after-audit.txt").read_bytes(), (raw / "audit-module-materials.txt").read_bytes())
        expected_coords = set(rows)
        if vendor_coords is not None:
            official_vendor_coords = {pair for _, _, coords in GO_VENDOR_MANIFESTS.values() for pair in coords}
            expected_coords |= vendor_coords | {("toolchain", "1.27.5")}
            if (vendor_coords != official_vendor_coords or {tuple(c) for c in coverage.get("actualOwnGoVendorCoordinates", [])} != vendor_coords or coverage.get("actualGoCompilerCoordinate") != ["toolchain", "1.27.5"] or {tuple(c) for c in coverage.get("completeSourceAndCompilerVendorAdvisoryCoordinates", [])} != expected_coords):
                raise ValueError("Actual verified compiler vendor coordinate coverage differs")
    original = json.loads((reports / (tool + "-tool-osv.json")).read_bytes())
    if {(q["package"]["name"], q["version"]) for q in original["queries"]} != expected_coords:
        raise ValueError("Actual complete original Go source and compiler coverage differs")
    replacements = selected_replacement_paths((raw / "selected-modules.json").read_bytes())
    official_vendor = {pair for _, _, coords in GO_VENDOR_MANIFESTS.values() for pair in coords}
    actual_vendor = {key for key, row in rows.items() if row["sourceRoles"].get("goToolVendor") is True} if tool == "trivy" else vendor_coords
    stage = record["stages"][go_vendor_scope.STAGES[tool]]["image"]
    measurements = [entry for entry in json.loads((reports / "index.json").read_bytes()).values()
                    if tool + ":" + go_vendor_scope.STAGES[tool] in entry["consumers"]]
    metadata_policy=historical_metadata_scope.policy_document()
    metadata_absent=historical_metadata_scope.current_absent(tool,metadata_policy,stage,measurements[0] if len(measurements)==1 else None)
    records=original_records(original)
    norm_provider_proof=norm.provider_proof(records,tool,allow_live=True)
    prior=disposition(tool,policy,original,rows,actual_identity_matches,replacements,vendor_coords,metadata_policy,metadata_absent,norm_provider_proof)
    result=go_vendor_scope.apply_scope(tool, prior, records, rows, replacements, actual_vendor, official_vendor,
                                      stage, record.get("officialGoVendorPhysicalProof"), measurements[0] if len(measurements) == 1 else None,norm_provider_proof)
    if tool=="syft" and record.get("maintenanceProfile")==syft_maintenance.PROFILE:
        syft_maintenance.verify_helpers(record)
        if (coverage.get("maintenanceCandidate",{}).get("actualPinArchiveModInfoVerified") is not True or
                coverage.get("maintenanceCandidate",{}).get("actualReviewedPackageClosureLockRetained") is not True or
                coverage.get("rawSha256")!=record["resolvedInputs"]):
            raise ValueError("Missing actual Syft maintenance candidate source proof")
        # Public numeric observations retain separate complete current row and
        # provider matching; the immutable build identity and complete current
        # raw inventory do not themselves disposition any finding.
        role_matches=0;provider_matches=0
        for old in frozen["reviewedCoordinateRows"]:
            n,v=old["coordinate"];row=rows.get((n,v))
            for finding in old["findings"]:
                key=(n,v,finding["id"])
                if key not in records:continue
                prior_role={k:old[k] for k in ("sourceRoles","beforeMaterialSHA256","isolatedAuditMaterialSHA256")}
                if row==prior_role and role_kind(tool,row)==old["reviewedRole"]:role_matches+=1
                if current_detail(policy,key,records) is not None:provider_matches+=1
        metadata_matches=0
        for key,item in historical_metadata_scope.entries(metadata_policy,tool).items():
            if key not in records:continue
            current=rows.get(key[:2])
            if historical_metadata_scope.exact_code_scope(metadata_policy,key,records[key],current,role_kind(tool,current) if current is not None else None,metadata_absent,item) is not None:
                metadata_matches+=1
        result["maintenanceCandidateProjection"]={"currentReviewedIdentityMatched":actual_identity_matches,"publicIdentity":{
            "binarySHA256":record["binarySha256"],"recipeSHA256":record["recipeSha256"],"sourceHelpers":record["sourceHelpers"],
            "rawEvidenceSHA256":record["resolvedInputs"],"maintenanceManifestSHA256":syft_maintenance.MANIFEST_SHA256},
            "fixedRoleFacts":{"compiledExactGoVendorNorm":"vendor/golang.org/x/text/unicode/norm" in (raw/"compiled-packages.txt").read_text(encoding="utf8").splitlines(),
                              "testedExactGoVendorNorm":"vendor/golang.org/x/text/unicode/norm" in (raw/"test-packages.txt").read_text(encoding="utf8").splitlines(),
                              "officialGoVendorScopeMatched":result.get("goVendorScopeDisposition",{}).get("matched") is True},
            "counts":{"selected":len(coverage["selected"]),"compiled":len(coverage["compiled"]),"tested":len(coverage["tests"]),
                      "linked":len(coverage["linked"]),"preAuditZIP":len(coverage["actualDownloadBeforeAudit"]),
                      "isolatedAuditAdditionalZIP":len(coverage["additionalVerifiedDownloadForAudit"]),"rawOriginal":len(records),
                      "priorReviewedRowsExactRole":role_matches,"priorReviewedRowsProviderMatches":provider_matches,
                      "priorMetadataRowsCurrentMatch":metadata_matches}}
    return result
