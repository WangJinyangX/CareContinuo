"""Exact public Syft maintenance input pins and candidate-only graph evidence.

The official Go resolver creates the actual selected graph. A new binary may
bind the independently reviewed exact current identity only; every original
finding still requires its exact actual role/material/provider rule.
No raw tool report is made public.
"""
import base64
import hashlib
import json
from pathlib import Path
import re

RECIPE_ROOT=Path(__file__).resolve().parents[1]/"docker/syft"
MANIFEST=RECIPE_ROOT/"maintenance-inputs-v2.tsv"
MANIFEST_SHA256="c6a17deb4eedbf15b7b8e9224f829b04c24d5f173c9f7414d4ea09873505ebbe"
CLOSURE_MOD=RECIPE_ROOT/"maintenance-package-closure-v2.go.mod"
CLOSURE_SUM=RECIPE_ROOT/"maintenance-package-closure-v2.go.sum"
CLOSURE_MOD_SHA256="bcb3258ef5714251ae0f7a870f3f657a734f4dc44eaf1a43e4ab8d55ba545a4d"
CLOSURE_SUM_SHA256="d90cdcb214e3adddb72c56a15890664e8571cc97374fc1fca31064a42a653a4d"
ACTUAL_IDENTITY_POLICY=Path(__file__).with_name("reviewed-syft-maintenance-identity-v2.json")
ACTUAL_IDENTITY_POLICY_SHA256="4ed18bea7f02ee3dfaa71c3d57e973310f680265d5ec5b5a77037008e66d4fb7"
MATERIAL_ROLE_POLICY=Path(__file__).with_name("reviewed-syft-material-inventory-roles-v3.json")
MATERIAL_ROLE_POLICY_SHA256="8299c70faaae558d732a65ed2fb96b00ca25913f8d6567013b1be23d8f4b8607"
MATERIAL_INVENTORIES=frozenset(("actual-module-materials.txt","actual-module-materials-after-audit.txt","audit-module-materials.txt"))
PROFILE="1.58.0-carecontinuo.2"
HEX=re.compile(r"[a-f0-9]{64}")
VERSION=re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?")
# The official Go CheckPath first element is a domain and the slash
# is optional (e.g. actual official go4.org and go.opencensus.io).
MODULE=re.compile(r"(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)+|(?!con\.|prn\.|aux\.|nul\.|com[1-9]\.|lpt[1-9]\.)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)")
BASE_PATCH={"golang.org/x/net":("v0.63.0","v0.64.0"),"golang.org/x/crypto":("v0.59.0","v0.60.0")}
SOURCE_HELPER_NAMES=frozenset(("build-syft.sh","maintenance-inputs-v2.tsv","maintenance-package-closure-v2.go.mod","maintenance-package-closure-v2.go.sum"))
RAW_DIGEST_NAMES=frozenset(("official-source.json","xnet-source.json","original-go.mod","original-go.sum","original-go-mod.json",
    "patched-go-mod.json","LICENSE","module-graph.txt","compiled-packages.txt","test-packages.txt","test-result.txt","actual-module-zips.txt",
    "module-downloads.json","selected-modules.json","go.mod","go.sum","build-info.txt","binary.sha256","version.txt",
    "actual-module-materials.txt","actual-module-materials-after-audit.txt","audit-module-materials.txt"))


def sha(data):return hashlib.sha256(data).hexdigest()


def validate_h1(s):
    if not isinstance(s,str) or not s.startswith("h1:"):return False
    try:b=base64.b64decode(s[3:],validate=True)
    except (ValueError,TypeError):return False
    return len(b)==32 and s=="h1:"+base64.b64encode(b).decode("ascii")


def semver(v):
    m=VERSION.fullmatch(v)
    if not m:raise ValueError("Unexpected actual Go module version")
    pre=m[4]
    if pre is not None and (any(not x for x in pre.split(".")) or any(x.isdigit() and len(x)>1 and x.startswith("0") for x in pre.split("."))):
        raise ValueError("Unexpected Go semantic prerelease")
    return tuple(map(int,m.group(1,2,3)))+((1,) if pre is None else (0,)+tuple((0,int(x)) if x.isdigit() else (1,x) for x in pre.split(".")),)


def read_pins():
    data=MANIFEST.read_bytes()
    if sha(data)!=MANIFEST_SHA256:raise ValueError("Changed reviewed Syft maintenance input manifest")
    pins={}
    for line in data.decode("ascii").splitlines():
        m,v,h,g,zip_sha,mod_sha,info_sha=line.split("\t")
        if (not MODULE.fullmatch(m) or any(x in (".","..") for x in m.split("/")) or m in pins or
                not VERSION.fullmatch(v) or not validate_h1(h) or not validate_h1(g) or
                not all(HEX.fullmatch(x) for x in (zip_sha,mod_sha,info_sha))):
            raise ValueError("Invalid exact public Syft maintenance pin")
        pins[m]={"version":v,"sum":h,"goModSum":g,"materials":{"zip":zip_sha,"mod":mod_sha,"info":info_sha}}
    if len(pins)!=11 or list(pins)!=sorted(pins):raise ValueError("Incomplete exact public Syft maintenance pins")
    return pins


def verify_helpers(record):
    current=record.get("sourceHelpers")
    expected={n:sha((RECIPE_ROOT/n).read_bytes()) for n in SOURCE_HELPER_NAMES}
    if current!=expected or expected["maintenance-inputs-v2.tsv"]!=MANIFEST_SHA256 or expected["maintenance-package-closure-v2.go.mod"]!=CLOSURE_MOD_SHA256 or expected["maintenance-package-closure-v2.go.sum"]!=CLOSURE_SUM_SHA256 or record.get("maintenanceProfile")!=PROFILE:
        raise ValueError("Actual same-stage Syft maintenance helper/profile changed")


def reviewed_identity_document():
    data=ACTUAL_IDENTITY_POLICY.read_bytes()
    if sha(data)!=ACTUAL_IDENTITY_POLICY_SHA256:raise ValueError("Unreviewed actual maintained Syft identity")
    d=json.loads(data)
    if (d.get("schema")!="carecontinuo-reviewed-syft-maintenance-actual-identity-v2" or d.get("profile")!=PROFILE
            or d.get("maintenanceManifestSHA256")!=MANIFEST_SHA256 or d.get("notIndependentCurrentFindingDisposition") is not True
            or d.get("notCurrentGoVendorScopeApproval") is not True
            or set(d["sourceHelpers"])!=SOURCE_HELPER_NAMES or set(d["stableRawEvidenceSHA256"])!=RAW_DIGEST_NAMES-{"module-downloads.json","test-result.txt"}
            or any(not HEX.fullmatch(v) for v in (d["binarySHA256"],d["recipeSHA256"],*d["sourceHelpers"].values(),*d["stableRawEvidenceSHA256"].values()))):
        raise ValueError("Unexpected precise reviewed maintained Syft identity")
    return d


def reviewed_material_inventory_document():
    data=MATERIAL_ROLE_POLICY.read_bytes()
    if sha(data)!=MATERIAL_ROLE_POLICY_SHA256:raise ValueError("Unreviewed Syft material inventory role rule")
    d=json.loads(data)
    if (d["schema"]!="carecontinuo-reviewed-syft-material-inventory-roles-v3" or
            d["priorExactReviewedIdentityPolicySHA256"]!=ACTUAL_IDENTITY_POLICY_SHA256 or
            set(d["preservedOriginalInventorySHA256"])!=MATERIAL_INVENTORIES or
            set(d["unchangedFixedRawEvidenceNames"])!=RAW_DIGEST_NAMES-MATERIAL_INVENTORIES-{"module-downloads.json","test-result.txt"} or
            set(d["actualCurrentInventorySHA256ByJob"])!={"verify","preproduction"} or
            any(set(v)!=MATERIAL_INVENTORIES or not all(HEX.fullmatch(x) for x in v.values()) or
                v["actual-module-materials.txt"]!=v["actual-module-materials-after-audit.txt"] for v in d["actualCurrentInventorySHA256ByJob"].values()) or
            d["inventoryNotClaimedByteIdenticalToPrior"] is not True or d["notRiskApprovalOrNewActualScopeDisposition"] is not True):
        raise ValueError("Unexpected exact inventory role evidence")
    return d


def reviewed_identity_matches(record,raw,prior_role_policy_sha,*,reviewed=None):
    reviewed=reviewed_identity_document() if reviewed is None else reviewed
    inventory_rule=reviewed_material_inventory_document()
    expected={n:reviewed["stableRawEvidenceSHA256"][n] for n in inventory_rule["unchangedFixedRawEvidenceNames"]}
    # The whole historical inventory byte SHAs are retained in both reviewed
    # receipts, not represented as build identity. Every current complete raw
    # file, including the three material lists, must still match its original
    # actual record; before/after bytes must be equal; the caller's existing
    # full parsed inventory, ZIP closure, official pin and exact per-coordinate
    # role/material/provider/layer gates below remain required.
    current=record.get("resolvedInputs",{})
    if (type(current) is not dict or set(current)!=RAW_DIGEST_NAMES or any(not isinstance(v,str) or not HEX.fullmatch(v) for v in current.values()) or
            current["actual-module-materials.txt"]!=current["actual-module-materials-after-audit.txt"]):return False
    return (reviewed["previousRolePolicySHA256"]==prior_role_policy_sha and record.get("maintenanceProfile")==PROFILE
            and record.get("binarySha256")==reviewed["binarySHA256"] and record.get("recipeSha256")==reviewed["recipeSHA256"]
            and sha((RECIPE_ROOT/"Dockerfile").read_bytes())==reviewed["recipeSHA256"]
            and record.get("sourceHelpers")==reviewed["sourceHelpers"]
            and all(sha((RECIPE_ROOT/n).read_bytes())==v for n,v in reviewed["sourceHelpers"].items())
            and all(current[n]==v for n,v in expected.items())
            and all(sha((raw/n).read_bytes())==v for n,v in current.items()))


def sum_rows(data):
    rows={}
    for line in data.decode("ascii").splitlines():
        n,v,h=line.split(" ")
        if (not MODULE.fullmatch(n) or not validate_h1(h) or (n,v) in rows):
            raise ValueError("Invalid exact Syft closure checksum row")
        semver(v.removesuffix("/go.mod"));rows[n,v]=h
    if not rows:raise ValueError("Empty Syft checksum closure")
    return rows


def validate_package_closure(actual_mod,actual_sum,original_sum):
    expected_mod=CLOSURE_MOD.read_bytes();expected_sum=CLOSURE_SUM.read_bytes()
    if (sha(expected_mod)!=CLOSURE_MOD_SHA256 or sha(expected_sum)!=CLOSURE_SUM_SHA256 or actual_mod!=expected_mod):
        raise ValueError("Actual Syft maintained package closure module differs")
    expected=sum_rows(expected_sum);original=sum_rows(original_sum);current=sum_rows(actual_sum)
    if len(expected)!=1699 or original.items()-expected.items() or expected.items()-current.items():
        raise ValueError("Actual Syft original/complete package checksum closure was lost")
    return True


def require_map(doc):
    if not isinstance(doc,dict) or not isinstance(doc.get("Require"),list):raise ValueError("Missing actual Syft requirement graph")
    rows={}
    for r in doc["Require"]:
        if (not isinstance(r,dict) or set(r)-{"Path","Version","Indirect"} or not isinstance(r.get("Path"),str) or
                not MODULE.fullmatch(r["Path"]) or r["Path"] in rows or not isinstance(r.get("Version"),str) or
                ("Indirect" in r and type(r["Indirect"]) is not bool)):
            raise ValueError("Invalid actual Syft requirement")
        semver(r["Version"]);rows[r["Path"]]=r
    return rows


def validate_requirements(original,maintained,selected,graph,pins):
    """Constrain changed declarations; a true new MVS graph is checked later."""
    before,after=require_map(original),require_map(maintained)
    if ({k:v for k,v in original.items() if k!="Require"}!={k:v for k,v in maintained.items() if k!="Require"}
            or original.get("Replace") or maintained.get("Replace") or not set(before)<=set(after)):
        raise ValueError("Syft maintenance changed the original module or removed requirements")
    for name,old in before.items():
        new=after[name]
        if ({k:v for k,v in old.items() if k!="Version"}!={k:v for k,v in new.items() if k!="Version"}
                or semver(new["Version"])<semver(old["Version"])):
            raise ValueError("Syft maintenance changed an original dependency role or downgraded it")
    for n,(previous,current) in BASE_PATCH.items():
        if before.get(n,{}).get("Version")!=previous or after.get(n,{}).get("Version")!=current:
            raise ValueError("Existing reviewed Syft base repair changed")
    needed={n:row["version"] for n,row in pins.items()}
    if any(after.get(n,{}).get("Version")!=v for n,v in needed.items()):
        raise ValueError("Incomplete exact new Syft maintenance declarations")
    selected_map={}
    for n,v in selected:
        if n in selected_map:raise ValueError("Duplicate actual Syft module selection")
        selected_map[n]="v"+v
        semver(selected_map[n])
    if any(selected_map.get(n)!=v for n,v in needed.items()) or any(selected_map.get(n)!=v[1] for n,v in BASE_PATCH.items()):
        raise ValueError("Actual Syft MVS did not select each exact approved repair")
    changed={n:row["Version"] for n,row in after.items() if n not in before or before[n]!=row}
    # Other root upgrades/additions must have an actual module-graph dependency
    # edge and selected version at least as high; not an arbitrary new root.
    # No edge/unknown coordinate is treated as a compatibility decision.
    genuine_edges=set()
    for line in graph.splitlines():
        parts=line.split()
        if len(parts)!=2:raise ValueError("Unexpected actual Go module graph row")
        source,target=parts
        if source==original["Module"]["Path"]:continue
        n,sep,v=target.rpartition("@")
        if sep and MODULE.fullmatch(n) and VERSION.fullmatch(v):genuine_edges.add((n,v))
    for n,v in changed.items():
        if n not in selected_map or semver(selected_map[n])<semver(v):
            raise ValueError("Changed Syft root declaration not in actual MVS")
        if n not in needed and n not in BASE_PATCH and (n,v) not in genuine_edges:
            raise ValueError("Unexplained additional Syft root dependency change")
    return {"originalRootRequirements":len(before),"maintainedRootRequirements":len(after),
            "changedRootRequirements":len(changed),"addedRootRequirements":len(set(after)-set(before)),
            "approvedPinnedCoordinateCount":len(needed),"originalRolesAndMinimumVersionsRetained":True,
            "actualNewScopeIndependentlyReviewed":False}


def validate_download_pins(download_rows,before,audit,pins):
    downloads={}
    for row in download_rows:
        n,v=row.get("Path"),row.get("Version")
        if not isinstance(n,str) or not isinstance(v,str) or row.get("Replace") or (n,v) in downloads:
            raise ValueError("Unexpected actual Syft selected official material")
        downloads[n,v]=row
    for n,wanted in pins.items():
        v=wanted["version"];row=downloads.get((n,v),{})
        if row.get("Sum")!=wanted["sum"] or row.get("GoModSum")!=wanted["goModSum"]:
            raise ValueError("Current selected official Syft H1 differs")
        for k,expected in wanted["materials"].items():
            key=(n,v.removeprefix("v"),k)
            if audit.get(key)!=expected or (key in before and before[key]!=expected):
                raise ValueError("Current exact Syft maintenance material differs")
    return True


def safe_projection(summary):
    item=summary.get("syft-tool",{})
    disposition=item.get("reviewedScopeDisposition") if type(item) is dict else None
    v=disposition.get("maintenanceCandidateProjection") if type(disposition) is dict else None
    if type(v) is not dict:return {"available":False}
    identities=v.get("publicIdentity")
    counts=v.get("counts")
    facts=v.get("fixedRoleFacts")
    names=frozenset(("selected","compiled","tested","linked","preAuditZIP","isolatedAuditAdditionalZIP","rawOriginal",
                     "priorReviewedRowsExactRole","priorReviewedRowsProviderMatches","priorMetadataRowsCurrentMatch"))
    if (type(v.get("currentReviewedIdentityMatched")) is not bool or type(identities) is not dict or set(identities)!={"binarySHA256","recipeSHA256","sourceHelpers","rawEvidenceSHA256","maintenanceManifestSHA256"} or
            type(identities.get("sourceHelpers")) is not dict or set(identities["sourceHelpers"])!=SOURCE_HELPER_NAMES or
            type(identities.get("rawEvidenceSHA256")) is not dict or set(identities["rawEvidenceSHA256"])!=RAW_DIGEST_NAMES or
            identities.get("maintenanceManifestSHA256")!=MANIFEST_SHA256 or identities["sourceHelpers"]["maintenance-inputs-v2.tsv"]!=MANIFEST_SHA256 or
            identities["sourceHelpers"]["maintenance-package-closure-v2.go.mod"]!=CLOSURE_MOD_SHA256 or identities["sourceHelpers"]["maintenance-package-closure-v2.go.sum"]!=CLOSURE_SUM_SHA256 or
            type(facts) is not dict or set(facts)!={"compiledExactGoVendorNorm","testedExactGoVendorNorm","officialGoVendorScopeMatched"} or any(type(x) is not bool for x in facts.values()) or
            any(not isinstance(x,str) or not HEX.fullmatch(x) for x in (identities.get("binarySHA256"),identities.get("recipeSHA256"),*identities["sourceHelpers"].values(),*identities["rawEvidenceSHA256"].values())) or
            type(counts) is not dict or set(counts)!=names or any(type(x) is not int or not 0<=x<2**31 for x in counts.values())):
        return {"available":False}
    return {"available":True,"publicIdentity":identities,"counts":counts,"fixedRoleFacts":facts,"candidateOnly":True,"independentNewIdentityReviewed":v["currentReviewedIdentityMatched"]}
