"""One short-lived, independently reviewed PR scope; original risks stay visible."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from reviewed_tool_scope import original_records, trivy_rows, role_kind, selected_replacement_paths
import syft_maintenance
import go_norm_alias_scope as norm
import go_vendor_scope as vendor_scope

POLICY_SHA = "9f77394dc5bca218138abfb6e56be2803ae49118f70646f3928e10f66a5b2e8a"
POLICY = Path(__file__).with_name("accepted_risk_policy.json")
LEGACY_DOCKER_SCOPE = Path(__file__).with_name("trivy-legacy-docker-audit-risk-v1.json")
LEGACY_DOCKER_SCOPE_SHA = "60befd0e1904eae1ff09c203ebed06b90a155e4f8eb777b3b06a33e45ab9ed02"
LEGACY_DOCKER_COORDINATE = ("github.com/docker/docker", "28.5.2+incompatible")
NORM = "vendor/golang.org/x/text/unicode/norm"
TRIVY_TUPLE = ("VulnerabilityID","PkgName","InstalledVersion","FixedVersion","Severity","LastModifiedDate","Status")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def policy_document():
    data=POLICY.read_bytes()
    if sha(data)!=POLICY_SHA:raise ValueError("Unreviewed temporary accepted-risk snapshot")
    policy=json.loads(data)
    receipt=policy.get("currentOfficialMaintenancePreverificationReceiptSHA256")
    if (policy["schema"]!=1 or type(receipt) is not str or not re.fullmatch(r"[0-9a-f]{64}",receipt)
            or any(len(policy["host"]["jobs"][j]["rows"])!=7 for j in ("verify","preproduction")) or len(policy["keycloak"]["rpmRaw62"])!=62):
        raise ValueError("Unexpected fixed risk policy scope")
    if "trivyLegacyDockerAuditRiskScopeSHA256" in policy and policy["trivyLegacyDockerAuditRiskScopeSHA256"]!=LEGACY_DOCKER_SCOPE_SHA:
        raise ValueError("Unexpected fixed legacy Docker audit risk scope")
    if "syftMaintenanceGo5970IdentityScopeSHA256" in policy and policy["syftMaintenanceGo5970IdentityScopeSHA256"]!=syft_maintenance.ACTUAL_IDENTITY_POLICY_SHA256:
        raise ValueError("Unexpected exact maintained Syft GO5970 risk identity scope")
    if "syftMaintenanceMaterialInventoryScopeSHA256" in policy and policy["syftMaintenanceMaterialInventoryScopeSHA256"]!=syft_maintenance.MATERIAL_ROLE_POLICY_SHA256:
        raise ValueError("Unexpected exact maintained Syft inventory role scope")
    if "goNormTwoOfficialRecordScopeSHA256" in policy and policy["goNormTwoOfficialRecordScopeSHA256"]!=norm.POLICY_SHA256:
        raise ValueError("Unexpected exact same-CVE Go norm two-record risk scope")
    return policy


def bind_formal_release_context(policy, env, build, merge_parents, source_parents, formal, *, preprod, at):
    """Reviewed v0.3.0 candidate only; this does not authorize registry publication.

    Main's ordinary two-parent PR merge must contain the exact single successor
    to the independently reviewed, successful PR head.  The source and merge
    trees must be identical; never use a generic main or tag acceptance.
    Existing per-finding, physical role, and current evidence checks still apply.
    """
    scope=policy.get("formalReleaseScope")
    if not isinstance(scope,dict) or set(scope)!={"version","reviewedPreverificationHead","reviewedPreverificationRunID","independentFormalReviewReceiptSHA256","pomSHA256"} or not isinstance(formal,dict):
        return None
    if (scope["version"]!="v0.3.0" or scope["reviewedPreverificationHead"]!=policy["candidateParentSHA"]
            or not re.fullmatch(r"[0-9a-f]{40}",scope["reviewedPreverificationHead"] or "")
            or not re.fullmatch(r"[1-9][0-9]{0,19}",scope["reviewedPreverificationRunID"] or "")
            or not re.fullmatch(r"[0-9a-f]{64}",scope["independentFormalReviewReceiptSHA256"] or "")
            or not re.fullmatch(r"[0-9a-f]{64}",scope["pomSHA256"] or "") or set(formal)!={"sourceTree","pomSHA256"}):
        return None
    job="preproduction" if preprod else "verify"
    revision=build.get("revision")
    if (env.get("GITHUB_ACTIONS")!="true" or env.get("GITHUB_REPOSITORY")!=policy["repository"]
            or env.get("GITHUB_EVENT_NAME") not in {"push","workflow_dispatch"} or env.get("GITHUB_REF")!="refs/heads/main"
            or env.get("GITHUB_HEAD_REF") or env.get("GITHUB_BASE_REF") or env.get("GITHUB_JOB")!=job
            or env.get("GITHUB_RUN_ATTEMPT")!="1" or not re.fullmatch(r"[1-9][0-9]{0,19}",env.get("GITHUB_RUN_ID",""))
            or revision!=env.get("GITHUB_SHA") or not re.fullmatch(r"[0-9a-f]{40}",revision or "")
            or not re.fullmatch(r"[0-9a-f]{40}",build.get("tree","")) or formal["sourceTree"]!=build["tree"]
            or formal["pomSHA256"]!=scope["pomSHA256"] or len(merge_parents)!=3
            or merge_parents[:2]!=[revision,policy["baseSHA"]]
            or not re.fullmatch(r"[0-9a-f]{40}",merge_parents[2])
            or source_parents!=[merge_parents[2],scope["reviewedPreverificationHead"]]
            or not (datetime.fromisoformat(policy["validFrom"])<=at<datetime.fromisoformat(policy["expiresAt"]))):
        return None
    return {"repository":policy["repository"],"pullRequest":35,"revision":revision,"tree":build["tree"],
            "sourceHead":merge_parents[2],"run":env["GITHUB_RUN_ID"],"attempt":1,"job":job,
            "checkedAt":at.isoformat(),"expiresAt":policy["expiresAt"],"policySHA256":POLICY_SHA,
            "currentOfficialMaintenancePreverificationReceiptSHA256":policy["currentOfficialMaintenancePreverificationReceiptSHA256"],
            "formalReleaseCandidateContext":{"version":scope["version"],"reviewedPreverificationHead":scope["reviewedPreverificationHead"],
                "reviewedPreverificationRunID":scope["reviewedPreverificationRunID"],"independentFormalReviewReceiptSHA256":scope["independentFormalReviewReceiptSHA256"],
                "event":env["GITHUB_EVENT_NAME"]},
            "promotionAllowed":False,"postRunIndependentOfficialStatusReviewRequired":True}


def bind_context(policy, env, build, merge_parents, source_parents, *, preprod, at=None, formal=None):
    """Only the directly reviewed follow-up to the fixed policy parent on PR35, attempt 1, before expiry.
    A new independent source and official status review is needed for any
    later acceptance/promotion. The distinct reviewed formal candidate scope
    is unavailable unless its independently approved exact binding is present.
    """
    at=datetime.now(timezone.utc) if at is None else at
    if env.get("GITHUB_REF")=="refs/heads/main" and env.get("GITHUB_EVENT_NAME") in {"push","workflow_dispatch"}:
        return bind_formal_release_context(policy,env,build,merge_parents,source_parents,formal,preprod=preprod,at=at)
    job="preproduction" if preprod else "verify"
    revision=build.get("revision")
    receipt=policy.get("currentOfficialMaintenancePreverificationReceiptSHA256")
    if (type(receipt) is not str or not re.fullmatch(r"[0-9a-f]{64}",receipt)
            or env.get("GITHUB_ACTIONS")!="true" or env.get("GITHUB_REPOSITORY")!=policy["repository"]
            or env.get("GITHUB_EVENT_NAME")!="pull_request" or env.get("GITHUB_REF")!="refs/pull/35/merge"
            or env.get("GITHUB_HEAD_REF")!="build/stage-evidence" or env.get("GITHUB_BASE_REF")!="main"
            or env.get("GITHUB_JOB")!=job or env.get("GITHUB_RUN_ATTEMPT")!="1"
            or not re.fullmatch(r"[1-9][0-9]{0,19}",env.get("GITHUB_RUN_ID",""))
            or revision!=env.get("GITHUB_SHA") or not re.fullmatch(r"[0-9a-f]{40}",revision or "")
            or not re.fullmatch(r"[0-9a-f]{40}",build.get("tree","")) or len(merge_parents)!=3
            or merge_parents[:2]!=[revision,policy["baseSHA"]] or
            source_parents!=[merge_parents[2],policy["candidateParentSHA"]]
            or not re.fullmatch(r"[0-9a-f]{40}",merge_parents[2]) or not (
                datetime.fromisoformat(policy["validFrom"])<=at<datetime.fromisoformat(policy["expiresAt"]))):
        return None
    return {"repository":policy["repository"],"pullRequest":35,"revision":revision,"tree":build["tree"],
            "sourceHead":merge_parents[2],"run":env["GITHUB_RUN_ID"],"attempt":1,"job":job,
            "checkedAt":at.isoformat(),"expiresAt":policy["expiresAt"],"policySHA256":POLICY_SHA,
            "currentOfficialMaintenancePreverificationReceiptSHA256":receipt,
            "promotionAllowed":False,"postRunIndependentOfficialStatusReviewRequired":True}


def result(raw_count, rows, context, *, reason, original_sha, previously_reviewed=0):
    if type(raw_count) is not int or raw_count<0 or type(previously_reviewed) is not int or previously_reviewed<0 or len(rows)+previously_reviewed>raw_count:
        raise ValueError("Invalid raw risk accounting")
    return {"rawOriginalFindings":raw_count,"previouslyReviewedNotApplicable":previously_reviewed,
            "unresolvedBeforeAcceptedRisk":raw_count-previously_reviewed,"acceptedRiskFindings":len(rows),
            "unresolvedFindings":raw_count-previously_reviewed-len(rows),"acceptedUnremediatedRiskRows":rows,
            "reason":reason,"currentOriginalReportSHA256":original_sha,
            "preverificationContext":context,"promotionAllowed":False}


def expire(disposition):
    """Preserve a former candidate decision, but never count expired rows."""
    return {**disposition,"expiredCandidateRows":disposition["acceptedUnremediatedRiskRows"],
            "acceptedUnremediatedRiskRows":[],"acceptedRiskFindings":0,
            "unresolvedFindings":disposition["unresolvedBeforeAcceptedRisk"],
            "reason":"snapshot expired before completion; all unremediated candidate rows unresolved"}


def valid_public_timestamp(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",value):return False
    try:datetime.fromisoformat(value.replace("Z","+00:00"));return True
    except ValueError:return False


def mapped_roles(actual, source, version):
    found=[]
    for row in actual["dynamicLibraries"]:
        for owner in row.get("installedPackages",[]):
            if (owner.get("source"),owner.get("sourceVersion"))==(source,version):
                found.append({"binary":owner["binary"],"binaryVersion":owner["binaryVersion"],"fileSHA256":row["sha256"]})
    return Counter(tuple(sorted(v.items())) for v in found)


def host_risks(policy, context, actual, original, original_sha, findings):
    rows=[]
    if context:
        wanted=policy["host"]["jobs"][context["job"]]
        actual_records=original_records(original,ecosystem="Ubuntu:26.04:LTS")
        expected={(v["source"],v["sourceVersion"],v["id"]):v["providerModified"] for v in wanted["rows"]}
        if (set(actual_records)==set(expected) and all(valid_public_timestamp(v) for v in actual_records.values()) and findings==len(expected)==7 and actual["distribution"]==wanted["actualDistribution"]
                and actual["runtime"]["glibc"]==wanted["actualGlibc"] and actual["files"]["bin/node"]==wanted["actualNodeFileSHA256"]
                and all(v["fixedVersions"]==[] and v["officialSupportedNoNewPublishedSource"] is True and
                        mapped_roles(actual,v["source"],v["sourceVersion"])==Counter(tuple(sorted(x.items())) for x in v["actualMappedBinaryRoles"])
                        for v in wanted["rows"])):
            rows=[{**v,"actualCurrentProviderModified":actual_records[(v["source"],v["sourceVersion"],v["id"])]} for v in wanted["rows"]]
    return result(findings,rows,context,reason="actual hosted runner no compatible source patch; disposable CI Node tool only" if rows else "host current role, raw IDs, window, or physical source differs",original_sha=original_sha)


def legacy_docker_candidates(policy, context, tool, record, directory, original, disposition, roles_raw):
    """Only current exact non-consumed, isolated vulnerable source; not a remediation or runtime exemption."""
    if (tool!="trivy" or not context or policy.get("trivyLegacyDockerAuditRiskScopeSHA256")!=LEGACY_DOCKER_SCOPE_SHA
            or disposition.get("actualIdentityMatches") is not True or type(roles_raw) is not bytes):
        return []
    data=LEGACY_DOCKER_SCOPE.read_bytes()
    if sha(data)!=LEGACY_DOCKER_SCOPE_SHA:raise ValueError("Unreviewed legacy Docker audit risk scope")
    scope=json.loads(data)
    target=LEGACY_DOCKER_COORDINATE
    wanted={(*target,x["id"]):x["modified"] for x in scope["officialRecords"]}
    if (tuple(scope["coordinate"])!=target or len(scope["officialRecords"])!=12 or len(wanted)!=12
            or scope["currentOfficialSamePathCompatibleFixAvailable"] is not False
            or scope["officialLatest"]["version"]!="v"+target[1] or scope["currentOfficialOSV"]["complete"] is not True):
        raise ValueError("Unexpected exact legacy Docker risk scope")
    # No current unknown, new, missing, duplicated or changed finding at this
    # coordinate may inherit the old approval. Other coordinates stay untouched.
    actual={k:v for k,v in original.items() if k[:2]==target}
    remaining=[row for row in disposition["unresolvedOriginalRows"] if tuple(row["coordinate"])==target]
    if (set(actual)!=set(wanted) or any(not valid_public_timestamp(v) for v in actual.values()) or len(remaining)!=12 or {(*target,x["id"]):x["modified"] for x in remaining}!=actual):
        return []
    if (record.get("binarySha256")!=scope["actualTrivyBinarySHA256"] or record.get("recipeSha256")!=scope["actualTrivyRecipeSHA256"]
            or record.get("toolSourceProof",{}).get("binarySHA256")!=record.get("binarySha256")
            or record.get("toolSourceProof",{}).get("moduleRolesSHA256")!=sha(roles_raw)):
        return []
    current=trivy_rows(json.loads(roles_raw)).get(target)
    if current!=scope["actualPreviousRole"] or role_kind(tool,current)!="selectedPostAuditZIPOnly":return []
    raw=directory/"trivy-tool"
    selected=(raw/"selected-modules.json").read_bytes(); linked=(raw/"build-info.txt").read_bytes()
    if any(record["resolvedInputs"].get(n)!=sha(b) for n,b in (("selected-modules.json",selected),("build-info.txt",linked))):return []
    def intersects(name):return name==target[0] or name.startswith(target[0]+"/") or target[0].startswith(name+"/")
    if any(intersects(x) for x in selected_replacement_paths(selected)):return []
    # The actual executable's build-info is independently bound and checked by
    # Trivy's existing raw validator; this explicit module/replace namespace
    # check distinguishes post-build source audit from actual linked code.
    deps=[line.split() for line in linked.decode("utf8").splitlines() if line.strip().startswith(("dep\t","=>\t"))]
    if not deps or any(len(x)<3 or intersects(x[1]) for x in deps):return []
    return [{"coordinate":list(target),"id":x["id"],"modified":actual[(*target,x["id"])],"previousProviderModified":x["modified"],
             "officialDetailSHA256":x["officialRawSHA256"],"officialSamePathLatestSHA256":scope["officialLatest"]["sha256"],
             "officialCurrentOSVResponseSHA256":scope["currentOfficialOSV"]["responseSHA256"],
             "independentlyReviewedPublicScopeSHA256":scope["priorIndependentPublicScopeSHA256"],
             "actualRole":current,"actualModuleRoleSHA256":sha(roles_raw),"linkedBuildInfoSHA256":sha(linked),
             "binarySHA256":record["binarySha256"],"role":"real vulnerable selected ZIP only in isolated post-build audit; no compiled/tested/linked/build-tool/vendor use and no compatible published same-path fix; original raw retained"} for x in scope["officialRecords"]]


def exact_syft_auxiliary_identity(policy,context,record,disposition):
    spec=policy.get("syftAuxiliaryScope",{})
    current=disposition.get("maintenanceCandidateProjection",{})
    return (context is not None and spec.get("latestOfficial")=="v1.58.0" and record.get("maintenanceProfile")==spec.get("maintenanceProfile")==syft_maintenance.PROFILE
        and record.get("binarySha256")==spec.get("binarySHA256") and record.get("recipeSha256")==spec.get("recipeSHA256")
        and disposition.get("actualIdentityMatches") is True and current.get("currentReviewedIdentityMatched") is True
        and disposition.get("goVendorScopeDisposition",{}).get("matched") is True)


def syft_auxiliary_dependency_candidates(policy,context,record,disposition,already):
    if not exact_syft_auxiliary_identity(policy,context,record,disposition):return []
    spec=policy["syftAuxiliaryScope"]
    wanted={(v["package"],v["version"],v["id"],v["reason"]) for v in spec["dependencyRows"]}
    if len(wanted)!=10 or len(spec["dependencyRows"])!=10:return []
    known={(tuple(v["coordinate"]),v["id"]) for v in already};rows=[]
    for item in disposition["unresolvedOriginalRows"]:
        coord=tuple(item["coordinate"]);ident=item["id"]
        if (coord,ident) in known:continue
        reason=vendor_scope.PUBLIC_TOOL_REASONS.get(item.get("reason"),"other-or-unknown")
        if (*coord,ident,reason) in wanted:
            rows.append({"coordinate":list(coord),"id":ident,"modified":item["modified"],"reason":reason,
                         "role":"separate measured Syft auxiliary source/build input; latest whole upstream tool retained; original unremediated row is not an application/runtime claim"})
    return rows


def syft_auxiliary_build_risks(policy,context,record,source_disposition,entry,final_entry,report,report_sha):
    findings=sum(entry["findings"].values());rows=[]
    if (exact_syft_auxiliary_identity(policy,context,record,source_disposition)
            and entry.get("consumers")==["syft:build"] and entry.get("status")=="measured" and entry.get("reportSha256")==report_sha
            and final_entry.get("consumers")==["syft:final"] and final_entry.get("status")=="measured" and sum(final_entry.get("findings",{}).values())==0
            and entry.get("image",{}).get("configDigest")==record["stages"]["build"]["image"]["configDigest"]
            and entry.get("image",{}).get("layers")==record["stages"]["build"]["image"]["layers"]
            and final_entry.get("image",{}).get("configDigest")==record["final"]["configDigest"]):
        spec=policy["syftAuxiliaryScope"]
        fields=("VulnerabilityID","PkgName","InstalledVersion","FixedVersion","Severity")
        known=Counter({tuple(i["fields"]):i["count"] for i in spec["buildAdvisoryOccurrences"]})
        if len(known)!=len(spec["buildAdvisoryOccurrences"]) or sum(known.values())!=spec["observedStageRawCount"]:raise ValueError("Invalid exact prior public Syft build occurrence scope")
        def safe(value):return value if isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9_@.\-+:/]{1,200}",value) else None
        actual=[v for result in report.get("Results",[]) for v in result.get("Vulnerabilities") or []]
        if len(actual)==findings:
            for finding in actual:
                key=tuple(safe(finding.get(n)) for n in fields)
                if known[key]>0 and all(key[i] is not None for i in (0,1,2,4)):
                    known[key]-=1
                    rows.append({**dict(zip(fields,key)),"role":"isolated measured Syft build stage only, not copied into product or current zero-finding Syft final; existing original finding retained"})
    return result(findings,rows,context,reason="separate exact Syft auxiliary build occurrences, latest compatible whole tool maintained; raw risks retained" if rows else "current auxiliary build scope not established",original_sha=report_sha)


def tool_risk(policy,context,tool,record,directory,original,original_sha,disposition,actual_syft_vendor,trivy_roles_raw=None):
    rows=[]
    count=disposition["unresolvedFindings"]
    if context and tool in ("trivy","syft"):
        g=policy["go5970"]
        wanted=g["jobs"][context["job"]][tool]
        target=(g["officialPackage"],g["officialVendorVersion"],g["officialID"])
        current_reviewed_scope=True
        if tool=="syft" and record.get("maintenanceProfile")==syft_maintenance.PROFILE:
            # Old binary risk is never transferred. New conditional identity
            # applies only after the whole actual vendor proof and current
            # reviewed maintenance identity match this precise published scope.
            current_reviewed_scope=(policy.get("syftMaintenanceGo5970IdentityScopeSHA256")==syft_maintenance.ACTUAL_IDENTITY_POLICY_SHA256
                                    and policy.get("syftMaintenanceMaterialInventoryScopeSHA256")==syft_maintenance.MATERIAL_ROLE_POLICY_SHA256
                                    and disposition.get("goVendorScopeDisposition",{}).get("matched") is True)
            if current_reviewed_scope:
                new=syft_maintenance.reviewed_identity_document();st=new["stableRawEvidenceSHA256"];facts=new["actualObservedFixedRoleFacts"]
                wanted={"currentVendorRecord":[target[0],target[1],g["providerModified"]],"scannerBinarySHA256":new["binarySHA256"],
                        "actualCompilationGraphSHA256":st["compiled-packages.txt"],"actualTestGraphSHA256":st["test-packages.txt"],
                        "actualCompilationExactVendorPackagePresent":facts["compiledExactGoVendorNorm"],"actualTestExactVendorPackagePresent":facts["testedExactGoVendorNorm"]}

        actual=original_records(original)
        vscope=disposition.get("goVendorScopeDisposition",{})
        # New two-record same-risk scope only after the actual complete vendor
        # roster, provenance and exact provider proof passed. Old compiled
        # and test graph/identity checks remain below. No new external role.
        current_norm_rows=vscope.get("currentNormTwoOriginalRecords",[])
        exact_norm_pair=({(tuple(r["coordinate"]),r["id"],r["modified"]) for r in current_norm_rows}
                         if isinstance(current_norm_rows,list) and all(isinstance(r,dict) and set(r)=={"coordinate","id","modified"} for r in current_norm_rows) else set())
        alias_key=(*norm.VENDOR,norm.GHSA_ID)
        active_pair=(policy.get("goNormTwoOfficialRecordScopeSHA256")==norm.POLICY_SHA256
                     and vscope.get("normAliasScopeSHA256")==norm.POLICY_SHA256 and vscope.get("matched") is True
                     and target==(*norm.VENDOR,norm.GO_ID)
                     and len(current_norm_rows)==2 and exact_norm_pair=={(norm.VENDOR,norm.GO_ID,actual.get(target)),(norm.VENDOR,norm.GHSA_ID,actual.get(alias_key))}
                     and all(norm.provider_time(actual.get(k)) is not None for k in (target,alias_key)))
        current_go_modified=actual.get(target) if active_pair else g["providerModified"]
        candidates=[v for v in disposition["unresolvedOriginalRows"] if (tuple(v["coordinate"]),v["id"],v["modified"])==(target[:2],target[2],current_go_modified)]
        raw=directory/(tool+"-tool")
        testname="test-packages.json" if tool=="trivy" else "test-packages.txt"
        compile=(raw/"compiled-packages.txt").read_bytes()
        tests=(raw/testname).read_bytes()
        # The Trivy parser already verifies this exact JSON-stream graph and
        # the compiler vendor manifests. Syft has its own measured immutable
        # official-Go base, ordered layers, protected vendor tree and manifests.
        if tool=="trivy":
            from trivy_tool import json_stream
            test_present=any(x.get("ImportPath")==NORM for x in json_stream(tests))
            vendor_present=(record.get("toolSourceProof",{}).get("goVersion")=="go1.27.5"
                and record["resolvedInputs"].get("go-stdlib-vendors.txt")==sha((raw/"go-stdlib-vendors.txt").read_bytes())
                and record["resolvedInputs"].get("go-tool-vendors.txt")==sha((raw/"go-tool-vendors.txt").read_bytes()))
        else:
            test_present=NORM in tests.decode("utf8").splitlines()
            vendor_present=actual_syft_vendor is not None and target[:2] in actual_syft_vendor
        if (current_reviewed_scope and disposition["actualIdentityMatches"] is True and len(candidates)==1 and actual.get(target)==current_go_modified
                and wanted["currentVendorRecord"]==[target[0],target[1],g["providerModified"]]
                and record["binarySha256"]==wanted["scannerBinarySHA256"]
                and sha(compile)==record["resolvedInputs"]["compiled-packages.txt"]==wanted["actualCompilationGraphSHA256"]
                and sha(tests)==record["resolvedInputs"][testname]==wanted["actualTestGraphSHA256"]
                and NORM in compile.decode("utf8").splitlines() and test_present and vendor_present
                and wanted["actualCompilationExactVendorPackagePresent"] is True and wanted["actualTestExactVendorPackagePresent"] is True):
            rows=[{"coordinate":list(target[:2]),"id":target[2],"modified":current_go_modified,
                   "officialDetailSHA256":g["officialDetailSHA256"],"officialNoCompatibleGoReleaseSHA256":g["priorOfficialSupportedLineBlockerSHA256"],
                   "binarySHA256":record["binarySha256"],"compileGraphSHA256":sha(compile),"testGraphSHA256":sha(tests),
                   "role":"actual auxiliary scanner build/test graph includes exact Go vendor norm; not a formal runtime waiver",
                   "historicalSameIDOccurrencesRetained":sum(1 for k in actual if k[2]==target[2] and k!=target)}]
            if active_pair:
                alias_modified=actual[alias_key]
                alias_candidates=[v for v in disposition["unresolvedOriginalRows"] if (tuple(v["coordinate"]),v["id"],v["modified"])==(norm.VENDOR,norm.GHSA_ID,alias_modified)]
                if len(alias_candidates)==1:
                    official=norm.policy_document()
                    # Keep the independent two original records as two risk
                    # rows, not two distinct CVEs, and never deduplicate raw.
                    rows[0].update({"sameCVE":official["sameCVE"],"normAliasScopeSHA256":norm.POLICY_SHA256})
                    rows.append({**rows[0],"id":norm.GHSA_ID,"modified":alias_modified,
                                 "officialDetailSHA256":official["officialRecords"][norm.GHSA_ID]["rawSHA256"],
                                 "sameOfficialGoRecord":norm.GO_ID,
                                 "historicalSameIDOccurrencesRetained":sum(1 for k in actual if k[2]==norm.GHSA_ID and k!=alias_key)})
    legacy=legacy_docker_candidates(policy,context,tool,record,directory,actual,disposition,trivy_roles_raw) if tool=="trivy" and context else []
    rows.extend(legacy)
    auxiliary=syft_auxiliary_dependency_candidates(policy,context,record,disposition,rows) if tool=="syft" else []
    rows.extend(auxiliary)
    raw_count=disposition["rawOriginalFindings"]
    prior=disposition["matchedReviewedNotApplicable"]
    if raw_count!=count+prior:raise ValueError("Unreconciled original tool risk counts")
    return result(raw_count,rows,context,reason=("separate exact Syft auxiliary source scope, no newer compatible whole release; original risk retained" if auxiliary else "current exact auxiliary no-compatible-fix risk; isolated audit-only vulnerable source retained" if legacy else "current exact auxiliary Go vendor unresolved row; no supported compatible Go backport" if rows else "auxiliary actual compiler/source/vendor/risk identity not matched"),original_sha=original_sha,previously_reviewed=prior)


def image_risks(policy,context,entry,report,report_sha,source_hashes,live,findings):
    rows=[]
    k=policy["keycloak"]
    if (context and context["job"]=="preproduction" and entry["consumers"]==["preprod:idp"]
            and entry["status"]=="measured" and entry["reportSha256"]==report_sha
            and all(entry["image"].get(n)==v for n,v in k["actualOfficialImage"].items())
            and source_hashes==k["publicMitigationSourceSHA256"]
            and live=={"onlyInternalIdentityNetwork":True,"noDirectPublishedPorts":True,
                      "exactReadOnlyRealmMount":True,"webLoopbackOnly":True}
            and entry["findings"]==k["originalSeverityCounts"] and findings==63):
        # All original occurrences must match, even if a scanner later reports
        # a duplicate, a new coordinate, or a changed provider revision.
        semantic_fields=tuple(n for n in TRIVY_TUPLE if n!="LastModifiedDate")
        expected={tuple(v[n] for n in semantic_fields):v for v in k["rpmRaw62"]}
        java=k["javaRaw1"]
        expected[tuple(java[n] for n in semantic_fields)]=java
        matched={}
        for report_result in report.get("Results",[]):
            for finding in report_result.get("Vulnerabilities") or []:
                key=tuple(finding.get(n) for n in semantic_fields)
                want=expected.get(key)
                ident=finding.get("PkgIdentifier",{})
                package=[p for p in report_result.get("Packages",[]) if ident.get("UID") and p.get("Identifier")==ident]
                if want is None or key in matched or len(package)!=1 or not (valid_public_timestamp(finding.get("LastModifiedDate")) or (finding.get("LastModifiedDate") is None and want.get("LastModifiedDate") is None)):
                    return result(findings,[],context,reason="unexpected/duplicate or unbound actual identity-provider advisory",original_sha=report_sha)
                pkg=package[0]
                if pkg.get("Name")!=want["PkgName"]:
                    return result(findings,[],context,reason="identity-provider actual package mismatch",original_sha=report_sha)
                if want is java:
                    if (report_result.get("Type")!="jar" or pkg.get("Version")!=java["InstalledVersion"] or
                            ident.get("PURL")!="pkg:maven/io.opentelemetry/opentelemetry-api@1.62.0" or
                            java.get("upstreamLibraryFixExists") is not True or
                            java.get("sameSupportedKeycloak26.8.4QuarkusPatchLineNotReleasedAtRecordedObservation") is not True):
                        return result(findings,[],context,reason="actual integrated Java platform evidence differs",original_sha=report_sha)
                elif (report_result.get("Type")!="redhat" or ident.get("PURL")!=want["actualPURL"] or
                      pkg.get("ID")!=finding.get("PkgID") or
                      any(pkg.get(n)!=want[v] for n,v in (("Version","actualBinaryVersion"),("Release","actualBinaryRelease"),
                      ("Arch","actualPackageArch"),("SrcName","actualSourceName"),("SrcVersion","actualSourceVersion"),("SrcRelease","actualSourceRelease")))):
                    return result(findings,[],context,reason="actual RPM release/source/architecture differs",original_sha=report_sha)
                matched[key]=finding.get("LastModifiedDate")
        if len(expected)==len(matched)==63 and set(expected)==set(matched):
            rows=[{**v,"actualCurrentLastModifiedDate":matched[key]} for key,v in expected.items()]
    return result(findings,rows,context,reason="actual preproduction synthetic identity service; vendor no compatible fix (Java upstream library fix exists); runtime risk retained" if rows else "actual identity service raw/physical/current-scope evidence differs",original_sha=report_sha)


def publisher_source_risks(policy,context,scope,native_scopes,original,original_sha,findings):
    """Preserve exact unsupported published-wheel and lock-source rows; not a link, source or native bundle approval."""
    records=original_records(original,ecosystem="crates.io")
    rows=[]
    if context and scope=="jiter-maintained-locked-source":
        wanted=policy["jiterCurrentLockedSourceScope"]
        key=(*wanted["coordinate"],wanted["id"])
        runtime=native_scopes.get("runtime",{}).get("wheels",[])
        mw=[w for w in runtime if (w.get("name"),w.get("version"),w.get("wheelSha256"))==("jiter",wanted["maintainedVersion"],wanted["maintainedWheelSHA256"])]
        if len(mw)==1 and set(records)=={key} and findings==1 and valid_public_timestamp(records[key]):
            declarations=[(r["name"],r["version"]) for doc in mw[0]["publisherDocuments"] for r in doc["cargoDeclarations"]]
            if declarations and tuple(wanted["coordinate"]) not in declarations:
                rows=[{**wanted,"modified":records[key],"role":"exact maintained source lock only; informational unmaintained, no patched version; not declared by actual wheel SBOM"}]
    elif context and scope=="python-native-wheel":
        p=policy["pythonCurrentPublisherScope"]
        wanted={(*v["coordinate"],v["id"]):v for v in p["rows"]}
        if set(records)==set(wanted) and len(wanted)==findings==4 and all(valid_public_timestamp(v) for v in records.values()):
            declaring={k[:2]:[] for k in wanted}
            for env,native in native_scopes.items():
                abi=native.get("abi")
                for w in native.get("wheels",[]):
                    for doc in w.get("publisherDocuments",[]):
                        for row in doc.get("cargoDeclarations",[]):
                            coord=(row.get("name"),row.get("version"))
                            if coord in declaring:
                                valid=(env=="ci" and abi=="glibc" and row.get("scope")=="required" and (w.get("name"),w.get("version"))==(p["name"],p["version"])
                                    and w.get("wheelSha256")==p["approvedWheelSHA256ByABI"].get(abi) and (abi!="musl" or doc.get("sha256")==p["actualMuslPublisherSBOMSHA256"]))
                                declaring[coord].append({"scope":env,"abi":abi,"wheelSHA256":w.get("wheelSha256"),"valid":valid})
            if all(values and all(v["valid"] for v in values) and all(v["scope"]=="ci" for v in values) for values in declaring.values()):
                rows=[{**wanted[k],"modified":records[k],"actualDeclaredWheelRoles":declaring[k[:2]],"role":"underlying crate has a fix; current exact official publisher has no compatible published fixed wheel; full original finding retained"} for k in sorted(wanted)]
    return result(findings,rows,context,reason="exact current published-wheel or lock-source role with no compatible official published replacement; original raw retained" if rows else "current publisher, source, coordinate or role remains unresolved",original_sha=original_sha)
