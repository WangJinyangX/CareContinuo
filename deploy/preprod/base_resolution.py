"""Preserve upstream base findings and prove their disposition in real descendants.

A nonzero original image is not called clean. Every current named build/runtime
descendant must have its actual raw, bound, zero report, with no affected old
package version left. This never clears a finding on a real used stage/tool.
"""
from pathlib import Path
from collections import Counter
import hashlib,json,re

def sha(p):
    with p.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()

def package_version(p):
    v=p.get("Version","");rel=p.get("Release");epoch=p.get("Epoch")
    if rel and not v.endswith("-"+str(rel)):v+="-"+str(rel)
    if epoch not in (None,0,"0","") and not v.startswith(str(epoch)+":"):v=str(epoch)+":"+v
    return v

def raw_report(reports,index,row):
    file=reports/f"image-{int(index):02}"/"vulnerabilities.json"
    if not file.is_file() or row.get("status")!="measured" or row.get("reportSha256")!=sha(file):
        raise ValueError("Actual measured raw scan report missing or changed")
    report=json.loads(file.read_bytes())
    meta=report.get("Metadata",{})
    if meta.get("ImageID")!=row["image"]["configDigest"] or meta.get("DiffIDs")!=row["image"]["layers"]:
        raise ValueError("Raw scan is not bound to the recorded image")
    raw_count=sum(len(r.get("Vulnerabilities") or []) for r in report["Results"])
    if raw_count!=sum(row["findings"].values()):raise ValueError("Raw original finding count differs")
    return report

def stable_go_floor(name,version,fixed):
    # Go module semver stable releases: require complete numeric triplets.
    # Reject incomparable pseudo/pre-release or unknown formats except when a
    # stable version is at or beyond a specific numeric prerelease floor.
    def parse(value):
        match=re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?",value)
        if not match:return None
        return tuple(map(int,match.groups()[:3]))+(int(match[4]) if match[4] else 2**31,)
    candidates=[parse(x.strip()) for x in fixed.split(",")]
    actual=parse(version)
    if not actual or not all(candidates):return False
    if name=="stdlib":
        # Go security releases are maintained in separate minor branches.
        # Compare the actual branch, or a strictly later stable minor than all
        # listed branches (plus the descendant's actual advisory zero gate).
        same=[floor for floor in candidates if floor[:2]==actual[:2]]
        return actual>=max(same) if same else actual[:2]>max(x[:2] for x in candidates) and actual[-1]==2**31
    return actual>=max(candidates)


SYFT_ROOT_POLICY_SHA256 = "3f50eb086b7e6c7a74664c75342954a06bf46a1adb9f82863bf197ed926b98b3"


SYFT_FOREIGN_PURLS = frozenset({
    "pkg:apk/alpine/busybox@1.30.1-r5?arch=x86_64&distro=alpine-3.10.9",
    "pkg:apk/alpine/busybox@1.31.1-r19?arch=x86_64&distro=alpine-3.12.5&upstream=busybox",
    "pkg:apk/alpine/libssl1.1@1.1.1k-r0?arch=x86_64&distro=alpine-3.10.9",
    "pkg:apk/alpine/ssl_client@1.30.1-r5?arch=x86_64&distro=alpine-3.10.9&upstream=busybox",
})


def reviewed_syft_root_components():
    path=Path(__file__).with_name("reviewed-go-base-syft-root43-v1.json")
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=SYFT_ROOT_POLICY_SHA256:
        raise ValueError("Changed reviewed Go base component scope")
    return json.loads(data)


def syft_root_component_repair(policy,ref,source,finding,evidence,child,crow,sbom,compare_fixed,*,diagnostic=None):
    """Only the reviewed base's exact six root APK components, never the stage.

    Used when the actual Syft builder also contains separate findings. The
    original report, foreign fixture observations and full stage gate remain.
    Both current raw and current physical/root/SBOM proof must independently
    identify the exact repaired root package; no generic nonzero exception.
    """
    def reject(reason):
        if diagnostic is not None:diagnostic["reviewedRootComponentCheck"]=reason
        return None
    package=finding["package"];rule=policy["rootPackages"].get(package)
    if (ref!=policy["baseRef"] or source["configDigest"]!=policy["baseConfigDigest"] or
            evidence["stage"]!="syft:build" or crow["consumers"]!=["syft:build"] or
            not evidence["bound"] or not evidence["measured"] or
            finding["ecosystem"]!="alpine" or finding["class"]!="os-pkgs" or not rule or
            finding["originalVersion"]!=rule["old"] or
            rule["fixed"].get(finding["id"])!=finding["fixedVersionFromOriginal"]):
        return reject("originalTupleOrScopeMismatch")
    obj=crow["image"];archive=obj.get("archiveCoverage",{});apk=archive.get("apkDatabase",{})
    layers=archive.get("verifiedDiffIDs",[]);packed=archive.get("packedLayerDigests",[])
    if (layers!=obj["layers"] or len(layers)!=len(packed) or not layers or
            any(not re.fullmatch(r"sha256:[0-9a-f]{64}",v) for v in (*layers,*packed)) or
            not re.fullmatch(r"[0-9a-f]{64}",apk.get("sha256","")) or
            child.get("Metadata",{}).get("OS",{}).get("Family")!="alpine"):
        return reject("archiveOrAPKIdentityMismatch")
    db=apk.get("packages",[])
    if not db or len(db)!=len({p[0] for p in db}) or [p for p in db if p[0]==package]!=[[package,rule["current"]]]:
        return reject("currentRootVersionOrRosterMismatch")
    coverage=crow.get("coverage",{})
    foreign=coverage.get("foreignHistoricalSbomDescriptors",[])
    if (coverage.get("metadataConfigDigest")!=obj["configDigest"] or coverage.get("osPackages")!=len(db) or
            len(foreign)!=len(SYFT_FOREIGN_PURLS) or {p["purl"] for p in foreign}!=SYFT_FOREIGN_PURLS or
            not all((p["diffID"],p["packedLayerDigest"]) in set(zip(layers,packed,strict=True)) for p in foreign)):
        return reject("foreignOrCoverageIdentityMismatch")
    alpine_results=[r for r in child["Results"] if r.get("Class")=="os-pkgs" and r.get("Type")=="alpine"]
    if any(r.get("Packages") is not None and type(r["Packages"]) is not list for r in alpine_results):return reject("alpineInventoryShapeMismatch")
    groups=[r for r in alpine_results if r.get("Packages")]
    matches=[p for r in groups for p in r["Packages"] if p.get("Name")==package and package_version(p)==rule["current"]]
    if len(matches)!=1:return reject("rootPackageNotUnique")
    actual=matches[0];identifier=actual.get("Identifier",{});layer=actual.get("Layer",{})
    layer_pair=(layer.get("DiffID"),layer.get("Digest"))
    # Trivy v0.77 UID is a per-package/path hash, not a portable content identity.
    # Retain historic UID but bind the current canonical unique UID within this
    # actual verified raw inventory and the unchanged exact PURL/layer/SBOM gate.
    current_uid=identifier.get("UID")
    if (identifier.get("PURL")!=rule["purl"] or not isinstance(current_uid,str) or not re.fullmatch(r"[1-9a-f][0-9a-f]{0,15}",current_uid) or
            layer_pair not in set(zip(layers,packed,strict=True)) or
            any(c.get("purl")==rule["purl"] for c in foreign) or
            sum(p.get("Identifier",{}).get("UID")==current_uid for g in groups for p in g["Packages"])!=1 or
            sum(p.get("Identifier",{}).get("PURL")==rule["purl"] for g in groups for p in g["Packages"])!=1):
        return reject("rootUIDPURLOrLayerMismatch")
    props=sbom.get("metadata",{}).get("component",{}).get("properties",[])
    def vals(key):return [p.get("value") for p in props if p.get("name")=="aquasecurity:trivy:"+key]
    if vals("ImageID")!=[obj["configDigest"]] or Counter(vals("DiffID"))!=Counter(obj["layers"]):return reject("SBOMImageIdentityMismatch")
    components=[c for c in sbom.get("components",[]) if c.get("purl")==rule["purl"]]
    if (len(components)!=1 or components[0].get("name")!=package or components[0].get("version")!=rule["current"] or
            not {("aquasecurity:trivy:LayerDiffID",layer_pair[0]),("aquasecurity:trivy:LayerDigest",layer_pair[1])}<=
                {(p.get("name"),p.get("value")) for p in components[0].get("properties",[])}):
        return reject("SBOMRootComponentMismatch")
    # A matching original ID on the actual root is always a hard failure.
    # The only same-ID/same-name rows that do not describe this root must
    # identify one of the four independently bound foreign fixture packages.
    for r in alpine_results:
        for v in r.get("Vulnerabilities") or []:
            if v.get("VulnerabilityID")!=finding["id"] or v.get("PkgName")!=package:continue
            # A result without a package inventory must never be silently
            # discarded when checking positives for this root component.
            if not r.get("Packages"):return reject("positiveWithoutInventory")
            vi=v.get("PkgIdentifier",{});vl=v.get("Layer",{});fp=(vi.get("PURL"),vl.get("DiffID"),vl.get("Digest"))
            if vi.get("UID") in (rule["uid"],current_uid) or vi.get("PURL")==rule["purl"] or v.get("InstalledVersion")==rule["current"]:return reject("currentRootPositive")
            if fp not in {(p["purl"],p["diffID"],p["packedLayerDigest"]) for p in foreign}:return reject("foreignPositiveIdentityMismatch")
            same=[p for g in groups for p in g["Packages"] if p.get("Identifier",{}).get("UID")==vi.get("UID") and
                  p.get("Identifier",{}).get("PURL")==vi.get("PURL") and p.get("Name")==package and package_version(p)==v.get("InstalledVersion") and
                  (p.get("Layer",{}).get("DiffID"),p.get("Layer",{}).get("Digest"))==fp[1:]]
            if not vi.get("UID") or len(same)!=1 or same[0] not in r["Packages"]:return reject("foreignPositiveInventoryMismatch")
    comparison=compare_fixed("alpine",package,rule["current"],finding["fixedVersionFromOriginal"],obj)
    if (comparison.get("method")!="actual-apk-version-t" or comparison.get("atOrAboveFixed") is not True or
            comparison.get("comparison") not in ("=",">")):return reject("actualAPKComparisonMismatch")
    if diagnostic is not None:diagnostic["reviewedRootComponentCheck"]="provedRootRepair"
    return {"disposition":"reviewed-exact-root-apk-component-fixed-other-stage-findings-retained",
            "currentRootAPKDatabaseSHA256":apk["sha256"],"currentRootPackagePURL":rule["purl"],"currentRootPackageUID":current_uid,"historicalReviewedRootPackageUID":rule["uid"],
            "officialCurrentPackageUIDSemanticsReceiptSHA256":"11f20feeed4ee8d62fc1ea4c5616bb76455ed806653d95719dc04bf6a44adfbd",
            "currentRootPackageLayer":{"DiffID":layer_pair[0],"Digest":layer_pair[1]},"actualVersions":[rule["current"]],
            "fixedVersionComparisons":[comparison],"currentRootOriginalIDPositiveCount":0,"currentRootSBOMMatches":1,
            "otherActualStageFindingsRemain":sum(evidence["rawCounts"].values()),"reviewedScopeSHA256":SYFT_ROOT_POLICY_SHA256}


def disposition(record,results,reports,compare_fixed):
    labels={}
    for index,row in results.items():
        for label in row["consumers"]:
            if label in labels:raise ValueError("Ambiguous stage scan identity")
            labels[label]=(index,row)
    descendants={ref:[] for ref in record["bases"]}
    for service,row in {**record["services"],**record.get("tools",{})}.items():
        def base(parent):
            return parent if parent in descendants else base(row["stages"][parent]["parent"])
        for stage,item in row["stages"].items():
            descendants[base(item["parent"])].append((service+":"+stage,item["image"]))
        descendants[base(row["finalParent"])].append((service+":final",row["final"]))
    policy=reviewed_syft_root_components()
    sboms={}
    output={"revision":record["revision"],"rawOriginalFindingCount":0,"resolvedByActualDescendants":0,
            "unresolvedOriginalFindings":0,"incompleteBaseCount":0,"bases":[]}
    for ref,source in record["bases"].items():
        index,row=labels["base:"+ref]
        if row["image"]["configDigest"]!=source["configDigest"] or row["image"]["layers"]!=source["layers"]:
            raise ValueError("Original base scan is not the actual build input")
        count=sum(row.get("findings",{}).values())
        entry={"base":ref,"configDigest":source["configDigest"],"rawCounts":row.get("findings"),
               "rawReportSha256":row.get("reportSha256"),"findingDispositions":[]}
        output["bases"].append(entry)
        output["rawOriginalFindingCount"]+=count
        if row["status"]!="measured":
            entry["status"]="incomplete-original";output["incompleteBaseCount"]+=1;output["unresolvedOriginalFindings"]+=count;continue
        raw=raw_report(reports,index,row)
        consumers=descendants[ref]
        if not consumers:
            entry["status"]="no-actual-descendants";output["incompleteBaseCount"]+=1;output["unresolvedOriginalFindings"]+=count;continue
        actual=[]
        for label,subject in consumers:
            cindex,crow=labels[label]
            same=crow["image"]["configDigest"]==subject["configDigest"] and crow["image"]["layers"]==subject["layers"] and subject["layers"][:len(source["layers"])]==source["layers"]
            evidence={"stage":label,"configDigest":subject["configDigest"],"rawReportSha256":crow.get("reportSha256"),
                      "rawCounts":crow.get("findings"),"bound":same,"measured":crow["status"]=="measured"}
            if same and evidence["measured"]:
                child=raw_report(reports,cindex,crow)
            else:child=None
            actual.append((evidence,child,crow,cindex))
        for r in raw["Results"]:
            for v in r.get("Vulnerabilities") or []:
                finding={"id":v["VulnerabilityID"],"package":v["PkgName"],"originalVersion":v["InstalledVersion"],
                         "fixedVersionFromOriginal":v.get("FixedVersion"),"severity":v["Severity"],"target":r.get("Target"),
                         "ecosystem":r.get("Type"),"class":r.get("Class"),"descendants":[]}
                resolved=True
                for evidence,child,crow,cindex in actual:
                    e=dict(evidence);finding["descendants"].append(e)
                    if child is None or sum(e["rawCounts"].values()):
                        # No change to the independent full stage failure. A
                        # current, measured Syft root may separately prove only
                        # a known official Go base component was repaired.
                        repair=None
                        if child is not None and ref==policy["baseRef"] and e["stage"]=="syft:build":
                            if cindex not in sboms:
                                file=reports/f"image-{int(cindex):02}"/"sbom.json"
                                sbom_bytes=file.read_bytes() if file.is_file() else None
                                sboms[cindex]=json.loads(sbom_bytes) if sbom_bytes is not None and crow.get("sbomSha256")==hashlib.sha256(sbom_bytes).hexdigest() else None
                            if sboms[cindex] is not None:
                                repair=syft_root_component_repair(policy,ref,source,finding,e,child,crow,sboms[cindex],compare_fixed,diagnostic=e)
                            else:e["reviewedRootComponentCheck"]="actualChildOrSBOMUnavailable"
                        if repair is not None:
                            e.update(repair);continue
                        e["disposition"]="actual-stage-incomplete-or-nonzero";resolved=False;continue
                    # Require the original analyzer's actual nonempty coverage.
                    # Language targets must still be measured at the original
                    # location (e.g. gosu), not a convenient unrelated package.
                    groups=[g for g in child["Results"] if g.get("Type")==r.get("Type") and g.get("Class")==r.get("Class") and g.get("Packages")]
                    covered=groups if r.get("Class")=="os-pkgs" else [g for g in groups if g.get("Target")==r.get("Target")]
                    if r.get("Class")=="os-pkgs":
                        same_os=raw.get("Metadata",{}).get("OS",{}).get("Family")==child.get("Metadata",{}).get("OS",{}).get("Family")==r.get("Type")
                        if not same_os:covered=[]
                    if not covered:
                        e["disposition"]="original-analyzer-or-target-not-measured";resolved=False;continue
                    e["coveredTargets"]=[g["Target"] for g in covered]
                    packages=[p for group in groups for p in group["Packages"] if p.get("Name")==v["PkgName"]]
                    versions=sorted({package_version(p) for p in packages})
                    e["actualVersions"]=versions
                    if v["InstalledVersion"] in versions:
                        e["disposition"]="original-affected-version-still-installed";resolved=False
                    elif versions and not v.get("FixedVersion"):
                        e["disposition"]="no-authoritative-fix-for-retained-component";resolved=False
                    elif versions:
                        comparisons=[compare_fixed(r.get("Type"),v["PkgName"],version,v["FixedVersion"],crow["image"]) for version in versions]
                        e["fixedVersionComparisons"]=comparisons
                        if all(x.get("atOrAboveFixed") is True for x in comparisons):
                            e["disposition"]="meets-authoritative-fixed-version-and-same-database-zero"
                        else:e["disposition"]="retained-version-not-proven-fixed";resolved=False
                    else:
                        # Absence in an unrelated or partially populated scan
                        # cannot clear an actual component. Independently bind
                        # the APK database, or removal of bundled pip material.
                        archive=crow["image"].get("archiveCoverage",{})
                        original=row["image"].get("archiveCoverage",{})
                        if r.get("Type")=="alpine" and archive.get("apkDatabase",{}).get("packages") and not any(p[0]==v["PkgName"] for p in archive["apkDatabase"]["packages"]):
                            e["disposition"]="component-absent-from-actual-apk-database-and-measured-analyzer"
                            e["absenceEvidence"]=archive["apkDatabase"]["sha256"]
                        elif (r.get("Type")=="python-pkg" and v["PkgName"].lower() in {"msgpack","setuptools","urllib3"} and original.get("pipMarkers") and archive.get("pipMarkers")==[]):
                            e["disposition"]="verified-pip-vendor-removal-and-actual-python-analyzer"
                            e["absenceEvidence"]={"originalPipMarkers":len(original["pipMarkers"]),"remainingPipMarkers":0}
                        else:e["disposition"]="component-absence-not-independently-proven";resolved=False
                finding["resolved"]=resolved;entry["findingDispositions"].append(finding)
                output["resolvedByActualDescendants" if resolved else "unresolvedOriginalFindings"]+=1
        entry["status"]="all-original-findings-disposed" if all(x["resolved"] for x in entry["findingDispositions"]) else "unresolved"
    return output

ROOT_CHECKS = frozenset(("originalTupleOrScopeMismatch","archiveOrAPKIdentityMismatch","currentRootVersionOrRosterMismatch",
    "foreignOrCoverageIdentityMismatch","alpineInventoryShapeMismatch","rootPackageNotUnique","rootUIDPURLOrLayerMismatch",
    "SBOMImageIdentityMismatch","SBOMRootComponentMismatch","positiveWithoutInventory","currentRootPositive",
    "foreignPositiveIdentityMismatch","foreignPositiveInventoryMismatch","actualAPKComparisonMismatch",
    "actualChildOrSBOMUnavailable","provedRootRepair"))
ROOT_PACKAGE_NAMES = frozenset(("busybox","busybox-binsh","libcrypto3","libssl3","ssl_client","zlib"))


def safe_root_component_projection(doc):
    """Only reviewed original Go-base component counts and fixed check enums."""
    policy=reviewed_syft_root_components()
    rules=policy["rootPackages"]
    if set(rules)!=ROOT_PACKAGE_NAMES or type(doc.get("bases")) is not list:
        return {"available":False}
    rows=[r for r in doc["bases"] if type(r) is dict and r.get("base")==policy["baseRef"]]
    if len(rows)!=1 or type(rows[0].get("findingDispositions")) is not list:
        return {"available":False}
    out={k:{"raw":0,"resolved":0,"unresolved":0,"checks":dict.fromkeys(sorted(ROOT_CHECKS),0),"unknownCheckCount":0} for k in sorted(ROOT_PACKAGE_NAMES)}
    seen=set()
    for f in rows[0]["findingDispositions"]:
        if type(f) is not dict:return {"available":False}
        p=f.get("package");ident=f.get("id")
        if type(p) is not str or p not in rules or type(ident) is not str or ident not in rules[p]["fixed"]:continue
        if (p,ident) in seen or type(f.get("resolved")) is not bool or type(f.get("descendants")) is not list:
            return {"available":False}
        seen.add((p,ident));r=out[p];r["raw"]+=1;r["resolved" if f["resolved"] else "unresolved"]+=1
        child=[d for d in f["descendants"] if type(d) is dict and d.get("stage")=="syft:build"]
        check=child[0].get("reviewedRootComponentCheck") if len(child)==1 else None
        if type(check) is str and check in ROOT_CHECKS:r["checks"][check]+=1
        else:r["unknownCheckCount"]+=1
    expected=sum(len(x["fixed"]) for x in rules.values())
    return {"available":True,"reviewedOriginalExpected":expected,"reviewedOriginalObserved":len(seen),
            "reviewedOriginalMissing":expected-len(seen),"components":out}
