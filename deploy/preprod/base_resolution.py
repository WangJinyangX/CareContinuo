"""Preserve upstream base findings and prove their disposition in real descendants.

A nonzero original image is not called clean. Every current named build/runtime
descendant must have its actual raw, bound, zero report, with no affected old
package version left. This never clears a finding on a real used stage/tool.
"""
from pathlib import Path
import hashlib,json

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

def disposition(record,results,reports):
    labels={}
    for index,row in results.items():
        for label in row["consumers"]:
            if label in labels:raise ValueError("Ambiguous stage scan identity")
            labels[label]=(index,row)
    descendants={ref:[] for ref in record["bases"]}
    for service,row in record["services"].items():
        def base(parent):
            return parent if parent in descendants else base(row["stages"][parent]["parent"])
        for stage,item in row["stages"].items():
            descendants[base(item["parent"])].append((service+":"+stage,item["image"]))
        descendants[base(row["finalParent"])].append((service+":final",row["final"]))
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
            actual.append((evidence,child))
        for r in raw["Results"]:
            for v in r.get("Vulnerabilities") or []:
                finding={"id":v["VulnerabilityID"],"package":v["PkgName"],"originalVersion":v["InstalledVersion"],
                         "fixedVersionFromOriginal":v.get("FixedVersion"),"severity":v["Severity"],"target":r.get("Target"),
                         "ecosystem":r.get("Type"),"class":r.get("Class"),"descendants":[]}
                resolved=True
                for evidence,child in actual:
                    e=dict(evidence);finding["descendants"].append(e)
                    if child is None or sum(e["rawCounts"].values()):
                        e["disposition"]="actual-stage-incomplete-or-nonzero";resolved=False;continue
                    # Search the whole descendant inventory for the name in the
                    # same ecosystem, not merely a favorable location/target.
                    packages=[p for group in child["Results"] if group.get("Type")==r.get("Type") and group.get("Class")==r.get("Class")
                              for p in group.get("Packages") or [] if p.get("Name")==v["PkgName"]]
                    versions=sorted({package_version(p) for p in packages})
                    e["actualVersions"]=versions
                    if v["InstalledVersion"] in versions:
                        e["disposition"]="original-affected-version-still-installed";resolved=False
                    elif versions and not v.get("FixedVersion"):
                        e["disposition"]="no-authoritative-fix-for-retained-component";resolved=False
                    elif versions:
                        e["disposition"]="changed-version-and-same-database-zero"
                    else:
                        e["disposition"]="component-absent-from-verified-successor-inventory"
                finding["resolved"]=resolved;entry["findingDispositions"].append(finding)
                output["resolvedByActualDescendants" if resolved else "unresolvedOriginalFindings"]+=1
        entry["status"]="all-original-findings-disposed" if all(x["resolved"] for x in entry["findingDispositions"]) else "unresolved"
    return output
