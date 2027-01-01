"""Seal exact stage reports for the release recipient; expose only a small projection.

The tracked certificate is public. Its private counterpart belongs to the
version's local evidence custodian and is never supplied to GitHub Actions.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from xml.etree import ElementTree
from host_apt_sources import EVIDENCE_FILES

RAW_LIMIT=512*1024*1024
TOP={"node-ci-tool.json","node-ci-SHASUMS256.txt","node-ci-core-feed.json","node-ci-release-index.json","targets.json","build-inputs.json","build-metadata.json","api-resolved-inputs.sha256","api-maven-tool.json","maven-ci-tool.json",
     "agent-resolved-inputs.json","postgres-resolved-inputs.json","web-resolved-inputs.json","web-npm-platform.json","web-ci-resolved-inputs.json","web-ci-npm-platform.json","agent-installer-inputs.json","python-ci-installer-inputs.json","python-ci-installer-inventory.json","gosu-build-info.txt"}
SAFE_STAGE=re.compile(r"stage-reports/(?:scanner\.json|index\.json|base-dispositions\.json|source-(?:summary|vulnerabilities)\.json|"
                      r"(?:jiter-maintained-locked-source|maven-build|maven-ci|maven-launcher|npm-build|npm-ci|npm-lock|python-runtime|python-ci|python-lock|python-toolchain|python-native-wheel|go-build|syft-tool|trivy-tool|node-host-os|node-embedded-npm)-osv\.json|"
                      r"maven-ci-artifacts\.sha256|python-ci-installed\.json|(?:npm-build|npm-ci|python-native-wheel)-coverage\.json|resolved-advisories-summary\.json|syft-tool-coverage\.json|trivy-tool-(?:coverage|roles)\.json|"
                      r"image-[0-9]{2}/(?:identity|vulnerabilities|sbom)\.json|"
                      r"registry-(?:idp|trivy|syft)/registry-(?:root|platform)\.json)")
SAFE_BASE=re.compile(r"registry-bases/[a-f0-9]{64}/registry-(?:root|platform)\.json")
HEX=re.compile(r"[a-f0-9]{64}")
SAFE_VALUE=re.compile(r"[A-Za-z0-9_@.\-+:/]{1,200}")

def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def dump(path,obj):
    path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")

def run(*args):
    subprocess.run(list(args),check=True)

from trivy_tool import PROVENANCE as TRIVY_RAW_FILES
from go_vendor_scope import public_remaining_tool_rows, public_unbound_native_rows, safe_image_coverage_diagnostic

def allowed(name):
    return (name in TOP or name in {"legacy-api/api.cdx.json","legacy-api/api-libraries.json","legacy-api/api-library-proof.json"}
            or (name.startswith("host-apt/") and name.split("/",1)[1] in EVIDENCE_FILES) or (name.startswith("syft-tool/") and name.split("/",1)[1] in {"official-source.json","xnet-source.json","original-go.mod","original-go.sum","original-go-mod.json","patched-go-mod.json","LICENSE","module-graph.txt","compiled-packages.txt","test-packages.txt","test-result.txt","actual-module-zips.txt","module-downloads.json","selected-modules.json","go.mod","go.sum","build-info.txt","binary.sha256","version.txt","actual-module-materials.txt","actual-module-materials-after-audit.txt","audit-module-materials.txt"}) or name=="trivy-tool/collection.json" or (name.startswith("trivy-tool/") and name.split("/",1)[1] in TRIVY_RAW_FILES) or SAFE_BASE.fullmatch(name) is not None or SAFE_STAGE.fullmatch(name) is not None)

def inventory(source):
    if source.is_symlink() or not source.is_dir():raise ValueError("Missing original evidence directory")
    rows=[];size=0
    for p in sorted(source.rglob("*")):
        if p.is_symlink():raise ValueError("Unexpected evidence symlink")
        if p.is_dir():continue
        name=p.relative_to(source).as_posix()
        if not allowed(name) or not p.is_file():raise ValueError("Unexpected raw artifact path")
        n=p.stat().st_size;size+=n
        if size>RAW_LIMIT:raise ValueError("Raw reports exceed bounded storage")
        rows.append({"path":name,"bytes":n,"sha256":digest(p)})
    if not rows:raise ValueError("No raw evidence")
    return rows

def safe(value):
    return value if isinstance(value,str) and SAFE_VALUE.fullmatch(value) else None

def accepted_risk_counts(value, raw_count):
    if not isinstance(value,dict):raise ValueError("Invalid risk disposition")
    keys=("rawOriginalFindings","previouslyReviewedNotApplicable","unresolvedBeforeAcceptedRisk","acceptedRiskFindings","unresolvedFindings")
    counts={key:value.get(key) for key in keys}
    if (any(type(n) is not int or n<0 for n in counts.values()) or counts["rawOriginalFindings"]!=raw_count or
            counts["unresolvedBeforeAcceptedRisk"]+counts["previouslyReviewedNotApplicable"]!=raw_count or
            counts["acceptedRiskFindings"]+counts["unresolvedFindings"]!=counts["unresolvedBeforeAcceptedRisk"] or
            len(value.get("acceptedUnremediatedRiskRows",[]))!=counts["acceptedRiskFindings"] or value.get("promotionAllowed") is not False):
        raise ValueError("Unreconciled public accepted-risk counts")
    return {**counts,"promotionAllowed":False,"postRunIndependentReviewRequired":True}


def projection(source):
    result={"scope":"Only a minimal public finding projection; original reports are encrypted.",
            "images":[],"resolvedDependencyReports":[]}
    build=source/"build-inputs.json"
    result["buildEvidencePresent"]=build.is_file()
    host=source/"host-apt"/"status.json"
    if host.is_file():
        d=json.loads(host.read_bytes())
        result["hostMaintenance"]={
            "revision":safe(d.get("source")), "run":safe(d.get("run")),
            "attempt":safe(d.get("attempt")), "job":safe(d.get("job")),
            "step":safe(d.get("step")), "exit":d.get("exit") if type(d.get("exit")) is int else None}
        if not build.exists():
            result["scope"]="Only partial host-maintenance evidence; no actual build-stage or advisory-pass claim."
    maven=source/"maven-ci-tool.json"
    if maven.exists():
        data=json.loads(maven.read_bytes())
        result["mavenLauncher"]={"version":safe(data.get("version")),"mode":safe(data.get("mode")),
            "status":safe(data.get("status")),"exit":data.get("commandExit") if type(data.get("commandExit")) is int else None}
        if data.get("mode")=="verify" and "surefireEvidence" in data:
            from maven_tool import validate_surefire_summary
            try:
                test=validate_surefire_summary(data["surefireEvidence"])
                result["currentMavenTests"]={"status":"measured" if data.get("status")=="complete" and data.get("commandExit")==0 else "partial",
                    "suites":len(test["reports"]),"totals":{key:test["totals"][key] for key in ("tests","failures","errors","skipped")},
                    "reportSetSHA256":test["reportSetSHA256"]}
            except (ValueError,TypeError,KeyError):result["currentMavenTests"]={"status":"incomplete"}
        if not build.exists():result["scope"]="Only partial pre-build host/tool evidence; no actual build-stage or advisory-pass claim."
    if build.exists():
        d=json.loads(build.read_bytes())
        result["revision"]=safe(d.get("revision"))
        result["tree"]=safe(d.get("tree"))
    reports=source/"stage-reports"
    index=reports/"index.json"
    if index.exists():
        for k,item in json.loads(index.read_bytes()).items():
            if not k.isdigit():raise ValueError("Invalid report index")
            img=item["image"]
            row={"consumers":[safe(x) for x in item.get("consumers",[])],
                 "configDigest":safe(img.get("configDigest")),"status":safe(item.get("status")),
                 "coverage":{name:item.get("coverage",{}).get(name) for name in ("osPackages","languagePackages","sbomComponents")},
                 "counts":item.get("findings")}
            if item.get("consumers") in (["agent:build"],["agent:final"]):
                row["coverageDiagnostic"]=safe_image_coverage_diagnostic(item)
            if "acceptedRiskDisposition" in item:
                row["acceptedRiskCounts"]=accepted_risk_counts(item["acceptedRiskDisposition"],sum(item["findings"].values()))
            file=reports/f"image-{int(k):02}"/"vulnerabilities.json"
            if file.exists():
                report=json.loads(file.read_bytes())
                row["advisories"]=[{key:safe(v.get(key)) for key in ("VulnerabilityID","PkgName","InstalledVersion","FixedVersion","Severity")}
                                   for r in report.get("Results",[]) for v in r.get("Vulnerabilities") or []]
            result["images"].append(row)
    summary=reports/"resolved-advisories-summary.json"
    dependency_summary=json.loads(summary.read_bytes()) if summary.is_file() else {}
    for file in sorted(reports.glob("*-osv.json")):
        doc=json.loads(file.read_bytes())
        result["resolvedDependencyReports"].append({"report":file.name,"queryCount":len(doc.get("queries",[])),
            "responseCount":len(doc.get("responses",[])),"complete":doc.get("complete")==True,
            "advisories":[{"package":safe(q.get("package",{}).get("name")),"version":safe(q.get("version")),
                          "ids":[safe(v.get("id")) for v in r.get("vulns",[])]}
                         for q,r in zip(doc.get("queries",[]),doc.get("responses",[])) if r.get("vulns")]})
        scope=file.name.removesuffix("-osv.json")
        scope_summary=dependency_summary.get(scope,{})
        if "acceptedRiskDisposition" in scope_summary:
            result["resolvedDependencyReports"][-1]["acceptedRiskCounts"]=accepted_risk_counts(
                scope_summary["acceptedRiskDisposition"],sum(len(r.get("vulns",[])) for r in doc["responses"]))
    result["remainingToolRows"]=public_remaining_tool_rows(dependency_summary)
    native_file=reports/"python-native-wheel-coverage.json"
    if native_file.exists():
        native=json.loads(native_file.read_bytes())
        scopes=native["scopes"];unbound=native["incompleteBundledNativeMembers"]
        coords=native["queriedPublisherCargoCoordinates"]
        if (not isinstance(scopes,dict) or not {"runtime"}<=scopes.keys()<= {"runtime","ci"}
                or type(unbound) is not int or unbound<0 or not isinstance(coords,list)
                or any(type(scope["nativeELFs"]) is not int or scope["nativeELFs"]<=0 for scope in scopes.values())):
            raise ValueError("Invalid native-wheel public count projection")
        result["nativeWheelEvidence"]={"publisherCargoCoordinates":len(coords),
             "incompleteBundledNativeMembers":unbound,
             "actualELFsByScope":{name:scope["nativeELFs"] for name,scope in scopes.items()}}
        result["nativeUnboundIdentityProjection"]=public_unbound_native_rows(scopes)
    base_file=reports/"base-dispositions.json"
    if base_file.exists():
        base=json.loads(base_file.read_bytes())
        result["originalBaseDisposition"]={k:base[k] for k in ("rawOriginalFindingCount","resolvedByActualDescendants","unresolvedOriginalFindings","incompleteBaseCount")}
    source_file=reports/"source-summary.json"
    if source_file.exists():
        d=json.loads(source_file.read_bytes())
        result["sourceFindings"]=d.get("findings")
    return result

def append_host_apt_reports(source, original):
    """Collect exact available early-stage originals even if build never began."""
    if not original.exists():
        return
    if original.is_symlink() or not original.is_dir():
        raise ValueError("Invalid host maintenance evidence directory")
    source.mkdir(parents=True, exist_ok=True)
    dest=source/"host-apt"
    if dest.is_symlink():raise ValueError("Invalid host maintenance evidence destination")
    dest.mkdir(exist_ok=True)
    for name in EVIDENCE_FILES:
        item=original/name
        if item.is_symlink():raise ValueError("Unexpected symlink in APT evidence")
        if not item.exists():continue
        if not item.is_file():raise ValueError("Unexpected APT evidence type")
        target=dest/name
        if target.is_symlink():raise ValueError("Unexpected APT report destination")
        if target.exists():
            if not target.is_file() or digest(item)!=digest(target):
                raise ValueError("Previously bound actual APT report changed")
        else:
            shutil.copyfile(item,target)


def append_maven_ci_report(source,original):
    if not original.exists():return
    if (original.name!="maven-tool.json" or original.is_symlink() or not original.is_file() or
            not 0 < original.stat().st_size <= RAW_LIMIT):raise ValueError("Unexpected original Maven CI evidence")
    source.mkdir(parents=True,exist_ok=True)
    if source.is_symlink():raise ValueError("Unexpected Maven report destination")
    dest=source/"maven-ci-tool.json"
    if dest.is_symlink():raise ValueError("Unexpected Maven report link")
    if dest.exists():
        if not dest.is_file() or digest(dest)!=digest(original):raise ValueError("Existing exact Maven receipt differs")
    else:shutil.copyfile(original,dest)


def append_api_reports(source,original):
    names=("api.cdx.json","api-libraries.json","api-library-proof.json")
    present=[name for name in names if (original/name).is_file()]
    if not present:return
    if set(present)!=set(names):raise ValueError("Incomplete actual API library reports")
    proof=json.loads((original/"api-library-proof.json").read_bytes())
    build=json.loads((source/"build-inputs.json").read_bytes())
    final=build["services"]["api"]["final"]
    trivy=build["tools"]["trivy"]
    scanner=proof.get("trivyTool",{})
    if (scanner.get("configDigest")!=trivy["final"]["configDigest"] or scanner.get("layers")!=trivy["final"]["layers"] or
            scanner.get("binarySha256")!=trivy["binarySha256"]):raise ValueError("Actual API library scanner differs from captured Trivy")
    if (proof["archiveIdentity"]["configDigest"]!=final["configDigest"] or proof["archiveIdentity"]["layers"]!=final["layers"]
        or digest(original/"api.cdx.json")!=proof["sbomSha256"] or digest(original/"api-libraries.json")!=proof["advisoryReportSha256"]):
        raise ValueError("Actual final API library evidence differs from build")
    dest=source/"legacy-api";dest.mkdir()
    for name in names:shutil.copyfile(original/name,dest/name)

# The historical v0.3.0 recipient and encrypted receipts are immutable. A new
# candidate binds a separately authorized local custodian; only this exact
# reviewed PUBLIC certificate may receive new v0.3.0 envelopes. The unseal
# route below still checks an existing receipt against its own certificate.
CURRENT_RECIPIENT = {"0.3.0": ("evidence-recipient-v0.3.0-r2.pem", "1590f0a54ab791514ac4d96afb74167240875cee7b4294bfa909a9957cde8153")}


def verify_new_receipt_recipient(cert,version):
    expected=CURRENT_RECIPIENT.get(version)
    if expected is None:raise ValueError("A separately reviewed version recipient is required")
    name,sha=expected
    canonical=Path(__file__).resolve().with_name(name)
    if cert.is_symlink() or not cert.is_file() or cert.resolve()!=canonical or digest(cert)!=sha:
        raise ValueError("New evidence recipient identity differs")


def seal(source,out,cert):
    source=source.resolve();out=out.resolve()
    if source==out or out.is_relative_to(source):raise ValueError("Sealed output must be a separate directory")
    version=ElementTree.parse("pom.xml").getroot().find("{http://maven.apache.org/POM/4.0.0}version").text
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version):raise ValueError("Invalid release version")
    verify_new_receipt_recipient(cert,version)
    rows=inventory(source)
    out.mkdir(parents=True,exist_ok=False)
    with TemporaryDirectory(dir=source.parent) as scratch:
        work=Path(scratch); manifest=work/"raw-manifest.json"
        dump(manifest,{"schema":1,"files":rows,"scope":"exact unmodified raw stage evidence"})
        archive=work/"raw-reports.tar.gz"
        with tarfile.open(archive,"w:gz") as t:
            t.add(manifest,arcname="raw-manifest.json",recursive=False)
            for entry in rows:
                p=source/entry["path"]
                t.add(p,arcname="raw/"+entry["path"],recursive=False)
                if digest(p)!=entry["sha256"]:raise ValueError("Evidence changed while sealing")
        cipher=out/"raw-reports.cms"
        run("openssl","cms","-encrypt","-binary","-aes-256-gcm","-in",str(archive),"-out",str(cipher),"-outform","DER",str(cert))
        dump(out/"receipt.json",{"schema":1,"version":version,"certificateSha256":digest(cert),
             "rawArchiveSha256":digest(archive),"rawManifestSha256":digest(manifest),
             "cipherSha256":digest(cipher),"cipherBytes":cipher.stat().st_size,"rawFiles":len(rows)})
    dump(out/"public-summary.json",projection(source))

def unseal(bundle,out,cert,key):
    if out.exists():raise ValueError("Use a new controlled output")
    receipt=json.loads((bundle/"receipt.json").read_bytes())
    cipher=bundle/"raw-reports.cms"
    if digest(cert)!=receipt["certificateSha256"] or digest(cipher)!=receipt["cipherSha256"] or cipher.stat().st_size!=receipt["cipherBytes"]:
        raise ValueError("Sealed evidence identity differs")
    out.mkdir(parents=True)
    with TemporaryDirectory(dir=out.parent) as temp:
        archive=Path(temp)/"raw-reports.tar.gz"
        run("openssl","cms","-decrypt","-binary","-inform","DER","-in",str(cipher),"-recip",str(cert),"-inkey",str(key),"-out",str(archive))
        if digest(archive)!=receipt["rawArchiveSha256"]:raise ValueError("Decrypted archive identity differs")
        with tarfile.open(archive,"r:gz") as t:
            names=t.getnames()
            if len(names)!=len(set(names)) or not all(m.isfile() for m in t.getmembers()):
                raise ValueError("Invalid archive member shape")
            raw=t.extractfile("raw-manifest.json").read()
            if hashlib.sha256(raw).hexdigest()!=receipt["rawManifestSha256"]:raise ValueError("Manifest identity differs")
            rows=json.loads(raw)["files"]
            if len(rows)!=receipt["rawFiles"] or set(names)!={"raw-manifest.json"}|{"raw/"+e["path"] for e in rows}:
                raise ValueError("Incomplete raw file set")
            total=0
            for row in rows:
                name=row["path"]
                if not allowed(name) or not HEX.fullmatch(row["sha256"]):raise ValueError("Unexpected raw item")
                member=t.getmember("raw/"+name);total+=member.size
                if total>RAW_LIMIT or member.size!=row["bytes"]:raise ValueError("Unexpected raw byte count")
                dest=out/name;dest.parent.mkdir(parents=True,exist_ok=True)
                h=hashlib.sha256()
                with t.extractfile(member) as f,dest.open("xb") as target:
                    for data in iter(lambda:f.read(1024*1024),b""):
                        target.write(data);h.update(data)
                if h.hexdigest()!=row["sha256"]:raise ValueError("Raw report SHA differs")
            (out/"raw-manifest.json").write_bytes(raw)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    s=sub.add_parser("seal");s.add_argument("source",type=Path);s.add_argument("out",type=Path);s.add_argument("--certificate",required=True,type=Path);s.add_argument("--api-reports",type=Path);s.add_argument("--host-apt-reports",type=Path);s.add_argument("--maven-ci-report",type=Path)
    u=sub.add_parser("unseal");u.add_argument("bundle",type=Path);u.add_argument("out",type=Path);u.add_argument("--certificate",required=True,type=Path);u.add_argument("--private-key",required=True,type=Path)
    args=parser.parse_args()
    if args.mode=="seal":
        if args.host_apt_reports:append_host_apt_reports(args.source,args.host_apt_reports)
        if args.maven_ci_report:append_maven_ci_report(args.source,args.maven_ci_report)
        if args.api_reports:append_api_reports(args.source,args.api_reports)
        seal(args.source,args.out,args.certificate)
    else:unseal(args.bundle,args.out,args.certificate,args.private_key)

if __name__=="__main__":main()
