"""Provision the official same-version Node executable for hosted Linux tests.

The complete publisher archive stays an identified input; its optional npm and
corepack trees are not installed or executed by this deliberately narrow route.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import subprocess
import tarfile
import urllib.request
import urllib.error

VERSION="24.24.0"
ARCHIVE=f"node-v{VERSION}-linux-x64.tar.xz"
URL=f"https://nodejs.org/dist/v{VERSION}/"
SIZE=32331820
SHA="e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17"
MANIFEST_SHA="b32739fdcdf461db1b6a446350f9fbc8fe147e65bc38976015c6553181de21cb"
CORE_REVIEW_SHA="433b2408d1a3ad47bdac4f41190b9e0588e8eb9b5387e38e6323415253ca304c"
CORE_FEED_URL="https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
REVIEWED_CURRENT_CORE_COMMIT="0ddbd80af9acfe7f7cf08f13ab3feac6db1f1dcc"
REVIEWED_CURRENT_CORE_URL=f"https://raw.githubusercontent.com/nodejs/security-wg/{REVIEWED_CURRENT_CORE_COMMIT}/vuln/core/index.json"
HISTORICAL_CORE_FEED_URL="https://raw.githubusercontent.com/nodejs/security-wg/451e6e32d136e7e3871179ba62bb38c9a28771c4/vuln/core/index.json"
RELEASE_INDEX_URL="https://nodejs.org/download/release/index.json"
FILES={"bin/node":{"bytes":126954960,"sha256":"33a44002e9325102d5c6b62ded489d780fa5de598991538bc3c83187718ce48f"},
       "LICENSE":{"bytes":157609,"sha256":"0d3371e921ea91519c5fb046f169eb2fb3ac3a9cee53d06a7e87604425dc491b"}}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def digest(path):
    with path.open("rb") as source:return hashlib.file_digest(source,"sha256").hexdigest()

def archive_identity(path):
    if path.stat().st_size!=SIZE or digest(path)!=SHA:raise ValueError("Official full Node archive identity differs")
    return {"filename":ARCHIVE,"sha256":SHA,"bytes":SIZE}

def strict_public_json(raw):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError("Duplicate official Node metadata record")
            result[key]=value
        return result
    def invalid(_):raise ValueError("Invalid official Node metadata JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def raw_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob_identity(raw):
    # Additional binding to the known official Git commit, not a substitute
    # for the SHA-256 of the complete actual publisher payload.
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def core_revision_keys(records):
    if type(records) is not dict or not records or len(records)>20000:
        raise ValueError("Invalid official Node core record inventory")
    rows=set()
    for key,record in records.items():
        if (type(key) is not str or not re.fullmatch(r"[0-9]+",key) or type(record) is not dict
                or any(type(record.get(k)) is not str or not record[k].strip() for k in ("vulnerable","patched"))
                or type(record.get("cve")) is not list or any(type(c) is not str for c in record["cve"])):
            raise ValueError("Unknown official Node core record shape")
        rows.add((key,raw_digest(canonical(record))))
    return rows


def core_union(historical,current):
    # Both independently reviewed official snapshots are immutable. Retain
    # each exact revision, including ones omitted by a newer live feed.
    roster={}
    for origin,records in (("historical",historical),("current",current)):
        for key,identity in core_revision_keys(records):
            roster.setdefault((key,identity),[]).append(origin)
    rows=[{"advisoryKey":key,"revisionSHA256":identity,"origins":origins} for (key,identity),origins in sorted(roster.items())]
    a,b=set(historical),set(current)
    unchanged=sum(len(origins)==2 for origins in roster.values())
    return {"historicalRecords":len(historical),"currentRecords":len(current),"distinctAdvisoryKeys":len(a|b),
            "distinctRevisionRows":len(rows),"unchangedRecordCount":unchanged,"historicalOnlyKeyCount":len(a-b),
            "currentOnlyKeyCount":len(b-a),"changedKeyCount":len(a&b)-unchanged,"rosterSHA256":raw_digest(canonical(rows))}


def verify_live_core_feed(historical_raw,current_raw,live_raw):
    # Rolling WG publication may reorder, remove, or restore known records.
    # It may not introduce an unreviewed key or complete revision. Retaining
    # the two pinned snapshots ensures disappearing records never silently
    # drop out of the actual exact-version disposition.
    if not live_raw or len(live_raw)>2*1024*1024:
        raise ValueError("Unexpected live Node security metadata size")
    reviewed=core_revision_keys(strict_public_json(historical_raw)) | core_revision_keys(strict_public_json(current_raw))
    live=core_revision_keys(strict_public_json(live_raw))
    unknown=live-reviewed
    if unknown:
        raise ValueError(f"Official live Node core advisory requires independent exact-version review: {len(unknown)} unreviewed revisions, raw SHA256 {raw_digest(live_raw)}")
    return {"rawSHA256":raw_digest(live_raw),"bytes":len(live_raw),"records":len(live),
            "knownRevisionSubset":True,"unreviewedRevisionCount":0,
            "canonicalInventorySHA256":raw_digest(canonical([list(x) for x in sorted(live)]))}


def verify_core_feeds(review,historical_raw,current_raw):
    historical,current=review["historicalCoreFeed"],review["currentCoreFeed"]
    if (review.get("version")!=VERSION or review.get("complete") is not True or review.get("affected")!=[] or review.get("invalidRecords")!=[]
            or review.get("coreFeed")!=CORE_FEED_URL or historical.get("url")!=HISTORICAL_CORE_FEED_URL
            or current.get("commit")!=REVIEWED_CURRENT_CORE_COMMIT
            or raw_digest(historical_raw)!=historical["sha256"] or len(historical_raw)!=historical["bytes"]
            or git_blob_identity(historical_raw)!=historical["gitBlobSHA1"]
            or raw_digest(current_raw)!=current["sha256"] or current["sha256"]!=review["coreFeedSha256"]
            or len(current_raw)!=current["bytes"] or git_blob_identity(current_raw)!=current["gitBlobSHA1"]):
        raise ValueError("Official Node core advisory feed changed or exact-version assessment incomplete")
    actual=core_union(strict_public_json(historical_raw),strict_public_json(current_raw))
    prior=review["priorCoreReview"];scope=review["officialRangeReview"]
    if (actual!=review["expectedUnion"] or actual["distinctRevisionRows"]!=review["records"]
            or prior["records"]!=actual["historicalRecords"] or prior["coreFeedSha256"]!=historical["sha256"]
            or prior["version"]!=VERSION or prior["complete"] is not True or prior["affected"]!=[] or prior["invalidRecords"]!=[]
            or scope["unresolvedRecords"]!=0 or scope["invalidRecords"]!=0
            or type(scope["officialPatchedRecords"]) is not int or type(scope["officialVersionExcludedRecords"]) is not int
            or scope["officialPatchedRecords"]<0 or scope["officialVersionExcludedRecords"]<0
            or scope["officialPatchedRecords"]+scope["officialVersionExcludedRecords"]!=actual["distinctRevisionRows"]
            or sum(scope["actualPublishedFixFloorCounts"].values())!=scope["officialPatchedRecords"]
            or set(scope["actualPublishedFixFloorCounts"])!=set(scope["publishedFixFloorMetadata"])):
        raise ValueError("Official Node core advisory feed changed or exact-version assessment incomplete")
    return actual


def verify_release_support(rows,review):
    if type(rows) is not list or not rows or any(type(x) is not dict or type(x.get("version")) is not str for x in rows):
        raise ValueError("Missing official Node security metadata")
    by={x["version"]:x for x in rows}
    if len(by)!=len(rows):raise ValueError("Duplicate official Node release record")
    current=by.get("v"+VERSION,{})
    latest_security=next((x["version"] for x in rows if x["version"].startswith("v24.") and x.get("security") is True),None)
    if current.get("security") is not True or latest_security!="v"+VERSION:raise ValueError("Review the newer official Node security release")
    if review.get("releaseIndex")!=RELEASE_INDEX_URL:raise ValueError("Missing official Node security metadata")
    for version,expected in review["officialRangeReview"]["publishedFixFloorMetadata"].items():
        row=by.get(version,{})
        if ({k:row.get(k) for k in ("version","date","security","lts")}!=expected or row.get("security") is not True):
            raise ValueError("Official Node core advisory feed changed or exact-version assessment incomplete")
    return current,latest_security


def verify_support(work):
    review_file=Path(__file__).with_name("node-core-review.json")
    raw=review_file.read_bytes()
    if raw_digest(raw)!=CORE_REVIEW_SHA:raise ValueError("Official Node core advisory feed changed or exact-version assessment incomplete")
    review=strict_public_json(raw);feed=work/"core-feed.json";historical=work/"historical-core-feed.json";live=work/"live-core-feed.json";releases=work/"release-index.json"
    try:
        current_raw,historical_raw,live_raw,release_raw=feed.read_bytes(),historical.read_bytes(),live.read_bytes(),releases.read_bytes()
    except OSError as error:
        raise ValueError("Official Node core advisory feed changed or exact-version assessment incomplete") from error
    actual=verify_core_feeds(review,historical_raw,current_raw)
    live_identity=verify_live_core_feed(historical_raw,current_raw,live_raw)
    current,latest_security=verify_release_support(strict_public_json(release_raw),review)
    scope=review["officialRangeReview"]
    return {"coreFeedSha256":raw_digest(current_raw),"historicalCoreFeedSha256":raw_digest(historical_raw),
            "officialReleaseIndexSha256":raw_digest(release_raw),"reviewSha256":raw_digest(raw),
            "coreAdvisoriesChecked":actual["distinctRevisionRows"],"coreUnion":actual,
            "immutableReviewedCurrentCoreCommit":REVIEWED_CURRENT_CORE_COMMIT,"liveCoreFeed":live_identity,
            "officialPatchedCoreRecords":scope["officialPatchedRecords"],"officialVersionExcludedCoreRecords":scope["officialVersionExcludedRecords"],
            "officialCoreRangeDispositionSHA256":scope["officialRangeDispositionSHA256"],
            "officialRelease":current,"latestSameMajorSecurityRelease":latest_security}


def fetch_support(work,opener):
    # Both reviewed sources use the official immutable commits; the live feed
    # is independently fetched and checked against the complete union. Only
    # its fixed typed identity enters the existing tool receipt. The live and
    # historical raw bytes stay runner-local and no new raw member is exported.
    for name,url in (("core-feed.json",REVIEWED_CURRENT_CORE_URL),("historical-core-feed.json",HISTORICAL_CORE_FEED_URL),
                     ("live-core-feed.json",CORE_FEED_URL),("release-index.json",RELEASE_INDEX_URL)):
        with opener.open(url,timeout=60) as response:
            if response.status!=200 or response.geturl()!=url:raise ValueError("Missing official Node security metadata")
            raw=response.read(2*1024*1024+1)
        if not raw or len(raw)>2*1024*1024:raise ValueError("Unexpected Node security metadata size")
        (work/name).write_bytes(raw)
    return verify_support(work)


def fetch(work):
    opener=urllib.request.build_opener(NoRedirect())
    fetch_support(work,opener)
    with opener.open(URL+"SHASUMS256.txt",timeout=60) as response:
        raw=response.read(128*1024)
    if hashlib.sha256(raw).hexdigest()!=MANIFEST_SHA or [line.split()[0] for line in raw.decode().splitlines() if line.endswith(" "+ARCHIVE)]!=[SHA]:
        raise ValueError("Publisher checksum manifest differs from reviewed version")
    (work/"SHASUMS256.txt").write_bytes(raw)
    partial=work/(ARCHIVE+".partial");archive=work/ARCHIVE
    done=partial.stat().st_size if partial.exists() else 0
    short=0
    while done<SIZE:
        start=done;end=min(start+4*1024*1024,SIZE)-1
        req=urllib.request.Request(URL+ARCHIVE,headers={"Range":f"bytes={start}-{end}","Accept-Encoding":"identity"})
        with opener.open(req,timeout=90) as answer:
            if answer.status!=206 or answer.headers.get("Content-Range")!=f"bytes {start}-{end}/{SIZE}":
                raise ValueError("Official Node range differs from pinned archive")
            with partial.open("ab") as stream:
                while True:
                    incomplete=False
                    try:part=answer.read(256*1024)
                    except http.client.IncompleteRead as error:part=error.partial;incomplete=True
                    if not part:break
                    done+=len(part)
                    if done>end+1:raise ValueError("Official Node response exceeded range")
                    stream.write(part)
                    if incomplete:break
        if done<=start:raise ValueError("No transfer progress")
        if done!=end+1:
            short+=1
            if short>8:raise ValueError("Too many incomplete official Node ranges")
    archive_identity(partial);partial.rename(archive)
    return archive

def install(archive,target):
    archive_identity(archive)
    root=ARCHIVE.removesuffix(".tar.xz")
    excluded_npm=0
    with tarfile.open(archive,"r:xz") as src:
        members=src.getmembers()
        if len(members)!=len({m.name for m in members}):raise ValueError("Duplicate official archive member")
        excluded_npm=sum(m.isfile() and m.name.startswith(root+"/lib/node_modules/npm/") for m in members)
        if excluded_npm!=1927:raise ValueError("Original npm inventory differs from reviewed archive")
        target.mkdir();(target/"bin").mkdir()
        for relative,expected in FILES.items():
            member=src.getmember(root+"/"+relative)
            if not member.isfile() or member.size!=expected["bytes"]:raise ValueError("Official Node selected file differs")
            dest=target/relative
            with src.extractfile(member) as source,dest.open("xb") as sink:shutil.copyfileobj(source,sink)
            if digest(dest)!=expected["sha256"]:raise ValueError("Official Node extracted file bytes differ")
        (target/"bin/node").chmod(0o755)
    return excluded_npm

def parse_dpkg_owners(rows):
    """Keep diversion metadata distinct from real dpkg package ownership.

    dpkg-query -S includes lines such as `diversion by libc6 from: ...` on
    merged-/usr systems. These are not package names. Preserve them and only
    accept the strict documented package-list + installed path records.
    """
    owners=set();diversions=[];paths=[]
    package=r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?"
    for row in rows:
        line=row.strip()
        if not line:continue
        if re.fullmatch(r"(?:local diversion|diversion by "+package+r") (?:from|to): /.+",line):
            diversions.append(line);continue
        match=re.fullmatch(r"("+package+r"(?:, "+package+r")*): (/.+)",line)
        if not match:raise ValueError("Unexpected dpkg ownership record")
        names=match[1].split(", ");owners.update(names);paths.append({"packages":names,"path":match[2]})
    return {"owners":sorted(owners),"diversions":sorted(set(diversions)),"paths":paths}


def prove(target):
    if (platform.system(),platform.machine())!=("Linux","x86_64"):
        raise ValueError("Actual hosted Linux x64 tool required")
    node=target/"bin/node"
    if {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}!=set(FILES):
        raise ValueError("Unexpected installed Node filesystem")
    for relative,row in FILES.items():
        if (target/relative).stat().st_size!=row["bytes"] or digest(target/relative)!=row["sha256"]:
            raise ValueError("Installed Node official file differs")
    runtime=json.loads(subprocess.check_output([str(node),"-e","console.log(JSON.stringify({platform:process.platform,arch:process.arch,versions:process.versions,glibc:process.report.getReport().header.glibcVersionRuntime}))"],text=True))
    if runtime.get("platform")!="linux" or runtime.get("arch")!="x64" or runtime.get("versions",{}).get("node")!=VERSION or not runtime.get("glibc"):
        raise ValueError("Node runtime or hosted ABI differs")
    os_release={}
    for line in Path("/etc/os-release").read_text(encoding="utf8").splitlines():
        if "=" in line and not line.startswith("#"):
            key,value=line.split("=",1);values=shlex.split(value)
            if len(values)==1:os_release[key]=values[0]
    if os_release.get("ID")!="ubuntu" or not re.fullmatch(r"\d+\.\d+",os_release.get("VERSION_ID","")):
        raise ValueError("Actual hosted distribution is not identified Ubuntu")
    ldd=subprocess.check_output(["ldd",str(node)],text=True)
    if "not found" in ldd:raise ValueError("Node ABI shared library missing")
    dynamic=[]
    for line in ldd.splitlines():
        value=re.sub(r"\s+\(0x[0-9a-f]+\)$","",line.strip())
        # The kernel's virtual DSO has no userland file. Every other mapped
        # library is tied to the actual runner bytes and distribution package.
        if value.startswith("linux-vdso.so."):dynamic.append({"kernelProvided":value});continue
        path=Path(value.split(" => ")[-1]);actual=path.resolve()
        if not path.is_absolute() or not actual.is_file():raise ValueError("Unknown dynamic library mapping")
        candidates={str(path),str(actual)}
        # dpkg database may retain the old /lib path on Ubuntu merged-/usr.
        for candidate in list(candidates):
            if candidate.startswith("/usr/lib/") or candidate.startswith("/usr/lib64/"):
                candidates.add(candidate.removeprefix("/usr"))
            elif candidate.startswith("/lib/") or candidate.startswith("/lib64/"):
                candidates.add("/usr"+candidate)
        env={**os.environ,"LC_ALL":"C"};raw_ownership=[];all_lines=[]
        for candidate in sorted(candidates):
            result=subprocess.run(["dpkg-query","-S","--",candidate],text=True,capture_output=True,env=env)
            if result.returncode not in (0,1):raise ValueError("Unexpected dpkg owner query failure")
            if result.stdout:
                raw_ownership.append({"candidate":candidate,"returnCode":result.returncode,"records":result.stdout.splitlines()})
                all_lines.extend(result.stdout.splitlines())
        parsed=parse_dpkg_owners(all_lines);packages=[]
        for owner in parsed["owners"]:
            installed=subprocess.check_output(["dpkg-query","-W","-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}","--",owner],text=True,env=env).strip().split("\t")
            if len(installed)!=5 or installed[-1]!="installed" or not all(installed[:4]):raise ValueError("Mapped library owner/source is not identified installed package")
            packages.append({"binary":installed[0],"binaryVersion":installed[1],"source":installed[2],"sourceVersion":installed[3]})
        if not packages or not any(Path(row["path"]).resolve()==actual for row in parsed["paths"]):
            raise ValueError("Actual dynamic library package lacks same-file runner distribution ownership")
        dynamic.append({"mapping":value,"actualPath":str(actual),"sha256":digest(actual),"installedPackages":packages,
                        "diversions":parsed["diversions"],"rawOwnership":raw_ownership})
    return {"files":FILES,"runtime":runtime,"dynamicLibraries":dynamic,"distribution":{"id":os_release["ID"],"version":os_release["VERSION_ID"]}}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("work",type=Path);args=parser.parse_args()
    work=args.work.resolve();work.mkdir(parents=True,exist_ok=False);target=work/"tool"
    archive=fetch(work);excluded=install(archive,target);actual=prove(target)
    record={"publisher":URL,"fullArchive":archive_identity(archive),"publisherManifestSha256":MANIFEST_SHA,
            "originalNpmFilesNotInstalled":excluded,"originalNpmComponentsNotUsed":True,"actual":actual,"support":verify_support(work)}
    (work/"node-tool.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf8")
    with Path(os.environ["GITHUB_PATH"]).open("a",encoding="utf8") as file:file.write(str(target/"bin")+"\n")
    print("Official Node verified; selected executable and licence only, ABI",actual["runtime"]["glibc"],flush=True)

if __name__=="__main__":main()
