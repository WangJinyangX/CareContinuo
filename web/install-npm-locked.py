"""Materialize the *current* physical npm v3 package lock without resolution.

Only the selected Linux lock graph, published registry tarballs, standard bin
links and the project's existing task entrypoints are supported. No lifecycle
scripts, workspaces, dependency selection or mutable package-manager install.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import ssl
import time
import urllib.error
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import urllib.request
from urllib.parse import urlsplit,urlunsplit

from npm_evidence import graph_plan,module_name

# This physical lock was deliberately reviewed across both Linux ABIs.
# Dependency updates require a new lock review and refreshed real equivalence.
REVIEWED_LOCK_SHA256="a8efa9dcc8f2445d5a3f5e8f49a34139e2ca1edc415a60fd6ca1ad9586d80d03"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def sha256(path):
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()

def integrity(path):
    with path.open("rb") as stream:return "sha512-"+base64.b64encode(hashlib.file_digest(stream,"sha512").digest()).decode()

def registry_url(value):
    p=urlsplit(value)
    # The retained lock includes the previous approved mirror. The official
    # registry must return the exact SHA512-locked bytes, otherwise fail.
    if p.scheme!="https" or p.netloc not in ("registry.npmjs.org","registry.npmmirror.com") or p.username or p.password or p.query or p.fragment or not p.path.endswith(".tgz") or ".." in PurePosixPath(p.path).parts:
        raise ValueError("Unsupported locked npm tarball source")
    return urlunsplit(("https","registry.npmjs.org",p.path,"",""))

def verified_tarball(row,cache):
    expected=row.get("integrity","")
    try:
        raw=base64.b64decode(expected.removeprefix("sha512-"),validate=True)
    except ValueError as error:raise ValueError("Invalid locked integrity") from error
    if not expected.startswith("sha512-") or len(raw)!=64:raise ValueError("Require exact locked SHA512")
    url=registry_url(row["resolved"])
    dest=cache/(raw.hex()+".tgz");part=dest.with_suffix(".tgz.partial")
    if dest.exists():
        if integrity(dest)!=expected:raise ValueError("Cached npm tarball differs from lock")
        return dest,{"url":url,"integrity":expected,"bytes":dest.stat().st_size,"reused":True}
    done=part.stat().st_size if part.exists() else 0
    total=None;short=0;transfers=[]
    opener=urllib.request.build_opener(NoRedirect())
    def open_range(req):
        for attempt in range(4):
            try:return opener.open(req,timeout=90)
            except urllib.error.HTTPError:raise  # Preserve real HTTP/rate limits and errors.
            except (urllib.error.URLError,TimeoutError,ConnectionResetError) as error:
                reason=getattr(error,"reason",error)
                if isinstance(reason,ssl.SSLCertVerificationError) or not (isinstance(reason,(ssl.SSLEOFError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected)) or getattr(reason,"errno",None) in (54,104,10054)):
                    raise
                if attempt==3:raise
                time.sleep(2**attempt)
    while total is None or done<total:
        start=done;end=start+4*1024*1024-1
        req=urllib.request.Request(url,headers={"Range":f"bytes={start}-{end}","Accept-Encoding":"identity"})
        with open_range(req) as response:
            if response.status!=206:raise ValueError("Official registry must return a bounded exact range")
            match=re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)",response.headers.get("Content-Range",""))
            if not match:raise ValueError("Missing official range identity")
            a,b,c=map(int,match.groups())
            if a!=start or b!=min(end,c-1) or c<=0 or c>64*1024*1024 or (total is not None and c!=total):
                raise ValueError("Unexpected official range or package size")
            total=c
            with part.open("ab") as target:
                while True:
                    failed=False
                    try:data=response.read(256*1024)
                    except http.client.IncompleteRead as e:data=e.partial;failed=True
                    if not data:break
                    done+=len(data)
                    if done>b+1:raise ValueError("Range exceeded authoritative boundary")
                    target.write(data)
                    if failed:break
            transfers.append({"start":start,"receivedEnd":done-1,"expectedEnd":b})
            if done!=b+1:
                short+=1
                if done==start or short>8:raise ValueError("No safe range download progress")
    if total!=done or integrity(part)!=expected:raise ValueError("Complete official npm artifact integrity differs")
    part.rename(dest)
    return dest,{"url":url,"integrity":expected,"bytes":done,"ranges":transfers}

def normalize_bin(row,name):
    bins=row.get("bin") or {}
    if isinstance(bins,str):bins={name.rsplit("/",1)[-1]:bins}
    if not isinstance(bins,dict) or any(not re.fullmatch(r"[\w.-]+",k) or not isinstance(v,str) or not v for k,v in bins.items()):
        raise ValueError("Unsupported locked executable map")
    return {k:v.removeprefix("./") for k,v in bins.items()}

def validate_metadata(actual,row,path,archive,archive_root):
    name=module_name(path)
    if actual.get("name")!=(row.get("name") or name) or actual.get("version")!=row["version"]:
        raise ValueError("Published package identity differs from locked physical path: "+path)
    for key in ("dependencies","optionalDependencies","peerDependencies","peerDependenciesMeta","engines"):
        if (actual.get(key) or {})!=(row.get(key) or {}):
            raise ValueError("Published dependency metadata differs from lock: "+path+" "+key)
    for key in ("os","cpu","libc"):
        if (actual.get(key) or [])!=(row.get(key) or []):raise ValueError("Published platform metadata differs from lock")
    if normalize_bin(actual,name)!=normalize_bin(row,name):raise ValueError("Published executable map differs from lock")
    if row.get("hasInstallScript") or any(actual.get("scripts",{}).get(k) for k in ("preinstall","install","postinstall")) or archive_root+"/binding.gyp" in archive.getnames():
        raise ValueError("Applicable package lifecycle requires an ordinary maintained package manager: "+path)
    if actual.get("bundleDependencies") or actual.get("bundledDependencies"):
        raise ValueError("Bundled physical layout requires separate proof")
    if row.get("license") and actual.get("license")!=row["license"]:
        raise ValueError("Published license declaration differs from lock")

def artifact_inventory(path,row,tarball,unpack=None):
    with tarfile.open(tarball,"r:gz") as archive:
        members=archive.getmembers()
        if len({m.name for m in members})!=len(members):raise ValueError("Duplicate published archive path")
        roots={PurePosixPath(m.name).parts[0] for m in members if PurePosixPath(m.name).parts}
        if len(roots)!=1:raise ValueError("Expected one published package root")
        archive_root=next(iter(roots))
        # Registry tarballs in this exact lock use package or the scoped
        # package's own basename (the real @types/estree distribution).
        if archive_root not in {"package",module_name(path).rsplit("/",1)[-1]}:
            raise ValueError("Unexpected published package root")
        size=0
        for m in members:
            parts=PurePosixPath(m.name).parts
            if not parts or parts[0]!=archive_root or m.name.startswith("/") or ".." in parts or "\\" in m.name or (len(parts)>1 and parts[1]=="node_modules"):
                raise ValueError("Unexpected published package path or bundled layout")
            if not (m.isfile() or m.isdir()):raise ValueError("Unsupported published package link or special file")
            size+=m.size
            if size>256*1024*1024:raise ValueError("Package expanded size exceeds bound")
        meta=json.load(archive.extractfile(archive_root+"/package.json"))
        validate_metadata(meta,row,path,archive,archive_root)
        # npm hookable 5.5.3's exact published tar contains `package/./dist/index.cjs`
        # and `package/dist/index.cjs` (same 8478 bytes, mode 0644, SHA256).
        # These are one filesystem path, not two installed files. Allow an
        # explicit normalized regular-file alias only when all exact member
        # content/size/mode agree; record every original member. Reject writes
        # to the same normalized path with any conflict before extraction.
        selected={};aliases={};files=[];notices=[]
        for m in members:
            canonical=PurePosixPath(m.name).as_posix()
            if m.isfile():
                with archive.extractfile(m) as stream:expected=hashlib.file_digest(stream,"sha256").hexdigest()
                identity=("file",m.size,m.mode,expected)
            else:identity=("directory",m.mode)
            if canonical in selected:
                prior,prior_identity=selected[canonical]
                if not m.isfile() or identity!=prior_identity:raise ValueError("Conflicting normalized published archive path")
                receipt=aliases.setdefault(canonical,{"path":"/".join(PurePosixPath(canonical).parts[1:]),"members":[prior.name],"bytes":m.size,"mode":m.mode,"sha256":expected})
                receipt["members"].append(m.name)
                continue
            selected[canonical]=(m,identity)
        if unpack is not None:archive.extractall(unpack,members=[m for m,_ in selected.values()],filter="data")
        for canonical,(m,identity) in selected.items():
            if not m.isfile():continue
            relative="/".join(PurePosixPath(canonical).parts[1:])
            file={"path":relative,"bytes":m.size,"sha256":identity[3]}
            files.append(file)
            if any(k in PurePosixPath(relative).name.lower() for k in ("license","licence","notice","copying")):notices.append(file)
        return {"path":path,"archiveRoot":archive_root,"name":meta["name"],"version":meta["version"],
                "dependencyMetadata":{k:meta[k] for k in ("dependencies","optionalDependencies","peerDependencies","peerDependenciesMeta","os","cpu","libc","engines") if k in meta},
                "bin":normalize_bin(meta,module_name(path)),"license":meta.get("license"),"notices":notices,
                "files":sorted(files,key=lambda x:x["path"]),"normalizedMemberAliases":sorted(aliases.values(),key=lambda x:x["path"])}

def root_exact(package,lock):
    root=lock["packages"][""]
    if package.get("name")!=root.get("name") or package.get("version")!=root.get("version") or package.get("workspaces") or package.get("overrides"):
        raise ValueError("Project manifest does not match supported single-root lock")
    for field in ("dependencies","devDependencies","optionalDependencies","peerDependencies"):
        if (root.get(field) or {})!=(package.get(field) or {}):raise ValueError("Root dependency requirements changed")
    scripts={"dev":"vite","check":"vue-tsc --noEmit","build":"vite build","test:e2e":"playwright test"}
    if package.get("scripts")!=scripts:raise ValueError("Project lifecycle/task commands changed; re-evaluate this narrow installer")

def collect_artifacts(lock,plan,cache):
    paths=plan["actualPaths"];packages=lock["packages"]
    unique={}
    for path in paths:
        row=packages[path];key=row["integrity"]
        if key in unique and (row["resolved"]!=unique[key]["resolved"] or row["version"]!=unique[key]["version"]):
            raise ValueError("Ambiguous shared integrity metadata")
        unique[key]=row
    def fetch(entry):
        key,row=entry;return key,verified_tarball(row,cache)
    with ThreadPoolExecutor(max_workers=4) as pool:return dict(pool.map(fetch,unique.items()))

def bin_links(project,records,lock):
    desired={}
    direct=set(lock["packages"][""].get("dependencies",{}))|set(lock["packages"][""].get("devDependencies",{}))
    for path,row in records.items():
        context=path.rsplit("/node_modules/",1)[0]+"/node_modules" if "/node_modules/" in path else "node_modules"
        for command,entry in row["bin"].items():
            if PurePosixPath(entry).is_absolute() or ".." in PurePosixPath(entry).parts or "\\" in entry:raise ValueError("Unsafe executable target")
            name=context+"/.bin/"+command;target=project/path/entry
            if not target.is_file() or not target.resolve().is_relative_to((project/path).resolve()):raise ValueError("Missing locked package executable")
            priority=(context=="node_modules" and module_name(path) in direct)
            prev=desired.get(name)
            if prev:
                if prev[1]==priority:raise ValueError("Unresolved npm-compatible binary collision: "+name)
                if prev[1]:continue
            desired[name]=(target,priority)
    entries=[]
    for name,(target,_) in sorted(desired.items()):
        link=project/name
        link.parent.mkdir(parents=True,exist_ok=True)
        relative=os.path.relpath(target,link.parent)
        link.symlink_to(relative)
        # This is the standard npm bin-link operation: the declared executable
        # target receives executable bits; its content identity is unchanged.
        target.chmod(target.stat().st_mode|0o111)
        if link.resolve()!=target.resolve() or not os.access(target,os.X_OK):raise ValueError("Package bin link or mode differs")
        entries.append({"path":name,"target":relative,"targetSha256":sha256(target)})
    return entries

def physical_inventory(project,paths):
    contexts={"node_modules"}
    for path in paths:
        nested=path+"/node_modules"
        if (project/nested).is_dir():contexts.add(nested)
    present=set()
    for c in contexts:
        root=project/c
        for f in root.iterdir():
            if f.name==".bin":continue
            if f.name.startswith("@"):
                for g in f.iterdir():
                    if not g.is_dir() or g.is_symlink():raise ValueError("Unexpected scoped package object")
                    present.add(g.relative_to(project).as_posix())
            else:
                if not f.is_dir() or f.is_symlink():raise ValueError("Unexpected package object")
                present.add(f.relative_to(project).as_posix())
    if present!=set(paths):raise ValueError("Actual physical package graph differs from selected lock")
    return sorted(present)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--project",type=Path,required=True)
    parser.add_argument("--platform",type=Path,required=True)
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--inventory",type=Path,required=True)
    args=parser.parse_args();project=args.project.resolve();work=args.work.resolve();inventory=args.inventory.resolve()
    if os.name!="posix" or work.exists() or inventory.exists() or (project/"node_modules").exists():
        raise ValueError("Only new Linux project installation with explicit private evidence paths")
    platform=json.loads(args.platform.read_bytes())
    lock_path=project/"package-lock.json"
    if platform.get("lockSha256")!=sha256(lock_path):raise ValueError("Actual Node platform and lock disagree")
    if sha256(lock_path)!=REVIEWED_LOCK_SHA256:raise ValueError("Dependency lock changed; perform a new two-platform physical review")
    lock=json.loads(lock_path.read_bytes());root_exact(json.loads((project/"package.json").read_bytes()),lock)
    plan,_=graph_plan(lock,platform)
    work.mkdir(parents=True);cache=work/"tarballs";cache.mkdir()
    artifacts=collect_artifacts(lock,plan,cache)
    (project/"node_modules").mkdir()
    records={}
    for path in sorted(plan["actualPaths"],key=lambda x:(x.count("/"),x)):
        target=project/path
        if not target.resolve().is_relative_to(project/"node_modules") or target.exists():raise ValueError("Invalid locked physical destination")
        row=lock["packages"][path];tarball,transfer=artifacts[row["integrity"]]
        with TemporaryDirectory(dir=work) as scratch:
            stage=Path(scratch)
            record=artifact_inventory(path,row,tarball,stage)
            target.parent.mkdir(parents=True,exist_ok=True);shutil.move(str(stage/record["archiveRoot"]),target)
        for item in record["files"]:
            actual=target/item["path"]
            if not actual.is_file() or actual.stat().st_size!=item["bytes"] or sha256(actual)!=item["sha256"]:
                raise ValueError("Actual installed package file differs from verified registry bytes")
        record["artifact"]=transfer;records[path]=record
    links=bin_links(project,records,lock)
    actual_paths=physical_inventory(project,plan["actualPaths"])
    result={"schema":"care-physical-npm-lock-v1","lockSha256":sha256(lock_path),"platform":platform,
            "actualPaths":actual_paths,"declaredOnlyPaths":plan["declaredOnlyPaths"],"selectedGraphExclusions":plan["selectedGraphExclusions"],
            "packages":[records[p] for p in actual_paths],"binLinks":links}
    inventory.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print("Actual locked physical packages",len(actual_paths),"bin links",len(links),flush=True)
if __name__=="__main__":main()
