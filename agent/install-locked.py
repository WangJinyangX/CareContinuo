"""Consume CareContinuo's current single-root uv lock with official wheel tools.

Not a replacement dependency resolver. Unknown lock shapes deliberately fail.
The application lock and documented developer uv workflow remain unchanged.
"""
import argparse
import email
import hashlib
import importlib.metadata
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import ssl
import time
import sys
import tomllib
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import venv
import zipfile

import jiter_maintenance as jiter
import pydantic_maintenance as pydantic_native

DOWNLOAD_EVENTS=[]
REVIEWED_LOCK_SHA256="sha256:151b9bb4d638222c3b7bcab4294893298dd7f740b3603900f5c54b94983d5db6"
INSTALLER = {
    "name": "installer", "version": "1.1.0",
    "url": "https://files.pythonhosted.org/packages/d7/7a/63547a792a12148882205d79e07644091d5b7690f40c2bb9d41452a8bdc2/installer-1.1.0-py3-none-any.whl",
    "hash": "sha256:f55f5728ff61d3dd54dbc5a397cf3f7307cb64b180c20b72afbebf01c9e2c8a0",
    "size": 464466,
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def file_sha(path):
    with path.open("rb") as stream:return "sha256:"+hashlib.file_digest(stream,"sha256").hexdigest()

def open_locked_wheel_range(opener,request,filename):
    # The actual official-host TLS handshake occasionally closes before any
    # bytes arrive. Reattempt only that same locked source and byte range;
    # certificate failures, HTTP errors (including rate limits), unknown
    # causes, and exhausted attempts fail closed without switching identity.
    for attempt in range(1,5):
        try:return opener.open(request,timeout=90)
        except urllib.error.HTTPError:raise
        except (urllib.error.URLError,ssl.SSLEOFError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected) as error:
            reason=getattr(error,"reason",error)
            retryable=(not isinstance(reason,ssl.SSLCertVerificationError) and
                       (isinstance(reason,(ssl.SSLEOFError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected)) or
                        getattr(reason,"errno",None) in (54,104,10054)))
            retry=retryable and attempt<4
            DOWNLOAD_EVENTS.append({"wheel":filename,"connectionAttempt":attempt,"category":type(reason).__name__,"retrySameOfficialRange":retry})
            print("Locked official wheel transport",filename,type(reason).__name__,"attempt",attempt,"retry",retry,flush=True)
            if not retry:raise
            time.sleep(2**(attempt-1))


def verified_wheel(item, cache):
    parsed=urlsplit(item["url"])
    filename=PurePosixPath(parsed.path).name
    if (parsed.scheme!="https" or parsed.netloc!="files.pythonhosted.org" or parsed.query or
            parsed.fragment or not parsed.path.startswith("/packages/") or not filename.endswith(".whl") or
            not item["hash"].startswith("sha256:") or len(item["hash"])!=71 or
            not isinstance(item["size"],int) or item["size"]<=0):
        raise ValueError("Unexpected locked wheel source/identity")
    p=cache/filename;partial=p.with_suffix(".whl.partial")
    if p.exists():
        if p.stat().st_size!=item["size"] or file_sha(p)!=item["hash"]:raise ValueError("Cached wheel differs from lock")
        DOWNLOAD_EVENTS.append({"wheel":filename,"verifiedReuse":item["size"],"sha256":item["hash"]})
        return p
    done=partial.stat().st_size if partial.exists() else 0
    if done<0 or done>item["size"]:raise ValueError("Invalid partial wheel")
    opener=urllib.request.build_opener(NoRedirect())
    short_reads=0
    while done<item["size"]:
        start=done
        end=min(done+4*1024*1024,item["size"])-1
        headers={"Accept-Encoding":"identity"}
        full=done==0 and end+1==item["size"]
        if not full:headers["Range"]=f"bytes={done}-{end}"
        req=urllib.request.Request(item["url"],headers=headers)
        with open_locked_wheel_range(opener,req,filename) as response:
            if full and response.status!=200:raise ValueError("Expected complete official wheel response")
            if not full and (response.status!=206 or response.headers.get("Content-Range")!=f"bytes {done}-{end}/{item['size']}"):
                raise ValueError("Official server did not honor the exact wheel range")
            with partial.open("ab") as stream:
                while True:
                    short=False
                    try:block=response.read(256*1024)
                    except http.client.IncompleteRead as error:block=error.partial;short=True
                    if not block:break
                    done+=len(block)
                    if done>end+1:raise ValueError("Wheel response exceeded locked length")
                    stream.write(block)
                    if short:break
        DOWNLOAD_EVENTS.append({"wheel":filename,"rangeStart":start,"rangeReceivedEnd":done-1,"expectedEnd":end})
        if done!=end+1:
            short_reads+=1
            if done==start or short_reads>8:raise ValueError("Wheel response was incomplete without further safe progress")
            print("Resuming verified-source wheel partial",filename,done,flush=True)
    if done!=item["size"] or file_sha(partial)!=item["hash"]:raise ValueError("Wheel checksum differs from exact lock")
    partial.rename(p)
    return p

def unpack_tool(wheel, root):
    with zipfile.ZipFile(wheel) as archive:
        for row in archive.infolist():
            path=PurePosixPath(row.filename)
            if not path.parts or path.is_absolute() or ".." in path.parts or "\\" in row.filename or (row.external_attr>>16)&0o170000==0o120000:
                raise ValueError("Unsafe tool wheel member")
        archive.extractall(root)

def normalize(value):
    import re
    return re.sub(r"[-_.]+","-",value).lower()

def load_lock(path, pyproject):
    lock=tomllib.loads(path.read_text(encoding="utf8"));project=tomllib.loads(pyproject.read_text(encoding="utf8"))
    if set(lock)!={"version","revision","requires-python","package"} or lock["version"]!=1 or lock["revision"]!=3 or lock["requires-python"]!="==3.13.*":
        raise ValueError("Unsupported uv lock schema or Python requirement")
    packages={}
    for row in lock["package"]:
        name=normalize(row["name"])
        if name in packages or not isinstance(row["version"],str) or not row["version"]:
            raise ValueError("Unsupported multiple-version or invalid package lock")
        packages[name]=row
    virtual=[p for p in packages.values() if p["source"]=={"virtual":"."}]
    if len(virtual)!=1:raise ValueError("Expected a single virtual project")
    root=virtual[0]
    if root["name"]!=project["project"]["name"] or root["version"]!=project["project"]["version"] or set(root.get("dev-dependencies",{}))!={"dev"}:
        raise ValueError("Locked root differs from project")
    if set(project.get("dependency-groups",{}))!={"dev"} or project["project"].get("optional-dependencies"):
        raise ValueError("Unsupported dependency groups/extras")
    for name,row in packages.items():
        if row is root:continue
        if row["source"]!={"registry":"https://pypi.org/simple"} or not row.get("wheels") or set(row)-{"name","version","source","dependencies","sdist","wheels"}:
            raise ValueError("Unsupported source/variant in this locked installer")
    return packages,root,project

def bootstrap(packages,work,cache):
    packaging=packages["packaging"]
    if packaging["version"]!="26.3" or packaging.get("dependencies") or len(packaging["wheels"])!=1:
        raise ValueError("Pinned build packaging tool changed; review before accepting")
    tools=work/"tool-root";tools.mkdir()
    rows=[]
    for name,version,item in (("installer",INSTALLER["version"],INSTALLER),
                              ("packaging",packaging["version"],packaging["wheels"][0])):
        wheel=verified_wheel(item,cache);unpack_tool(wheel,tools)
        rows.append({"name":name,"version":version,"filename":wheel.name,"sha256":item["hash"],"size":item["size"],"url":item["url"]})
    sys.path.insert(0,str(tools))
    import packaging as module
    import installer as install_module
    if not Path(module.__file__).resolve().is_relative_to(tools) or not Path(install_module.__file__).resolve().is_relative_to(tools):
        raise ValueError("Verified wheel tools not selected")
    distributions={normalize(x.metadata["Name"]):x for x in importlib.metadata.distributions(path=[str(tools)])}
    actual={n:d.version for n,d in distributions.items()}
    if actual!={r["name"]:r["version"] for r in rows}:raise ValueError("Actual tool inventory differs")
    for row in rows:
        dist=distributions[row["name"]]
        row["license"]=dist.metadata.get("License-Expression") or dist.metadata.get("License")
        notices=[]
        for item in dist.files or []:
            path=tools/item
            if ("license" in str(item).lower() or "notice" in str(item).lower() or "copying" in str(item).lower()) and path.is_file():
                if not path.resolve().is_relative_to(tools):raise ValueError("Tool notice outside actual wheel")
                notices.append({"path":Path(item).as_posix(),"sha256":file_sha(path)})
        if not row["license"] or not notices:raise ValueError("Actual installer tool license evidence incomplete")
        row["notices"]=notices
    return tools,rows

def verify_root(root,project,packages):
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    if not SpecifierSet(project["project"]["requires-python"]).contains(".".join(map(str,sys.version_info[:3]))):
        raise ValueError("Interpreter incompatible with project")
    def exact(entries,metadata):
        declared={}
        for item in entries:
            r=Requirement(item)
            if r.extras or r.marker or r.url:raise ValueError("Unsupported project requirement")
            declared[normalize(r.name)]=r.specifier
        expected={normalize(row["name"]):SpecifierSet(row["specifier"]) for row in metadata}
        if expected!=declared:raise ValueError("Project requirement differs from frozen uv lock metadata")
        if any(not spec.contains(packages[n]["version"],prereleases=True) for n,spec in declared.items()):
            raise ValueError("Locked package version does not satisfy root")
    exact(project["project"]["dependencies"],root["metadata"]["requires-dist"])
    exact(project["dependency-groups"]["dev"],root["metadata"]["requires-dev"]["dev"])

def edges(row,environment,group=None):
    from packaging.markers import Marker
    values=list(row.get("dependencies",[]))
    if group=="dev":values.extend(row["dev-dependencies"]["dev"])
    selected=set()
    for dep in values:
        if set(dep)-{"name","marker"}:raise ValueError("Unsupported lock dependency edge")
        if "marker" in dep and not Marker(dep["marker"]).evaluate(environment=environment):continue
        selected.add(normalize(dep["name"]))
    return selected

def selected_packages(packages,root,environment,group):
    selected=set()
    def visit(name):
        if name in selected:return
        if name not in packages or packages[name] is root:raise ValueError("Unbound dependency edge")
        selected.add(name)
        for child in edges(packages[name],environment):visit(child)
    for name in edges(root,environment,group):visit(name)
    return sorted(selected)

def select_wheel(row):
    from packaging.tags import sys_tags
    from packaging.utils import parse_wheel_filename
    ranked={tag:i for i,tag in enumerate(sys_tags())}
    candidates=[]
    for item in row["wheels"]:
        name,version,build,tags=parse_wheel_filename(PurePosixPath(urlsplit(item["url"]).path).name)
        if normalize(name)!=normalize(row["name"]) or str(version)!=row["version"]:
            raise ValueError("Wheel filename differs from locked package")
        match=[ranked[tag] for tag in tags if tag in ranked]
        if match:candidates.append((min(match),item))
    if not candidates:raise ValueError("No exact compatible locked wheel for "+row["name"])
    candidates.sort(key=lambda x:x[0])
    if len(candidates)>1 and candidates[0][0]==candidates[1][0]:raise ValueError("Ambiguous compatible locked wheel")
    return candidates[0][1]

def verify_metadata(wheel,row,packages,environment):
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    with zipfile.ZipFile(wheel) as archive:
        names=[k for k in archive.namelist() if k.endswith(".dist-info/METADATA")]
        if len(names)!=1:raise ValueError("Wheel must have one metadata identity")
        m=email.message_from_bytes(archive.read(names[0]))
    if normalize(m["Name"])!=normalize(row["name"]) or m["Version"]!=row["version"]:
        raise ValueError("Wheel metadata differs from lock")
    if m.get("Requires-Python") and not SpecifierSet(m["Requires-Python"]).contains(environment["python_full_version"]):
        raise ValueError("Wheel Python metadata is incompatible")
    required=set()
    for declaration in m.get_all("Requires-Dist",[]):
        r=Requirement(declaration)
        if r.marker and not r.marker.evaluate(environment={**environment,"extra":""}):continue
        n=normalize(r.name)
        if r.extras or r.url or n not in packages or not r.specifier.contains(packages[n]["version"],prereleases=True):
            raise ValueError("Unsupported/incompatible actual wheel dependency")
        required.add(n)
    if required!=edges(row,environment):
        raise ValueError("Actual wheel dependency edges differ from uv lock: "+row["name"])

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--group",choices=("runtime","dev"),required=True)
    p.add_argument("--venv",type=Path,required=True)
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--inventory",type=Path,required=True)
    p.add_argument("--resume-cache",type=Path,help="Only an existing scoped project-local private wheel cache")
    p.add_argument("--require-jiter-maintenance",action="store_true",help="Require the exact local maintained CP313 musl Jiter wheel for the formal runtime")
    p.add_argument("--jiter-legal-path",type=Path,help="Exact public maintained Jiter source and notice directory")
    p.add_argument("--pydantic-legal-path",type=Path,help="Exact public Pydantic source and notice files")
    args=p.parse_args()
    # Every destination is an explicit new directory/file; no global Python,
    # user site-packages, or existing project environment is modified.
    if sys.version_info[:2]!=(3,13):raise ValueError("Require actual Python 3.13")
    work=args.work.resolve();target=args.venv.resolve();inventory=args.inventory.resolve()
    if work.exists() or target.exists() or inventory.exists() or work==target or work.is_relative_to(target) or target.is_relative_to(work):
        raise ValueError("Use separate new private installation paths")
    work.mkdir(parents=True,exist_ok=False)
    if args.resume_cache:
        cache=args.resume_cache.resolve()
        if not cache.is_relative_to((Path.cwd().parent/".local").resolve()) or not cache.is_dir():
            raise ValueError("Only own project-local scoped cache may be resumed")
    else:
        cache=work/"wheels";cache.mkdir()
    lock_path=Path("uv.lock");project_path=Path("pyproject.toml")
    if file_sha(lock_path)!=REVIEWED_LOCK_SHA256:raise ValueError("Dependency lock changed; review exact selected wheel graph on all supported platforms")
    packages,root,project=load_lock(lock_path,project_path)
    tools,tool_rows=bootstrap(packages,work,cache)
    verify_root(root,project,packages)
    from packaging.markers import default_environment
    environment=default_environment()
    names=selected_packages(packages,root,environment,args.group)
    from packaging.tags import sys_tags
    maintain=jiter.use_for_tags(args.group,args.require_jiter_maintenance,sys_tags())
    effective=dict(packages)
    local_wheel=None
    pydantic_wheel=None
    if maintain:
        if "jiter" not in names:raise ValueError("Missing locked Jiter in maintained runtime")
        jiter.origin(packages["jiter"])
        local_wheel=jiter.verified_local_wheel(legal_directory=args.jiter_legal_path)
        effective["jiter"]={**packages["jiter"],"version":jiter.MAINTAINED_VERSION}
        if "pydantic-core" not in names:raise ValueError("Missing locked Pydantic core in maintained runtime")
        pydantic_native.origin(packages["pydantic-core"])
        pydantic_wheel=pydantic_native.verified_local_wheel(legal_directory=args.pydantic_legal_path)
        effective["pydantic-core"]={**packages["pydantic-core"],"version":pydantic_native.MAINTAINED_VERSION}
        verify_root(root,project,effective)
    wheels=[];selected=[]
    for n in names:
        row=effective[n]
        if maintain and n=="jiter":
            wheel=local_wheel
            entry=jiter.selected_record()
            if entry["lockedDependencies"]!=sorted(edges(row,environment)):
                raise ValueError("Maintained Jiter Python dependency edges differ")
        elif maintain and n=="pydantic-core":
            wheel=pydantic_wheel
            entry=pydantic_native.selected_record()
            if entry["lockedDependencies"]!=sorted(edges(row,environment)):raise ValueError("Maintained Pydantic Python dependency edges differ")
        else:
            item=select_wheel(row);wheel=verified_wheel(item,cache)
            entry={"name":n,"version":row["version"],"filename":wheel.name,"url":item["url"],
                   "sha256":item["hash"],"size":item["size"],"lockedDependencies":sorted(edges(row,environment))}
        verify_metadata(wheel,row,effective,environment)
        wheels.append(wheel)
        selected.append(entry)
    venv.EnvBuilder(with_pip=False,clear=False,symlinks=os.name!="nt").create(target)
    py=target/("Scripts/python.exe" if os.name=="nt" else "bin/python")
    env=os.environ.copy();env["PYTHONPATH"]=str(tools);env["PYTHONNOUSERSITE"]="1"
    subprocess.run([str(py),"-B","-m","installer","--validate-record","all","--no-compile-bytecode",*[str(x) for x in wheels]],cwd=work,env=env,check=True)
    env.pop("PYTHONPATH",None)
    if maintain:
        smoke="import importlib.metadata as m, pydantic, pydantic_core; from pydantic import BaseModel; M=type('Proof',(BaseModel,),{'__annotations__':{'value':int}}); assert m.version('pydantic-core')=='2.50.5+jy10.1' and pydantic.__version__=='2.14.4'; assert M.model_validate({'value':'17'}).model_dump()=={'value':17}"
        subprocess.run([str(py),"-I","-B","-c",smoke],env=env,cwd=work,check=True)
    code="import importlib.metadata as m,json; print(json.dumps([{'name':x.metadata['Name'],'version':x.version,'license':x.metadata.get('License-Expression') or x.metadata.get('License')} for x in m.distributions()]))"
    actual=json.loads(subprocess.check_output([str(py),"-I","-B","-c",code],env=env,cwd=work))
    if len(actual)!=len(selected) or {(normalize(x["name"]),x["version"]) for x in actual}!={(x["name"],x["version"]) for x in selected}:
        raise ValueError("Actually installed package identities differ from the selected locked graph")
    inventory.write_text(json.dumps(actual,indent=2)+"\n",encoding="utf8")
    report={"group":args.group,"lockSha256":file_sha(lock_path),"projectSha256":file_sha(project_path),"environment":environment,
            "toolchain":tool_rows,"actualSelectedWheels":selected,"actualInventorySha256":file_sha(inventory),"downloadEvents":DOWNLOAD_EVENTS}
    if environment["sys_platform"]=="linux":
        from native_wheel_evidence import collect as collect_native
        site=json.loads(subprocess.check_output([str(py),"-I","-B","-c",
            "import sysconfig,json; print(json.dumps(sysconfig.get_paths()))"],env=env,cwd=work))
        if site["platlib"]!=site["purelib"]:raise ValueError("Unsupported distinct installed wheel site roots")
        report["nativeWheelEvidence"]=collect_native(wheels,selected,target,Path(site["platlib"]))
    (work/"installer-inputs.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    print("Actual installed locked packages",len(actual),"official tools",len(tool_rows),flush=True)

if __name__=="__main__":main()
