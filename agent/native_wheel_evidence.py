"""Exact Linux wheel native-member and publisher SBOM evidence.

Publisher Cargo declarations are not an independently measured link map.
Collect only actual selected wheels and their installed bytes.
"""
import base64
import csv
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
from urllib.parse import unquote
import zipfile

import jiter_maintenance as jiter
import pydantic_maintenance as pydantic_native

ROOTS={"jiter":"jiter-python","pydantic-core":"pydantic-core"}
EXTENSIONS={"jiter":"jiter/jiter","pydantic-core":"pydantic_core/_pydantic_core"}


def maintenance_provider(name):
    return {"jiter":jiter,"pydantic-core":pydantic_native}.get(name)


def selected_maintenance(row):
    provider=maintenance_provider(row.get("name"))
    if provider:return provider if provider.is_selected(row) else None
    if "maintenanceDerivation" in row:raise ValueError("Unexpected maintained distribution")
    return None


def native_maintenance(entry):
    provider=maintenance_provider(entry.get("name"))
    if provider:return provider if provider.is_native_entry(entry) else None
    if "maintenanceDerivation" in entry:raise ValueError("Unexpected maintained native distribution")
    return None


def native_member_role(package,member,maintained=False):
    expected=EXTENSIONS.get(package)
    if expected and member in (expected+".cpython-313-x86_64-linux-gnu.so",expected+".cpython-313-x86_64-linux-musl.so"):
        return "maintained-extension" if maintained else "publisher-extension"
    if maintained and (provider:=maintenance_provider(package)) and member==provider.BUNDLED_LIBGCC:
        return "maintained-bundled-libgcc-source-bound"
    return "bundled-native-source-unbound"
MAX_MEMBER=64*1024*1024
MAX_DOCUMENT=4*1024*1024
NATIVE_SUFFIX=re.compile(r"\.so(?:\.[0-9]+)*$")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(value):
    if not isinstance(value,str) or not value or "\\" in value or value.startswith("/") or ":" in value:
        raise ValueError("Unsafe wheel evidence path")
    p=PurePosixPath(value)
    if any(part in ("",".","..") for part in value.split("/")) or p.as_posix()!=value:
        raise ValueError("Noncanonical wheel evidence path")
    return p


def record_rows(raw):
    if len(raw)>MAX_DOCUMENT:raise ValueError("Oversized wheel RECORD")
    rows={}
    for row in csv.reader(io.StringIO(raw.decode("utf-8"))):
        if len(row)!=3 or row[0] in rows:raise ValueError("Invalid or duplicate wheel RECORD entry")
        rows[row[0]]=row[1:]
    return rows


def check_record(rows,name,raw):
    expected=["sha256="+base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="),str(len(raw))]
    if rows.get(name)!=expected:raise ValueError("Wheel native/SBOM bytes do not match RECORD: "+name)


def cargo_declarations(raw,package,version,maintained=False):
    if len(raw)>MAX_DOCUMENT:raise ValueError("Oversized publisher SBOM")
    if maintained:
        provider=maintenance_provider(package)
        if provider is None or (version,sha(raw))!=(provider.MAINTAINED_VERSION,provider.SBOM_SHA):
            raise ValueError("Maintained Cargo SBOM identity differs")
        version=provider.UPSTREAM_VERSION
    d=json.loads(raw)
    if d.get("bomFormat")!="CycloneDX" or d.get("specVersion")!="1.5":
        raise ValueError("Unsupported publisher native SBOM schema")
    root=d.get("metadata",{}).get("component",{})
    if (root.get("name"),root.get("version"))!=(ROOTS.get(package),version):
        raise ValueError("Publisher native SBOM root differs from the selected wheel")
    if root.get("purl","").split("?",1)[0].split("#",1)[0]!="pkg:cargo/"+root["name"]+"@"+version:
        raise ValueError("Unexpected publisher native root PURL")
    components=d.get("components")
    if not isinstance(components,list) or not components:raise ValueError("Missing publisher Cargo declarations")
    result={}
    for item in components:
        purl=item.get("purl","")
        stem=purl.split("?",1)[0].split("#",1)[0]
        if not stem.startswith("pkg:cargo/") or "@" not in stem:
            raise ValueError("Unsupported native publisher ecosystem")
        n,v=map(unquote,stem.removeprefix("pkg:cargo/").rsplit("@",1))
        scope=item.get("scope")
        if (n,v)!=(item.get("name"),item.get("version")) or not n or not v or scope not in ("required","optional","excluded"):
            raise ValueError("Unbound publisher Cargo declaration")
        if (n,v) in result:raise ValueError("Duplicate publisher Cargo coordinate")
        result[n,v]={"name":n,"version":v,"scope":scope,"purl":purl}
    if maintained:
        if package=="jiter" and (len(result)!=34 or not set(result)<=jiter.cargo_coordinates(include_workspace=True)):raise ValueError("Maintained Jiter SBOM is not bound to the actual Cargo lock")
        if package=="pydantic-core" and (len(result)!=87 or not set(result)<=pydantic_native.cargo_coordinates() or not {("serde_json","1.0.157"),("url","2.5.9")}<=set(result)):raise ValueError("Maintained Pydantic SBOM is not bound to its exact verified Cargo source lock")
    return [result[k] for k in sorted(result)]


def read_bounded(path,limit):
    if not path.is_file() or path.is_symlink() or path.stat().st_size>limit:
        raise ValueError("Invalid native evidence file")
    return path.read_bytes()


def in_site(site,name):
    path=site
    for part in safe_name(name).parts:
        path=path/part
        if path.is_symlink():raise ValueError("Linked native evidence path")
    if not path.is_file() or not path.resolve().is_relative_to(site.resolve()):
        raise ValueError("Missing installed native evidence file")
    return path


def file_row(name,raw):
    return {"member":name,"bytes":len(raw),"sha256":sha(raw)}


def inspect_wheel(wheel,selected,site):
    maintained=selected_maintenance(selected)
    if wheel.name!=selected["filename"] or wheel.stat().st_size!=selected["size"]:
        raise ValueError("Native evidence wheel identity differs")
    with wheel.open("rb") as stream:
        if "sha256:"+hashlib.file_digest(stream,"sha256").hexdigest()!=selected["sha256"]:
            raise ValueError("Native evidence wheel archive digest differs")
    entry={"name":selected["name"],"version":selected["version"],"filename":selected["filename"],
           "wheelSha256":selected["sha256"],"wheelBytes":selected["size"],"nativeMembers":[],"publisherDocuments":[]}
    if maintained:
        entry["maintenanceDerivation"]=maintained.derivation()
    with zipfile.ZipFile(wheel) as archive:
        info={i.filename:i for i in archive.infolist()}
        if len(info)!=len(archive.infolist()):raise ValueError("Duplicate locked wheel member")
        native=[]
        for name,item in info.items():
            if item.is_dir():continue
            safe_name(name)
            if (item.external_attr>>16)&0o170000==0o120000:raise ValueError("Linked locked wheel member")
            with archive.open(item) as stream:magic=stream.read(4)
            if magic==b"\x7fELF":native.append(name)
            elif NATIVE_SUFFIX.search(name) or name.lower().endswith((".pyd",".dll",".dylib")):
                raise ValueError("Non-ELF native member in locked Linux wheel")
        pure=selected["filename"].endswith("-any.whl")
        if not native:
            if not pure or selected["name"] in ROOTS:raise ValueError("Missing expected native wheel members")
            if any("/sboms/" in n for n in info):raise ValueError("Unexpected publisher native evidence without native members")
            return entry
        if pure or selected["name"] not in ROOTS:raise ValueError("Unexpected native wheel scope")
        records=[n for n in info if n.endswith(".dist-info/RECORD")]
        if len(records)!=1:raise ValueError("Missing unique publisher wheel RECORD")
        record=records[0];prefix=record.removesuffix("RECORD")
        if info[record].file_size>MAX_DOCUMENT:raise ValueError("Oversized publisher RECORD")
        publisher_raw=archive.read(record)
        installed_raw=read_bounded(in_site(site,record),MAX_DOCUMENT)
        publisher_rows=record_rows(publisher_raw);installed_rows=record_rows(installed_raw)
        entry["publisherRecord"]={**file_row(record,publisher_raw),"originalBase64":base64.b64encode(publisher_raw).decode()}
        entry["installedRecord"]={**file_row(record,installed_raw),"originalBase64":base64.b64encode(installed_raw).decode()}
        docs=[n for n in info if n.startswith(prefix+"sboms/") and n.endswith((".cyclonedx.json",".cdx.json"))]
        sbom_members=[n for n,i in info.items() if n.startswith(prefix+"sboms/") and not i.is_dir()]
        if len(docs)!=1 or set(docs)!=set(sbom_members):raise ValueError("Missing unique supported publisher native SBOM")
        for name in sorted(native+docs):
            limit=MAX_DOCUMENT if name in docs else MAX_MEMBER
            if info[name].file_size>limit or ".data/" in name:raise ValueError("Unsupported native wheel relocation/size")
            original=archive.read(name);installed=read_bounded(in_site(site,name),limit)
            if original!=installed:raise ValueError("Installed native content differs from locked wheel")
            check_record(publisher_rows,name,original);check_record(installed_rows,name,installed)
            row=file_row(name,original)
            if name in docs:
                row["originalBase64"]=base64.b64encode(original).decode()
                row["cargoDeclarations"]=cargo_declarations(original,entry["name"],entry["version"],maintained)
                if maintained:row["documentRole"]="maintained-derivative-build-sbom"
                entry["publisherDocuments"].append(row)
            else:
                row["role"]=native_member_role(entry["name"],name,maintained)
                entry["nativeMembers"].append(row)
        if maintained:maintained.verify_native_members(entry["nativeMembers"])
        if sum(x["role"]==("maintained-extension" if maintained else "publisher-extension") for x in entry["nativeMembers"])!=1:
            raise ValueError("Expected exact one publisher extension in current native wheel")
    return entry


def exact_members(report):
    """Recompute raw evidence identity and record bindings; return exact payload paths and Cargo roles."""
    site=safe_name(report["siteRelative"]).as_posix()
    if site!="lib/python3.13/site-packages":raise ValueError("Unexpected native site-package layout")
    if report.get("schema")!="care-installed-native-wheel-evidence-v1":
        raise ValueError("Missing actual native installed wheel coverage")
    entries=report.get("wheels")
    if not isinstance(entries,list) or not entries:raise ValueError("Missing selected native coverage")
    paths={};native={};cargo=set();names=set()
    def raw(row,limit):
        data=base64.b64decode(row["originalBase64"],validate=True)
        if len(data)>limit or row["bytes"]!=len(data) or row["sha256"]!=sha(data):raise ValueError("Native evidence original bytes differ")
        return data
    for entry in entries:
        name=entry["name"]
        maintained=native_maintenance(entry)
        if name in names:raise ValueError("Duplicate selected wheel evidence")
        names.add(name)
        if not entry["nativeMembers"]:
            if entry["publisherDocuments"] or name in ROOTS or not entry["filename"].endswith("-any.whl"):
                raise ValueError("Native wheel coverage was omitted")
            continue
        if name not in ROOTS or len(entry["publisherDocuments"])!=1:
            raise ValueError("Unexpected native wheel declaration scope")
        pr=entry["publisherRecord"];ir=entry["installedRecord"]
        if pr["member"]!=ir["member"] or not pr["member"].endswith(".dist-info/RECORD"):raise ValueError("Native RECORD name differs")
        pfx=pr["member"].removesuffix("RECORD")
        p_rows=record_rows(raw(pr,MAX_DOCUMENT));i_rows=record_rows(raw(ir,MAX_DOCUMENT))
        record_path=site+"/"+safe_name(ir["member"]).as_posix()
        if record_path in paths:raise ValueError("Duplicate installed native RECORD path")
        paths[record_path]=ir["sha256"]
        for member in entry["nativeMembers"]+entry["publisherDocuments"]:
            fn=safe_name(member["member"]).as_posix()
            h=member["sha256"];n=member["bytes"]
            if not re.fullmatch(r"[0-9a-f]{64}",h) or type(n) is not int or n<=0 or n>MAX_MEMBER:
                raise ValueError("Unbound wheel native member digest")
            expected=["sha256="+base64.urlsafe_b64encode(bytes.fromhex(h)).decode().rstrip("="),str(n)]
            if p_rows.get(fn)!=expected or i_rows.get(fn)!=expected:raise ValueError("Recorded wheel member identity differs")
            path=site+"/"+fn
            if path in paths:raise ValueError("Duplicate installed native path")
            paths[path]=h
            if member in entry["publisherDocuments"]:
                if not fn.startswith(pfx+"sboms/"):raise ValueError("Unexpected publisher SBOM path")
                if maintained and member.get("documentRole")!="maintained-derivative-build-sbom":
                    raise ValueError("Missing maintained Jiter SBOM origin role")
                declarations=cargo_declarations(raw(member,MAX_DOCUMENT),name,entry["version"],maintained)
                if declarations!=member["cargoDeclarations"]:raise ValueError("Native declared coordinates differ from publisher bytes")
                cargo.update((x["name"],x["version"]) for x in declarations)
            else:
                if not NATIVE_SUFFIX.search(fn) or member.get("role")!=native_member_role(name,fn,maintained):raise ValueError("Unsupported selected Linux ELF member identity/role")
                native[path]=h
        if maintained:maintained.verify_native_members(entry["nativeMembers"])
        if sum(x["role"]==("maintained-extension" if maintained else "publisher-extension") for x in entry["nativeMembers"])!=1:
            raise ValueError("Missing selected publisher extension")
    if not set(ROOTS)<=names or not native or not cargo:
        raise ValueError("Incomplete expected native wheel coverage")
    return paths,native,sorted(cargo)


def actual_site_members(target,site):
    rows={}
    for p in site.rglob("*"):
        if p.is_symlink():raise ValueError("Unexpected linked installed site-package entry")
        if not p.is_file():continue
        with p.open("rb") as stream:magic=stream.read(4)
        rel=p.relative_to(target).as_posix()
        if magic==b"\x7fELF":
            with p.open("rb") as stream:rows[rel]=hashlib.file_digest(stream,"sha256").hexdigest()
        elif NATIVE_SUFFIX.search(rel) or p.name.lower().endswith((".pyd",".dll",".dylib")):
            raise ValueError("Unexpected non-ELF installed native member")
    return rows


def collect(wheels,selected,target,site):
    site=site.resolve();target=target.resolve()
    if not site.is_relative_to(target):raise ValueError("Installed native site outside exact virtual environment")
    report={"schema":"care-installed-native-wheel-evidence-v1","siteRelative":site.relative_to(target).as_posix(),
            "wheels":[inspect_wheel(w,row,site) for w,row in zip(wheels,selected,strict=True)]}
    _,native,_=exact_members(report)
    if actual_site_members(target,site)!=native:raise ValueError("Actual installed ELF inventory differs from selected wheels")
    return report


def verify_selected(report,selected,expected_abi):
    if expected_abi not in ("musl","glibc"):raise ValueError("Unexpected native ABI scope")
    entries=report["wheels"]
    expected=[(x["name"],x["version"],x["filename"],x["sha256"],x["size"]) for x in selected]
    actual=[(x["name"],x["version"],x["filename"],x["wheelSha256"],x["wheelBytes"]) for x in entries]
    if actual!=expected:raise ValueError("Native coverage does not match all selected wheels")
    for x,chosen in zip(entries,selected,strict=True):
        maintained=native_maintenance(x)
        if maintained!=selected_maintenance(chosen) or (maintained and expected_abi!="musl"):
            raise ValueError("Maintained Jiter selection and native ABI provenance differ")
        if x["nativeMembers"]:
            if (expected_abi=="musl" and "musllinux_" not in x["filename"] or expected_abi=="glibc" and "manylinux" not in x["filename"]):
                raise ValueError("Wrong selected native platform wheel")
            expected_suffix="-linux-musl.so" if expected_abi=="musl" else "-linux-gnu.so"
            if any(m["role"] in ("publisher-extension","maintained-extension") and not m["member"].endswith(expected_suffix) for m in x["nativeMembers"]):
                raise ValueError("Wrong actual publisher extension ABI")
    return exact_members(report)


def unbound_bundled_members(report):
    # Publisher Cargo SBOM does not prove the origin/version/license of any
    # extra shared library bundled by the wheel packaging repair process.
    return [{"package":entry["name"],"wheelSha256":entry["wheelSha256"],**member}
        for entry in report["wheels"] for member in entry["nativeMembers"]
        if member["role"]=="bundled-native-source-unbound"]


def verify_archives(report,selected,expected_abi,before,after):
    paths,native,coords=verify_selected(report,selected,expected_abi)
    site=report["siteRelative"]+"/"
    actual_sites=[]
    for inventory in (before,after):
        scope={path:item for path,item in inventory.items() if path.startswith(site)}
        actual_sites.append(scope)
        if any(len(item)!=4 or type(item[3]) is not bool for item in scope.values() if item[0]=="file"):
            raise ValueError("Missing actual exported regular-file ELF magic evidence")
        found={path:item[2] for path,item in scope.items() if item[0]=="file" and item[3]}
        if found!=native:raise ValueError("Actual built/final native ELF paths differ")
        if any(item[0] in ("symlink","hardlink") for item in scope.values()):
            raise ValueError("Unexpected linked final site-package payload")
        for path,h in paths.items():
            row=inventory.get(path)
            if not row or row[0]!="file" or row[2]!=h:raise ValueError("Actual built/final native evidence bytes differ")
    if actual_sites[0]!=actual_sites[1]:raise ValueError("Final site-package payload differs from exact build")
    return {"matchedNativeELFs":len(native),"matchedNativeEvidenceFiles":len(paths),"publisherCargoCoordinates":len(coords)}


def verify_host(report,selected,expected_abi,target):
    target=target.resolve();site=target.joinpath(*safe_name(report["siteRelative"]).parts)
    paths,native,coords=verify_selected(report,selected,expected_abi)
    if actual_site_members(target,site)!=native:raise ValueError("Current host native member inventory differs")
    for path,h in paths.items():
        p=in_site(target,path)
        with p.open("rb") as stream:
            if hashlib.file_digest(stream,"sha256").hexdigest()!=h:raise ValueError("Current host native evidence bytes differ")
    return {"matchedNativeELFs":len(native),"matchedNativeEvidenceFiles":len(paths),"publisherCargoCoordinates":len(coords)}
