"""Synthetic bytes only: test native evidence, never load an ELF."""
import base64
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import native_wheel_evidence as M


def row(path,data):
    return [path,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("="),str(len(data))]


def fixture(root,abi="musllinux_1_1_x86_64",bundled=False):
    site=root/"venv"/"lib"/"python3.13"/"site-packages"
    site.mkdir(parents=True)
    wheels=[];selected=[]
    for pkg,ver,sbom_root in [("jiter","0.19.0","jiter-python"),("pydantic-core","2.50.5","pydantic-core")]:
        normalized=pkg.replace("-","_")
        p=root/f"{normalized}-{ver}-cp313-cp313-{abi}.whl"
        di=normalized+"-"+ver+".dist-info/"
        stem="jiter" if pkg=="jiter" else "_pydantic_core"
        suffix="-linux-musl.so" if "musllinux" in abi else "-linux-gnu.so"
        elf=normalized+"/"+stem+".cpython-313-x86_64"+suffix;doc=di+"sboms/example.cyclonedx.json";rec=di+"RECORD"
        sbom={"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":sbom_root,"version":ver,"purl":f"pkg:cargo/{sbom_root}@{ver}?download_url=file://."}},
              "components":[{"name":"synthetic-"+pkg,"version":"1.2.3","scope":"required","purl":f"pkg:cargo/synthetic-{pkg}@1.2.3"}]}
        fields={elf:b"\x7fELF\x00synthetic-only-"+pkg.encode(),doc:json.dumps(sbom).encode()}
        if bundled and pkg=="jiter":fields["jiter.libs/libsynthetic.so.1"]=b"\x7fELFsynthetic-not-executable"
        stream=io.StringIO();writer=csv.writer(stream,lineterminator="\n")
        writer.writerows([row(fn,data) for fn,data in fields.items()]);writer.writerow([rec,"",""])
        fields[rec]=stream.getvalue().encode()
        with zipfile.ZipFile(p,"w") as archive:
            for fn,data in fields.items():
                archive.writestr(fn,data)
                dst=site/fn;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(data)
        wheels.append(p);selected.append({"name":pkg,"version":ver,"filename":p.name,
                  "size":p.stat().st_size,"sha256":"sha256:"+hashlib.sha256(p.read_bytes()).hexdigest()})
    return wheels,selected,root/"venv",site


def inventory(target):
    return {p.relative_to(target).as_posix():["file",0o644,hashlib.sha256(p.read_bytes()).hexdigest(),p.read_bytes().startswith(b"\x7fELF")]
             for p in target.rglob("*") if p.is_file()}


@pytest.mark.parametrize("abi,tag",[("musl","musllinux_1_1_x86_64"),("glibc","manylinux_2_17_x86_64")])
def test_actual_native_record_and_both_payloads(tmp_path,abi,tag):
    w,sel,target,site=fixture(tmp_path,tag);report=M.collect(w,sel,target,site)
    paths,native,coords=M.verify_selected(report,sel,abi)
    assert len(paths)==6 and len(native)==2 and len(coords)==2
    inv=inventory(target)
    assert M.verify_archives(report,sel,abi,inv,inv)==M.verify_host(report,sel,abi,target)=={
        "matchedNativeELFs":2,"matchedNativeEvidenceFiles":6,"publisherCargoCoordinates":2}
    with pytest.raises(ValueError,match="platform wheel"):M.verify_selected(report,sel,"glibc" if abi=="musl" else "musl")


def test_native_installed_bytes_and_record_fail_closed(tmp_path):
    w,sel,target,site=fixture(tmp_path)
    elf=site/"jiter/jiter.cpython-313-x86_64-linux-musl.so";old=elf.read_bytes();elf.write_bytes(old+b"changed")
    with pytest.raises(ValueError,match="Installed native content"):M.collect(w,sel,target,site)
    elf.write_bytes(old)
    rec=site/"jiter-0.19.0.dist-info/RECORD";old=rec.read_bytes()
    rec.write_bytes(old.replace(b"sha256=",b"sha384=",1))
    with pytest.raises(ValueError,match="RECORD"):M.collect(w,sel,target,site)


def test_native_extra_elf_and_final_omission_fail_closed(tmp_path):
    w,sel,target,site=fixture(tmp_path);report=M.collect(w,sel,target,site)
    extra=site/"unaccounted.so";extra.write_bytes(b"\x7fELFsynthetic")
    with pytest.raises(ValueError,match="ELF inventory"):M.collect(w,sel,target,site)
    extra.unlink()
    inv=inventory(target);final=copy.deepcopy(inv)
    final.pop("lib/python3.13/site-packages/jiter/jiter.cpython-313-x86_64-linux-musl.so")
    with pytest.raises(ValueError,match="native ELF paths"):M.verify_archives(report,sel,"musl",inv,final)
    final=copy.deepcopy(inv);final["lib/python3.13/site-packages/jiter-0.19.0.dist-info/RECORD"][2]="0"*64
    with pytest.raises(ValueError,match="evidence bytes"):M.verify_archives(report,sel,"musl",inv,final)
    final=copy.deepcopy(inv)
    final["lib/python3.13/site-packages/synthetic-helper"]=["file",0o644,hashlib.sha256(b"\x7fELFsynthetic").hexdigest(),True]
    with pytest.raises(ValueError,match="native ELF paths"):M.verify_archives(report,sel,"musl",inv,final)
    final=copy.deepcopy(inv);final["lib/python3.13/site-packages/unexpected-text"]=["file",0o644,"0"*64,False]
    with pytest.raises(ValueError,match="site-package payload"):M.verify_archives(report,sel,"musl",inv,final)
    final=copy.deepcopy(inv);final["lib/python3.13/site-packages/jiter/jiter.cpython-313-x86_64-linux-musl.so"].pop()
    with pytest.raises(ValueError,match="ELF magic evidence"):M.verify_archives(report,sel,"musl",inv,final)


def test_native_document_and_coordinate_drift_rejected(tmp_path):
    w,sel,target,site=fixture(tmp_path);report=M.collect(w,sel,target,site)
    changed=copy.deepcopy(report);doc=changed["wheels"][0]["publisherDocuments"][0]
    doc["cargoDeclarations"][0]["version"]="8.8.8"
    with pytest.raises(ValueError,match="declared coordinates"):M.verify_selected(changed,sel,"musl")
    changed=copy.deepcopy(report);changed["wheels"][0]["publisherDocuments"][0]["originalBase64"]=base64.b64encode(b"{}").decode()
    with pytest.raises(ValueError,match="original bytes"):M.verify_selected(changed,sel,"musl")
    changed=copy.deepcopy(report);changed["wheels"][0]["publisherDocuments"]=[]
    with pytest.raises(ValueError,match="declaration scope"):M.verify_selected(changed,sel,"musl")
    with pytest.raises(ValueError,match="all selected"):M.verify_selected(report,sel[:1],"musl")


def test_unbound_native_member_and_missing_record_rejected(tmp_path):
    w,sel,target,site=fixture(tmp_path);report=M.collect(w,sel,target,site)
    changed=copy.deepcopy(report);changed["wheels"][0]["nativeMembers"][0]["sha256"]="0"*64
    with pytest.raises(ValueError,match="member identity"):M.verify_selected(changed,sel,"musl")
    (site/"jiter-0.19.0.dist-info/RECORD").unlink()
    with pytest.raises(ValueError,match="Missing installed"):M.collect(w,sel,target,site)


def test_additional_native_library_remains_incomplete(tmp_path):
    w,sel,target,site=fixture(tmp_path,bundled=True)
    evidence=M.collect(w,sel,target,site)
    unbound=M.unbound_bundled_members(evidence)
    assert len(unbound)==1 and unbound[0]["member"]=="jiter.libs/libsynthetic.so.1"
    assert unbound[0]["role"]=="bundled-native-source-unbound"
    inv=inventory(target)
    assert M.verify_archives(evidence,sel,"musl",inv,inv)["matchedNativeELFs"]==3
    changed=copy.deepcopy(evidence)
    next(m for m in changed["wheels"][0]["nativeMembers"] if m["member"].startswith("jiter.libs/"))["role"]="publisher-extension"
    with pytest.raises(ValueError,match="publisher extension ABI|identity/role"):M.verify_selected(changed,sel,"musl")
