"""Pure regression for the narrow, provenance-preserving maintained Jiter graft."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import tomllib

import pytest
from packaging.tags import Tag
import jiter_maintenance as J
import pydantic_maintenance as P
import native_wheel_evidence as N


ROOT=Path(__file__).resolve().parents[1]
ORIGIN=next(x for x in tomllib.loads((ROOT/"uv.lock").read_text(encoding="utf8"))["package"] if x["name"]=="jiter")
MUSL=Tag("cp313","cp313","musllinux_1_2_x86_64")
GLIBC=Tag("cp313","cp313","manylinux_2_17_x86_64")


def test_exact_runtime_selection_and_other_platforms():
    J.origin(ORIGIN)
    assert J.use_for_tags("runtime",True,[MUSL])
    assert J.use_for_tags("runtime",False,[MUSL])
    assert not J.use_for_tags("dev",False,[GLIBC])
    assert not J.use_for_tags("runtime",False,[GLIBC])
    with pytest.raises(ValueError):J.use_for_tags("runtime",True,[GLIBC])
    with pytest.raises(ValueError):J.use_for_tags("dev",True,[MUSL])


def test_source_provenance_and_origin_drift():
    report=J.selected_record()
    assert J.is_selected(report) and report["version"]=="0.19.0+jy10.1" and "url" not in report
    assert report["maintenanceDerivation"]["upstreamLockedVersion"]=="0.19.0"
    assert report["maintenanceDerivation"]["sourceKind"]=="local-maintained-derivative"
    changed=copy.deepcopy(report);changed["url"]="not-an-official-publisher"
    with pytest.raises(ValueError):J.is_selected(changed)
    changed=copy.deepcopy(report);changed.pop("maintenanceDerivation")
    with pytest.raises(ValueError):J.is_selected(changed)
    changed=copy.deepcopy(ORIGIN);changed["sdist"]["hash"]="sha256:"+"0"*64
    with pytest.raises(ValueError):J.origin(changed)


def test_missing_or_wrong_local_input_no_fallback(tmp_path):
    directory=tmp_path/"jiter";directory.mkdir()
    with pytest.raises(ValueError,match="no upstream"):J.verified_local_wheel(directory)
    (directory/J.FILENAME).write_bytes(b"not-the-artifact")
    with pytest.raises(ValueError):J.verified_local_wheel(directory)


def test_current_lock_and_native_member_role():
    coords=J.cargo_coordinates()
    assert len(coords)==131 and ("rustix","1.1.6") in coords and ("rustix","1.1.4") not in coords
    rows=[{"member":name,"bytes":v[0],"sha256":v[1]} for name,v in J.NATIVE.items()]
    J.verify_native_members(rows)
    assert N.native_member_role("jiter",rows[0]["member"],True)=="maintained-extension"
    assert N.native_member_role("jiter",rows[0]["member"])=="publisher-extension"
    assert N.native_member_role("jiter",rows[1]["member"],True)=="maintained-bundled-libgcc-source-bound"
    assert N.native_member_role("jiter",rows[1]["member"],False)=="bundled-native-source-unbound"
    rows[0]["sha256"]="0"*64
    with pytest.raises(ValueError):J.verify_native_members(rows)


def test_distinct_cargo_root_and_derivative_sbom(monkeypatch):
    # Synthetic SBOM only; a real artifact must match the real fixed SBOM digest.
    coords=sorted(J.cargo_coordinates())[:33]+[("jiter","0.19.0")]
    d={"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{
        "name":"jiter-python","version":"0.19.0","purl":"pkg:cargo/jiter-python@0.19.0"}},
        "components":[{"name":n,"version":v,"scope":"required","purl":f"pkg:cargo/{n}@{v}"} for n,v in coords]}
    raw=json.dumps(d).encode()
    with pytest.raises(ValueError):N.cargo_declarations(raw,"jiter",J.MAINTAINED_VERSION,True)
    monkeypatch.setattr(J,"SBOM_SHA",hashlib.sha256(raw).hexdigest())
    assert len(N.cargo_declarations(raw,"jiter",J.MAINTAINED_VERSION,True))==34
    with pytest.raises(ValueError):N.cargo_declarations(raw,"jiter",J.MAINTAINED_VERSION,False)
    d["metadata"]["component"]["version"]="0.19.0+jy10.1"
    wrong=json.dumps(d).encode();monkeypatch.setattr(J,"SBOM_SHA",hashlib.sha256(wrong).hexdigest())
    with pytest.raises(ValueError):N.cargo_declarations(wrong,"jiter",J.MAINTAINED_VERSION,True)
    d["metadata"]["component"]["version"]="0.19.0"
    d["components"][-1]={"name":"unknown-local-crate","version":"0.19.0","scope":"required","purl":"pkg:cargo/unknown-local-crate@0.19.0"}
    bad=json.dumps(d).encode();monkeypatch.setattr(J,"SBOM_SHA",hashlib.sha256(bad).hexdigest())
    with pytest.raises(ValueError,match="actual Cargo lock"):
        N.cargo_declarations(bad,"jiter",J.MAINTAINED_VERSION,True)


def test_formal_runtime_binder_does_not_treat_derivative_as_official(monkeypatch,tmp_path):
    # Exercise the checked installer receipt path without invoking Docker,
    # scanner, or the large build. Native checking is tested separately.
    script=ROOT.parent/"deploy/preprod/build_inputs.py"
    tree=ast.parse(script.read_bytes())
    fun=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="checked_python_installer")
    ns={"Path":Path,"json":json,"tomllib":tomllib,"jiter":J,"pydantic_native":P,
        "digest":lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),
        "python_name":lambda n:n,
        "python_packages":lambda rows:[(x["name"],x["version"]) for x in rows],
        "verify_native_selected":lambda *args:({}, {}, []),
        "unbound_bundled_members":lambda x:[]}
    exec(compile(ast.Module(body=[fun],type_ignores=[]),str(script),"exec"),ns)
    monkeypatch.chdir(ROOT.parent)
    origin=next(x for x in tomllib.loads((ROOT/"uv.lock").read_text(encoding="utf8"))["package"] if x["name"]=="pydantic-core")
    pydantic_official=next(w for w in origin["wheels"] if w["hash"]=="sha256:cbfde3ad127786f1dea1a6cd89a5eb824a16203f24743ad2b4e07506f43bc844")
    def case(group,selected):
        second=P.selected_record() if group=="runtime" else {"name":"pydantic-core","version":"2.50.5","url":pydantic_official["url"],"size":pydantic_official["size"],"sha256":pydantic_official["hash"]}
        inv=tmp_path/"inventory.json";inv.write_text(json.dumps([{"name":x["name"],"version":x["version"]} for x in (selected,second)]))
        report=tmp_path/"report.json";report.write_text(json.dumps({
            "group":group,"lockSha256":"sha256:"+ns["digest"](ROOT/"uv.lock"),
            "projectSha256":"sha256:"+ns["digest"](ROOT/"pyproject.toml"),
            "actualInventorySha256":"sha256:"+ns["digest"](inv),"environment":{"sys_platform":"linux"},
            "actualSelectedWheels":[selected,second],"toolchain":[{"name":"installer","version":"1.1.0"},{"name":"packaging","version":"26.3"}],
            "nativeWheelEvidence":{"wheels":[]}}))
        return ns["checked_python_installer"](report,inv,group)
    derivative=J.selected_record()
    assert case("runtime",derivative)[0]==[("jiter",J.MAINTAINED_VERSION),("pydantic-core",P.MAINTAINED_VERSION)]
    old=next(w for w in ORIGIN["wheels"] if w["hash"]==J.UPSTREAM_MUSL_WHEEL["hash"])
    official={"name":"jiter","version":"0.19.0","url":old["url"],"size":old["size"],"sha256":old["hash"]}
    with pytest.raises(ValueError,match="exactly the maintained"):case("runtime",official)
    with pytest.raises(ValueError,match="CI glibc"):case("dev",derivative)
    assert case("dev",official)[0]==[("jiter","0.19.0"),("pydantic-core","2.50.5")]


def test_exact_source_notice_payload_and_libgcc_attribution():
    payload=J.verified_legal_payload()
    assert len(payload)==75
    assert payload["SOURCE-INDEX.json"]==J.SOURCE_INDEX_SHA.removeprefix("sha256:")
    assert "notices/libgcc/COPYING.RUNTIME" in payload
    assert J.derivation()["originalLibgccELFSHA256"].startswith("5ea51dd8")
    assert J.derivation()["libgccCorrespondingPublicSourceSHA256"]==J.GCC_CORRESPONDING_SOURCE_SHA


def test_changed_notice_fail_closed(tmp_path):
    import shutil
    target=tmp_path/"source";shutil.copytree(J.DIRECTORY,target)
    (target/"notices/libgcc/COPYING.RUNTIME").write_bytes(b"changed")
    with pytest.raises(ValueError):J.verified_legal_payload(target)


def test_actual_maintained_wheel_sbom_registry_and_workspace():
    import zipfile
    path=ROOT/"maintenance/jiter"/J.FILENAME
    with path.open("rb") as f:
        assert "sha256:"+hashlib.file_digest(f,"sha256").hexdigest()==J.WHEEL_SHA
        f.seek(0)
        with zipfile.ZipFile(f) as archive:
            raw=archive.read("jiter-0.19.0+jy10.1.dist-info/sboms/jiter-python.cyclonedx.json")
    coords=N.cargo_declarations(raw,"jiter",J.MAINTAINED_VERSION,True)
    declared={(x["name"],x["version"]) for x in coords}
    assert len(declared)==34 and declared-J.cargo_coordinates()=={("jiter","0.19.0")}
    assert J.cargo_coordinates(include_workspace=True)-J.cargo_coordinates()=={("jiter","0.19.0"),("jiter-python","0.19.0")}
