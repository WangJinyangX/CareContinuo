"""Regression for the restricted, exact wheel build installer."""
import copy
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import zipfile

import pytest
from packaging.markers import default_environment

HERE=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("care_lock_installer",HERE/"install-locked.py")
M=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(M)

def source():
    return M.load_lock(HERE/"uv.lock",HERE/"pyproject.toml")

def test_current_lock_graph_and_root_equivalence():
    packages,root,project=source()
    M.verify_root(root,project,packages)
    linux={**default_environment(),"sys_platform":"linux","os_name":"posix","platform_machine":"x86_64"}
    windows={**default_environment(),"sys_platform":"win32","os_name":"nt","platform_machine":"AMD64"}
    assert len(M.selected_packages(packages,root,linux,"runtime"))==22
    assert len(M.selected_packages(packages,root,linux,"dev"))==27
    assert len(M.selected_packages(packages,root,windows,"dev"))==28
    assert "colorama" not in M.selected_packages(packages,root,linux,"dev")
    assert "colorama" in M.selected_packages(packages,root,windows,"dev")

def test_unknown_lock_revision_rejected(tmp_path):
    lock=tmp_path/"uv.lock";lock.write_text((HERE/"uv.lock").read_text(encoding="utf8").replace("revision = 3","revision = 4",1),encoding="utf8")
    with pytest.raises(ValueError):M.load_lock(lock,HERE/"pyproject.toml")

def test_project_specifier_drift_rejected():
    packages,root,project=source();project=copy.deepcopy(project)
    project["project"]["dependencies"][0]="fastapi>=0.110,<1"
    with pytest.raises(ValueError):M.verify_root(root,project,packages)

def test_unbound_or_unsupported_marker_edge_rejected():
    packages,root,_=source();root=copy.deepcopy(root)
    root["dependencies"].append({"name":"never-locked"})
    with pytest.raises(ValueError):M.selected_packages(packages,root,default_environment(),"runtime")
    root["dependencies"][-1]={"name":"fastapi","extra":["other"]}
    with pytest.raises(ValueError):M.selected_packages(packages,root,default_environment(),"runtime")

def test_no_compatible_wheel_or_corrupt_cache(tmp_path):
    packages,_,_=source();p=copy.deepcopy(packages["pydantic-core"])
    p["wheels"]=[]
    with pytest.raises(ValueError):M.select_wheel(p)
    corrupt=tmp_path/"fake-1.0-py3-none-any.whl";corrupt.write_bytes(b"bad")
    item={"url":"https://files.pythonhosted.org/packages/fake-1.0-py3-none-any.whl",
          "hash":"sha256:"+"0"*64,"size":3}
    with pytest.raises(ValueError):M.verified_wheel(item,tmp_path)

def test_actual_wheel_metadata_missing_dependency_is_rejected(tmp_path):
    packages,_,_=source();row=packages["fastapi"]
    f=tmp_path/"fake.whl"
    with zipfile.ZipFile(f,"w") as z:z.writestr("fastapi.dist-info/METADATA","Name: fastapi\nVersion: "+row["version"]+"\n\n")
    with pytest.raises(ValueError):M.verify_metadata(f,row,packages,default_environment())
