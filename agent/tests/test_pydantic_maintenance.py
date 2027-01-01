from pathlib import Path
import copy, hashlib, json, tomllib, zipfile
import pytest
from packaging.specifiers import SpecifierSet
import pydantic_maintenance as P
import native_wheel_evidence as N
import jiter_maintenance as J

ROOT=Path(__file__).resolve().parents[1]
def test_exact_public_reused_pydantic_wheel_source_and_cargo():
    lock=tomllib.loads((ROOT/"uv.lock").read_text())["package"]; row=next(x for x in lock if x["name"]=="pydantic-core");P.origin(row)
    assert SpecifierSet("==2.50.5").contains(P.MAINTAINED_VERSION) and SpecifierSet(">=4.16.0").contains(next(x["version"] for x in lock if x["name"]=="typing-extensions"))
    wheel=P.verified_local_wheel();assert len(P.verified_legal_payload())==69
    with zipfile.ZipFile(wheel) as archive:
        raw=archive.read("pydantic_core-2.50.5+jy10.1.dist-info/sboms/pydantic-core.cyclonedx.json")
    coords=N.cargo_declarations(raw,"pydantic-core",P.MAINTAINED_VERSION,True)
    assert len(coords)==87 and {("serde_json","1.0.157"),("url","2.5.9")}<={(x["name"],x["version"]) for x in coords}
    assert N.selected_maintenance(P.selected_record()) is P and N.selected_maintenance(J.selected_record()) is J
    assert N.native_member_role("pydantic-core",P.BUNDLED_LIBGCC,True)=="maintained-bundled-libgcc-source-bound"
    assert N.native_member_role("pydantic-core",P.BUNDLED_LIBGCC,False)=="bundled-native-source-unbound"
    assert P.NATIVE[P.BUNDLED_LIBGCC]==J.NATIVE[J.BUNDLED_LIBGCC]
    wrong=copy.deepcopy(P.selected_record());wrong["maintenanceDerivation"]["publicSourceCompanionSHA256"]="wrong"
    with pytest.raises(ValueError):N.selected_maintenance(wrong)
    with pytest.raises(ValueError):N.cargo_declarations(raw,"pydantic-core",P.MAINTAINED_VERSION,False)


def test_missing_maintained_pydantic_wheel_has_no_fallback(tmp_path):
    d=tmp_path/"pydantic-core";d.mkdir()
    with pytest.raises(ValueError,match="no upstream"):P.verified_local_wheel(d)
