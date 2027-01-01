"""Exact already published owner-maintained Pydantic derivative; official glibc and uv lock stay unchanged."""
from pathlib import Path, PurePosixPath
import hashlib, json, stat, tomllib
from urllib.parse import urlsplit
import jiter_maintenance as shared

UPSTREAM_VERSION="2.50.5"
MAINTAINED_VERSION="2.50.5+jy10.1"
PLATFORM_TAG="cp313-cp313-musllinux_1_2_x86_64"
FILENAME="pydantic_core-"+MAINTAINED_VERSION+"-"+PLATFORM_TAG+".whl"
DIRECTORY=Path(__file__).resolve().parent/"maintenance"/"pydantic-core"
WHEEL_BYTES=2377340
WHEEL_SHA="sha256:900b7c6f3b59766fd2c9920c386d26d93eac8c23815515693c52f9007bac7988"
UPSTREAM_SDIST={"size":523285,"hash":"sha256:1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d"}
UPSTREAM_MUSL_WHEEL={"filename":"pydantic_core-2.50.5-cp313-cp313-musllinux_1_1_x86_64.whl","size":2501611,"hash":"sha256:b9348cfd798b8199d34da5258becf2fc8f5e4e7a3b51da30c34b81b996a07b34"}
CARGO_LOCK_SHA="sha256:4a27b202e330a4952077f534409edec6cd28e91dc9f195de8ee2e80fe30da43e"
PYPROJECT_SHA="sha256:36d5458ead39a08dbdbeff25a0268239122dc98a51b3220eda5ecf69d015dae1"
SBOM_SHA="809c943175e26dfbc3461718dd335aaf417135cba03a2f6ba21e9c0f8ac63ee3"
NATIVE_GRAFT_SBOM_SHA="0138f36675baf74ccdabb08a7ee633bea30af94f2951f93d8e1bb85f8e34d576"
SOURCE_INDEX_SHA="sha256:9c937bd35f8dcfee8b9bcc37027b08491b6c57c1be7b3472e91d98f7023bafdc"
SOURCE_INDEX_BYTES=17913
COMPANION_SHA="sha256:be09264a557053e81cbd886d079709dd61cc2c2ab5459ea03d14e8a99c3f8ced"
COMPANION_URL="https://github.com/WangJinyangX/ManuLattice/releases/download/native-pydantic-core-2.50.5-jy10.1/pydantic_core-2.50.5%2Bjy10.1-source-notices.zip"
RELEASE_ID=504700047
SOURCE_ASSET_ID=974932540
WHEEL_ASSET_ID=974991913
BUNDLED_LIBGCC="pydantic_core.libs/libgcc_s-5ea51dd8.so.1"
NATIVE={"pydantic_core/_pydantic_core.cpython-313-x86_64-linux-musl.so":(5419225,"ad0b0c92cb1cab5a16967ef42a07b93337ef769890c9bdc2c90ecf6c171f6e5e"),BUNDLED_LIBGCC:(181737,"e8cafa985a8a31eab3f00569bfe3dbd52b4d02127e4f04792e8f80d6d98117aa")}


def origin(row):
    if (row.get("name"),row.get("version"),row.get("source"),row.get("dependencies"))!=("pydantic-core",UPSTREAM_VERSION,{"registry":"https://pypi.org/simple"},[{"name":"typing-extensions"}]):raise ValueError("Maintained Pydantic upstream locked coordinate or edges differ")
    s=row.get("sdist",{})
    if {k:s.get(k) for k in UPSTREAM_SDIST}!=UPSTREAM_SDIST or urlsplit(s.get("url","")).netloc!="files.pythonhosted.org":raise ValueError("Maintained Pydantic upstream source differs")
    matches=[w for w in row.get("wheels",[]) if urlsplit(w["url"]).path.rsplit("/",1)[-1]==UPSTREAM_MUSL_WHEEL["filename"]]
    if len(matches)!=1 or urlsplit(matches[0]["url"]).netloc!="files.pythonhosted.org" or {k:matches[0].get(k) for k in ("size","hash")}!={k:UPSTREAM_MUSL_WHEEL[k] for k in ("size","hash")}:raise ValueError("Maintained Pydantic upstream musl wheel differs")


def derivation():
    return {"sourceKind":"owner-maintained-public-release-derivative","localArtifact":"maintenance/pydantic-core/"+FILENAME,"upstreamLockedVersion":UPSTREAM_VERSION,"upstreamSourceSHA256":UPSTREAM_SDIST["hash"],"upstreamMuslWheelSHA256":UPSTREAM_MUSL_WHEEL["hash"],"maintainedCargoLockSHA256":CARGO_LOCK_SHA,"maintainedPyprojectSHA256":PYPROJECT_SHA,"nativeCargoRootVersion":UPSTREAM_VERSION,"correspondingSourceIndexSHA256":SOURCE_INDEX_SHA,"publicSourceCompanionURL":COMPANION_URL,"publicSourceCompanionSHA256":COMPANION_SHA,"releaseId":RELEASE_ID,"sourceAssetId":SOURCE_ASSET_ID,"wheelAssetId":WHEEL_ASSET_ID,"originalLibgccAPKSHA256":shared.ORIGINAL_LIBGCC_APK_SHA,"originalLibgccELFSHA256":shared.ORIGINAL_LIBGCC_SHA}


def selected_record():
    return {"name":"pydantic-core","version":MAINTAINED_VERSION,"filename":FILENAME,"sha256":WHEEL_SHA,"size":WHEEL_BYTES,"lockedDependencies":["typing-extensions"],"maintenanceDerivation":derivation()}


def is_selected(row):
    if "maintenanceDerivation" in row or (row.get("name")=="pydantic-core" and row.get("version")==MAINTAINED_VERSION):
        if row!=selected_record():raise ValueError("Maintained Pydantic selected identity differs")
        return True
    return False


def is_native_entry(entry):
    if "maintenanceDerivation" in entry or (entry.get("name")=="pydantic-core" and entry.get("version")==MAINTAINED_VERSION):
        if (entry.get("name"),entry.get("version"),entry.get("filename"),entry.get("wheelSha256"),entry.get("wheelBytes"),entry.get("maintenanceDerivation"))!=("pydantic-core",MAINTAINED_VERSION,FILENAME,WHEEL_SHA,WHEEL_BYTES,derivation()):raise ValueError("Maintained Pydantic native evidence identity differs")
        return True
    return False


def cargo_coordinates(directory=DIRECTORY):
    raw=shared._ordinary_read(shared._directory(directory)/"Cargo.lock",24350,CARGO_LOCK_SHA)
    crates=tomllib.loads(raw.decode())["package"]
    registry={(x["name"],x["version"]) for x in crates if x.get("source")=="registry+https://github.com/rust-lang/crates.io-index"}
    workspace={(x["name"],x["version"]) for x in crates if "source" not in x}
    if len(crates)!=102 or len(registry)!=101 or workspace!={("pydantic-core",UPSTREAM_VERSION)} or not {("serde_json","1.0.157"),("url","2.5.9")}<=registry:raise ValueError("Maintained Pydantic exact current Cargo source lock differs")
    return registry|workspace


def verified_legal_payload(directory=DIRECTORY/"legal"):
    directory=shared._directory(directory);raw=shared._ordinary_read(directory/"SOURCE-INDEX.json",SOURCE_INDEX_BYTES,SOURCE_INDEX_SHA);index=json.loads(raw)
    if index["originalPublishedFullSourceCompanion"]["digest"]!=COMPANION_SHA or index["exactPublicMaintainedWheel"]["digest"]!=WHEEL_SHA or index["sourceCompanionFirst"] is not True:raise ValueError("Maintained Pydantic source-first identity differs")
    rows=index["retainedLegalFiles"];expected={"SOURCE-INDEX.json":SOURCE_INDEX_SHA.removeprefix("sha256:")}
    if len(rows)!=68 or sum(k.startswith("notices/bodies/") for k in rows)!=59:raise ValueError("Maintained Pydantic exact notice roster differs")
    for name,r in rows.items():
        p=PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or p.as_posix()!=name or "\\" in name or name in expected:raise ValueError("Unexpected maintained Pydantic notice path")
        verified=shared._ordinary_read(directory.joinpath(*p.parts),r["bytes"],"sha256:"+r["sha256"]);expected[name]=r["sha256"]
        if name=="manifest.json":manifest_raw=verified
    actual=set()
    for p in directory.rglob("*"):
        st=p.lstat()
        if p.is_symlink() or getattr(st,"st_file_attributes",0)&0x400:raise ValueError("Linked maintained Pydantic notice")
        if stat.S_ISREG(st.st_mode):actual.add(p.relative_to(directory).as_posix())
        elif not stat.S_ISDIR(st.st_mode):raise ValueError("Unexpected maintained Pydantic notice type")
    if actual!=set(expected):raise ValueError("Maintained Pydantic legal payload roster differs")
    manifest=json.loads(manifest_raw);gcc=manifest["sourcePackageOrigin"]
    if (manifest["actualCargoRegistryLockedCoordinates"],manifest["actualCompiledSourceCrates"],gcc["officialSignedAPK_SHA256"],gcc["officialLibrary"]["sha256"],gcc["wheelGraft"]["sha256"])!=(101,87,shared.ORIGINAL_LIBGCC_APK_SHA,shared.ORIGINAL_LIBGCC_SHA,NATIVE[BUNDLED_LIBGCC][1]):raise ValueError("Maintained Pydantic native source identity differs")
    return expected


def verified_local_wheel(directory=DIRECTORY,legal_directory=None):
    directory=shared._directory(directory);path=directory/FILENAME
    if not path.exists():raise ValueError("The exact published maintained Pydantic wheel is required; no upstream musl fallback")
    shared._ordinary_read(path,WHEEL_BYTES,WHEEL_SHA);shared._ordinary_read(directory/"maintained.pyproject.toml",6184,PYPROJECT_SHA);cargo_coordinates(directory);verified_legal_payload(legal_directory or directory/"legal")
    return path.absolute()


def verify_native_members(rows):
    actual={x["member"]:(x["bytes"],x["sha256"]) for x in rows}
    if len(rows)!=len(NATIVE) or actual!=NATIVE:raise ValueError("Maintained Pydantic exact source-bound native payload differs")
