"""Exact CareContinuo-maintained Jiter derivative; not a PyPI publisher artifact."""
from pathlib import Path
import hashlib
import json
import os
import stat
import tomllib
from urllib.parse import urlsplit

UPSTREAM_VERSION = "0.19.0"
MAINTAINED_VERSION = "0.19.0+jy10.1"
PLATFORM_TAG = "cp313-cp313-musllinux_1_2_x86_64"
FILENAME = "jiter-" + MAINTAINED_VERSION + "-" + PLATFORM_TAG + ".whl"
DIRECTORY = Path(__file__).resolve().parent / "maintenance" / "jiter"
WHEEL_BYTES = 386361
WHEEL_SHA = "sha256:b81f49203b39abedff72a53af4f7aac04d8d617bad7f97622cb48e8f932f9040"
UPSTREAM_SDIST = {"size":665248,"hash":"sha256:ba3064f8be276d7cfb83c2fb85c858be533da2c2f80f9b048c3781b45a57a195"}
UPSTREAM_MUSL_WHEEL = {"filename":"jiter-0.19.0-cp313-cp313-musllinux_1_1_x86_64.whl","size":514729,
    "hash":"sha256:8b9d75a51df8f3b6fa7e25a0c0d7c4735e9d2196d6441e5a7c5b4ef1b76cd8bd"}
CARGO_LOCK_SHA = "sha256:5c9543db308ce7b630ee5deeae9211c44fa2c406d4c241f5adb6d2bfc1a6ed74"
MAINTAINED_PYPROJECT_SHA = "sha256:93c4e2883f0f3165e46a001a7b134ee67482b7a9a3a607751960e212a236e800"
SBOM_SHA = "ea43c79ef8d3c4af98810be5e4ecf5e709b74b3c0424e720eb51954b22120325"
SOURCE_INDEX_SHA = "sha256:637a3f70e42e0c407e64ce91c2da59e3d99851f7301c51935e76fd8ea2b99449"
NOTICE_SHA = "sha256:36b80a262f294c1a682c61b34b30afd917abf821e7c2f1efc4b6e44f86b5277e"
BUNDLED_LIBGCC = "jiter.libs/libgcc_s-5ea51dd8.so.1"
ORIGINAL_LIBGCC_SHA = "5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1"
ORIGINAL_LIBGCC_APK_SHA = "393dcd32629f06d7d85409c272d142d0c082772d10b87ef55ee82f47de3be637"
GCC_CORRESPONDING_SOURCE_SHA = "8743c8423cd3e16ccde4310cc7e3fd8f971f43bfd1a3021f1cbe7fe2b1764c0f"
NATIVE = {
    "jiter/jiter.cpython-313-x86_64-linux-musl.so":(711521,"7ae266ebfa3a737f0a081a1b00275bd80e806a5175bd7ef7ae1b9818dcd22515"),
    "jiter.libs/libgcc_s-5ea51dd8.so.1":(181737,"e8cafa985a8a31eab3f00569bfe3dbd52b4d02127e4f04792e8f80d6d98117aa"),
}


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def origin(row):
    if (row.get("name"),row.get("version"),row.get("source")) != ("jiter",UPSTREAM_VERSION,{"registry":"https://pypi.org/simple"}) or row.get("dependencies"):
        raise ValueError("Maintained Jiter upstream locked coordinate/edges differ")
    s=row.get("sdist",{})
    if {k:s.get(k) for k in UPSTREAM_SDIST}!=UPSTREAM_SDIST or urlsplit(s.get("url","")).netloc!="files.pythonhosted.org":
        raise ValueError("Maintained Jiter upstream source differs")
    matches=[w for w in row.get("wheels",[]) if urlsplit(w["url"]).path.rsplit("/",1)[-1]==UPSTREAM_MUSL_WHEEL["filename"]]
    if len(matches)!=1 or urlsplit(matches[0]["url"]).netloc!="files.pythonhosted.org" or {k:matches[0].get(k) for k in ("size","hash")}!={k:UPSTREAM_MUSL_WHEEL[k] for k in ("size","hash")}:
        raise ValueError("Maintained Jiter upstream platform wheel differs")


def derivation():
    return {"sourceKind":"local-maintained-derivative","localArtifact":"maintenance/jiter/"+FILENAME,
            "upstreamLockedVersion":UPSTREAM_VERSION,"upstreamSourceSHA256":UPSTREAM_SDIST["hash"],
            "upstreamMuslWheelSHA256":UPSTREAM_MUSL_WHEEL["hash"],"maintainedCargoLockSHA256":CARGO_LOCK_SHA,
            "maintainedPyprojectSHA256":MAINTAINED_PYPROJECT_SHA,"nativeCargoRootVersion":UPSTREAM_VERSION,
            "correspondingSourceIndexSHA256":SOURCE_INDEX_SHA,"originalLibgccAPKSHA256":ORIGINAL_LIBGCC_APK_SHA,
            "originalLibgccELFSHA256":ORIGINAL_LIBGCC_SHA,
            "libgccCorrespondingPublicSourceSHA256":GCC_CORRESPONDING_SOURCE_SHA}


def selected_record():
    return {"name":"jiter","version":MAINTAINED_VERSION,"filename":FILENAME,"sha256":WHEEL_SHA,
            "size":WHEEL_BYTES,"lockedDependencies":[],"maintenanceDerivation":derivation()}


def is_selected(row):
    if "maintenanceDerivation" in row or (row.get("name")=="jiter" and row.get("version")==MAINTAINED_VERSION):
        if row!=selected_record():raise ValueError("Maintained Jiter selected identity differs")
        return True
    return False


def is_native_entry(entry):
    if "maintenanceDerivation" in entry or (entry.get("name")=="jiter" and entry.get("version")==MAINTAINED_VERSION):
        if (entry.get("name"),entry.get("version"),entry.get("filename"),entry.get("wheelSha256"),entry.get("wheelBytes"),entry.get("maintenanceDerivation"))!=(
            "jiter",MAINTAINED_VERSION,FILENAME,WHEEL_SHA,WHEEL_BYTES,derivation()):
            raise ValueError("Maintained Jiter native evidence identity differs")
        return True
    return False


def use_for_tags(group,required,tags):
    exact=PLATFORM_TAG in {str(t) for t in tags}
    if required and (group!="runtime" or not exact):
        raise ValueError("The formal runtime requires the exact maintained CP313 musllinux x86_64 tag")
    return group=="runtime" and exact


def _ordinary_read(path,bytes_expected,hash_expected):
    q=path.lstat()
    if not stat.S_ISREG(q.st_mode) or q.st_nlink!=1 or q.st_size!=bytes_expected or getattr(q,"st_file_attributes",0)&0x400:
        raise ValueError("Maintained Jiter input must be an ordinary exact file")
    ident=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_nlink)
    with path.open("rb") as f:
        if ident(os.fstat(f.fileno()))!=ident(q):raise ValueError("Maintained Jiter input identity changed")
        raw=f.read(bytes_expected+1)
        if ident(os.fstat(f.fileno()))!=ident(q):raise ValueError("Maintained Jiter input changed while reading")
    if ident(path.lstat())!=ident(q) or len(raw)!=bytes_expected or sha(raw)!=hash_expected:
        raise ValueError("Maintained Jiter input digest differs")
    return raw


def _directory(directory):
    for q in (directory.parent,directory):
        st=q.lstat()
        if not stat.S_ISDIR(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400:
            raise ValueError("Maintained Jiter input directory must not be linked")
    return directory


def cargo_coordinates(directory=DIRECTORY,*,include_workspace=False):
    raw=_ordinary_read(_directory(directory)/"Cargo.lock",30453,CARGO_LOCK_SHA)
    items=tomllib.loads(raw.decode())["package"]
    rows={(x["name"],x["version"]) for x in items if x.get("source")=="registry+https://github.com/rust-lang/crates.io-index"}
    workspace={(x["name"],x["version"]) for x in items if "source" not in x}
    if len(items)!=133 or len(rows)!=131 or workspace!={("jiter","0.19.0"),("jiter-python","0.19.0")} or ("rustix","1.1.6") not in rows or ("rustix","1.1.4") in rows:
        raise ValueError("Maintained Jiter exact current Cargo lock differs")
    # The native document may declare the actual workspace crate. Keep the
    # crates.io audit scope registry-only; the two local exact roots are not
    # registry downloads or substitute identities.
    return rows|workspace if include_workspace else rows


def verified_legal_payload(directory=DIRECTORY):
    from pathlib import PurePosixPath
    directory=_directory(directory)
    raw=_ordinary_read(directory/"SOURCE-INDEX.json",38014,SOURCE_INDEX_SHA)
    index=json.loads(raw)
    if len(index["declaredCargoComponents"])!=34:raise ValueError("Maintained Jiter source role coverage differs")
    gcc=index["bundledLibgcc"]
    if (gcc["originalAPKSHA256"],gcc["originalELF"]["sha256"],gcc["repairedELF"]["sha256"],
        gcc["completeCorrespondingAlpineSource"]["sha256"])!=(
            ORIGINAL_LIBGCC_APK_SHA,ORIGINAL_LIBGCC_SHA,NATIVE[BUNDLED_LIBGCC][1],GCC_CORRESPONDING_SOURCE_SHA):
        raise ValueError("Maintained Jiter bundled libgcc source identity differs")
    expected={"SOURCE-INDEX.json":(38014,SOURCE_INDEX_SHA),"NOTICE.txt":(6065,NOTICE_SHA)}
    notices=[r for x in index["declaredCargoComponents"] for r in x["notices"]]+gcc["exactGCCReleaseLicenseFiles"]
    if len(notices)!=73:raise ValueError("Maintained Jiter NOTICE role coverage differs")
    for row in notices:
        name=row["archiveMember"];p=PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or p.as_posix()!=name or not name.startswith("notices/") or "\\" in name or name in expected:
            raise ValueError("Unexpected maintained Jiter notice path")
        expected[name]=(row["bytes"],"sha256:"+row["sha256"])
    actual=set()
    notice_root=directory/"notices"
    if notice_root.is_symlink() or not notice_root.is_dir():raise ValueError("Missing maintained Jiter notices")
    for path in notice_root.rglob("*"):
        st=path.lstat()
        if path.is_symlink() or getattr(st,"st_file_attributes",0)&0x400:raise ValueError("Unexpected linked maintained Jiter notice")
        if path.is_file():actual.add(path.relative_to(directory).as_posix())
        elif not path.is_dir():raise ValueError("Unexpected maintained Jiter notice type")
    if actual!=set(expected)-{"SOURCE-INDEX.json","NOTICE.txt"}:raise ValueError("Maintained Jiter notice roster differs")
    for name,(size,digest) in expected.items():
        if name!="SOURCE-INDEX.json":_ordinary_read(directory.joinpath(*PurePosixPath(name).parts),size,digest)
    return {name:digest.removeprefix("sha256:") for name,(_,digest) in expected.items()}


def verified_local_wheel(directory=DIRECTORY,legal_directory=None):
    directory=_directory(directory)
    path=directory/FILENAME
    if not path.exists():raise ValueError("The exact reviewed maintained Jiter wheel is required; no upstream musl fallback")
    _ordinary_read(path,WHEEL_BYTES,WHEEL_SHA)
    _ordinary_read(directory/"maintained.pyproject.toml",1424,MAINTAINED_PYPROJECT_SHA)
    cargo_coordinates(directory)
    verified_legal_payload(legal_directory or directory)
    return path.absolute()


def verify_native_members(rows):
    actual={x["member"]:(x["bytes"],x["sha256"]) for x in rows}
    if len(rows)!=len(NATIVE) or actual!=NATIVE:
        raise ValueError("Maintained Jiter exact native extension and bundled library differ")
