"""Collect immutable build-stage, component and known-advisory evidence.

Only named stages of this project's public Dockerfiles and the actual scoped
Compose deployment are inspected. No production configuration or service data
is part of the reports. Artifacts are not release assets.
"""
import argparse
import base64
from copy import deepcopy
from collections import Counter
import gzip
from datetime import datetime, timezone
import hashlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tomllib
from tempfile import TemporaryDirectory, SpooledTemporaryFile
from contextlib import nullcontext
import maven_archive_scope as maven_scope
import maven_descriptor_scope
import gosu_scope
import historical_metadata_scope
import syft_maintenance
import accepted_risk
import go_vendor_scope
import realm_generation
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'web'))
from npm_evidence import reconcile as npm_reconcile, graph_plan as npm_graph_plan
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'agent'))
import jiter_maintenance as jiter
import pydantic_maintenance as pydantic_native
from native_wheel_evidence import (verify_selected as verify_native_selected, verify_archives as verify_native_archives,
                                   verify_host as verify_native_host, unbound_bundled_members)
from base_resolution import disposition as base_disposition, stable_go_floor, safe_root_component_projection
from reviewed_tool_scope import current_tool_disposition, syft_vendor_expected, vendor_manifest_identity, verify_syft_vendor_identity, reviewed_syft_vendor_base, vendor_base_archive_proof, GO_VENDOR_ROOTS
import urllib.request
from urllib.parse import urlsplit, unquote, parse_qsl
from node_tool import prove as prove_host_node, archive_identity as host_node_archive_identity, MANIFEST_SHA as NODE_MANIFEST_SHA, verify_support as verify_node_support
from maven_tool import (SPEC as MAVEN_SPEC, archive_identity as maven_archive_identity,
                        wrapper_home as maven_wrapper_home, launcher_jars as physical_maven_jars,
                        launcher_and_notices as actual_maven_legal, checked_version as verified_maven_version,
                        coordinate_set as maven_tool_coordinates, verify_realm_receipt as verify_maven_realms,
                        actual_surefire_summary, SUREFIRE_DIRECTORY, actual_verify_application, validate_verify_application_receipt)

from trivy_tool import PROVENANCE as TRIVY_RAW_FILES, validate_raw as validate_trivy_raw, module_coordinates as trivy_module_coordinates, module_roles_bytes as trivy_module_roles

RECIPES = {"api": "deploy/docker/api.Dockerfile", "agent": "agent/Dockerfile",
           "postgres": "deploy/docker/postgres/Dockerfile", "web": "web/Dockerfile"}
# Upstream Syft 1.58.0 official module ZIP c3381446761f7b150bc2ed969f6d6cecd996b3eb82a6be77e6f3b37ac2a94c05.
# Trivy 0.72 also inventories the upstream SBOM parser's frozen historical
# descriptors as Alpine packages. Bind the descriptor *bytes* in both selected
# stage source copies. This separates root-OS coverage only, never findings.
SYFT_APK_FIXTURE_ROOTS=("work/mod/github.com/anchore/syft@v1.58.0/", "work/source/github.com/anchore/syft@v1.58.0/")
SYFT_APK_FIXTURE_FILES={
    "syft/format/spdxjson/testdata/spdx/alpine-3.10.syft.spdx.json":"e8629b5f446f094146f51816f286203302b62c1d387cde4125f9275d0f8ea81e",
    "syft/format/spdxjson/testdata/spdx/alpine-3.10.vendor.spdx.json":"fcc7a7762194809709e2ee6ecba9af2d4420ca525a82690098f73ce6ce19478f",
    "syft/format/spdxtagvalue/testdata/tag-value.spdx":"067f7e34f8d541bd344dd58b806e24b7fe910c912922f54ff5e4cd1ae740585d",
}
SYFT_APK_FIXTURE_PURLS={
    ("busybox","1.30.1-r5"):"pkg:apk/alpine/busybox@1.30.1-r5?arch=x86_64&distro=alpine-3.10.9",
    ("busybox","1.31.1-r19"):"pkg:apk/alpine/busybox@1.31.1-r19?arch=x86_64&distro=alpine-3.12.5&upstream=busybox",
    ("libssl1.1","1.1.1k-r0"):"pkg:apk/alpine/libssl1.1@1.1.1k-r0?arch=x86_64&distro=alpine-3.10.9",
    ("ssl_client","1.30.1-r5"):"pkg:apk/alpine/ssl_client@1.30.1-r5?arch=x86_64&distro=alpine-3.10.9&upstream=busybox",
}
# Exact public metadata fixture bytes from the same upstream module ZIP.
# These are attribution evidence, NOT a vulnerability exception list.
SYFT_CATALOG_FIXTURE_FILES={
    'cmd/syft/internal/test/integration/testdata/image-pkg-coverage/pkgs/ruby/specifications/bundler.gemspec':(3823,'1f17a3d2e4d9792a78348176650429f5be492d23535cd97ae4ef76294f0fee8c'),
    'cmd/syft/internal/test/integration/testdata/yarn-lock/node_modules/merge-objects/package.json':(547,'9caf9f5cb7bad86b6352153ef3202de0a7ec58f637a06d74f050f505d5cd7991'),
    'syft/format/spdxjson/testdata/spdx/file-root-without-supplier.spdx.json':(1039,'ee097cdb4db8b958df816ea760aafec855c1635fe86636358fe48575bc1bff14'),
    'syft/pkg/cataloger/bitnami/testdata/tag-value/opt/bitnami/redis/.spdx-apache.spdx':(760,'e26de2d24e67bb3ac1f089c7a22437d9908b75c545272edb2ae9cb99d291c889'),
    'syft/pkg/cataloger/dotnet/testdata/packages.lock.json':(3416,'f3a3409ab0f261b0fdabce4b34b0dc2e6aa9d57a23d5cd4b8b6d66027fb563f9'),
    'syft/pkg/cataloger/internal/dotnet/pe/testdata/net8-app-single-file.deps.json':(55366,'bc1c7a74f50e6c54791590bc8d7c540652fd194c7a2673eb9c861ecbab9579c1'),
    'syft/pkg/cataloger/javascript/testdata/pkg-lock/node_modules/@actions/core/package.json':(975,'660aa786f1e82d8dc0f339302eb3476a9a5229bf5f79e020ba2ed84432a55a0e'),
    'syft/pkg/cataloger/python/testdata/site-packages/license/with-license-file-declared.dist-info/METADATA':(2038,'6908dc64221d00d4294c98c9fae2cacd2de295baed764323c461c8d36ad305f3'),
    'syft/pkg/cataloger/python/testdata/site-packages/license/without-license-file-declared.dist-info/METADATA':(2013,'a782b8cb6b25847b9f8b701293ec8b9f71b8e72301209a4867fbd3878147a33b'),
    'syft/pkg/cataloger/python/testdata/site-packages/partial.dist-info/METADATA':(1832,'f2f7f141a38f2fc7164b9d535e8bbc2d036c9d639196300800bc15b5c5bf11e7'),
    'syft/pkg/cataloger/python/testdata/site-packages/test/test.egg-info':(5887,'ee4995d2baa2c2106e2a9e3389361025c1146598ecd6a068a2de162f708e496e'),
    'syft/pkg/cataloger/python/testdata/site-packages/uppercase/egg-name/EGG-INFO/PKG-INFO':(5887,'ee4995d2baa2c2106e2a9e3389361025c1146598ecd6a068a2de162f708e496e'),
    'syft/pkg/cataloger/rust/testdata/path-deps/Cargo.lock':(431,'3a6cccd02545e571751128195120259712435fcb41ad366e8fecdefc9068d45f'),
 }
SYFT_REQUESTS_FIXTURE="syft/format/spdxjson/testdata/spdx/file-root-without-supplier.spdx.json"
SYFT_REQUESTS_PURL="pkg:pypi/requests@2.31.0"


def syft_build_subject(obj):
    return bool(re.fullmatch(r"carecontinuo-[a-z0-9-]+-evidence-syft-build:local",obj.get("ref", "")))


def syft_catalog_expected():
    return {root+relative:identity for root in SYFT_APK_FIXTURE_ROOTS for relative,identity in SYFT_CATALOG_FIXTURE_FILES.items()}

SYFT_RAW_FILES=("official-source.json","xnet-source.json","original-go.mod","original-go.sum","original-go-mod.json","patched-go-mod.json","LICENSE",
                "module-graph.txt","compiled-packages.txt","test-packages.txt","test-result.txt","actual-module-zips.txt",
                "module-downloads.json","selected-modules.json","go.mod","go.sum","build-info.txt","binary.sha256","version.txt",
                "actual-module-materials.txt","actual-module-materials-after-audit.txt","audit-module-materials.txt")
PAYLOADS = {"api": ("build", "/app/target/carecontinuo-api.jar", "/app/carecontinuo.jar"),
            "agent": ("build", "/app/.venv", "/app/.venv"),
            "postgres": ("gosu", "/gosu", "/usr/local/bin/gosu"),
            "web": ("build", "/app/dist", "/usr/share/nginx/html")}
REPORTS = {"api": ("build", "/app/build-inputs/maven-artifacts.sha256"),
           "agent": ("build", "/app/python-installed.json"),
           "postgres": ("gosu", "/tmp/gosu-module-graph.json"),
           "web": ("build", "/app/npm-resolved.json")}
FROM = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+([\w.-]+))?\s*$", re.I)
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")

def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, **kwargs)

def output(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()

def dump(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def now():
    return datetime.now(timezone.utc).isoformat()

def build_recipe(contents):
    stages, bases = [], []
    for line in contents.splitlines():
        if not line.lstrip().upper().startswith("FROM "):
            continue
        match = FROM.fullmatch(line.strip())
        if not match:
            raise ValueError("Unsupported FROM")
        src, stage = match.groups()
        if src not in {name for name, _ in stages}:
            if not re.search(r"@sha256:[0-9a-f]{64}$", src):
                raise ValueError("An external build base is not immutable")
            if src not in bases:
                bases.append(src)
        if stage and stage in {name for name, _ in stages}:
            raise ValueError("Duplicate named build stage")
        stages.append((stage, src))
    if not stages or any(name is None for name, _ in stages[:-1]):
        raise ValueError("Every intermediate must be named")
    return stages, bases

def capture_plan(compose_bake, root, project, include_tools=False):
    if not re.fullmatch(r"carecontinuo-[a-z0-9-]+", project):
        raise ValueError("A scoped CareContinuo project is required")
    if set(compose_bake.get("target", {})) != set(RECIPES):
        raise ValueError("Expected four Compose build targets")
    plan = deepcopy(compose_bake)
    rows = {}
    recipes=dict(RECIPES)
    if include_tools:
        for tool in ("syft","trivy"):
            recipes[tool]=f"deploy/docker/{tool}/Dockerfile"
            plan["target"][tool]={"context":str((root/recipes[tool]).parent),"dockerfile":"Dockerfile","tags":[f"{project}-{tool}:local"]}
        plan["target"]["trivy"]["args"]={"SOURCE_REVISION":output("git","-C",str(root),"rev-parse","HEAD")}
    for service, relative in recipes.items():
        target = plan["target"][service]
        if target.get("secrets") or any(re.search("token|pass|secret|key", k, re.I) for k in target.get("args", {})):
            raise ValueError("Unexpected sensitive build input")
        recipe = (Path(target["context"]) / target.get("dockerfile", "Dockerfile")).resolve()
        if recipe != (root / relative).resolve():
            raise ValueError("Unexpected recipe")
        stages, bases = build_recipe(recipe.read_text(encoding="utf-8"))
        rows[service] = {"recipe": relative, "recipeSha256": digest(recipe), "bases": bases,
                         "finalTags": target["tags"], "finalParent": stages[-1][1], "stages": {}}
        target["platforms"] = ["linux/amd64"]
        for stage, parent in stages[:-1]:
            key = f"evidence-{service}-{stage}"
            tag = f"{project}-evidence-{service}-{stage}:local"
            plan["target"][key] = {**deepcopy(target), "target": stage, "tags": [tag]}
            rows[service]["stages"][stage] = {"target": key, "tag": tag, "parent": parent}
    plan["group"] = {"candidate-and-inputs": {"targets": list(plan["target"])}}
    return plan, rows

SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

def image(ref):
    original=json.loads(output("docker","image","inspect",ref))[0]
    probe=subprocess.run(["docker","image","inspect","--platform","linux/amd64",ref],
                         capture_output=True,text=True)
    platform=json.loads(probe.stdout)[0] if probe.returncode==0 else original
    result={"id":original["Id"],"platformId":platform["Id"],"ref":ref,
            "platform":platform["Os"]+"/"+platform["Architecture"],
            "layers":platform["RootFS"]["Layers"],
            "repoDigests":sorted(set((original.get("RepoDigests") or [])+(platform.get("RepoDigests") or [])))}
    if result["platform"]!="linux/amd64" or not result["layers"]:
        raise ValueError("Unexpected image architecture or missing layers")
    return result

def raw_sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()

def archive_identity(path,root_descriptor=None):
    """Verify one Linux/amd64 config and its OCI descriptor ancestry."""
    with tarfile.open(path,"r:*") as archive:
        names=archive.getnames()
        if len(names)!=len(set(names)):raise ValueError("Duplicate image archive member")
        def read(name):
            member=archive.getmember(name)
            if not member.isfile() or member.size>16*1024*1024:raise ValueError("Expected bounded JSON member")
            return archive.extractfile(member).read()
        selected={}
        for entry in json.loads(read("manifest.json")):
            raw=read(entry["Config"])
            cfg=json.loads(raw)
            if cfg.get("os")=="linux" and cfg.get("architecture")=="amd64":
                selected[raw_sha(raw)]=cfg
        if len(selected)!=1:raise ValueError("Archive must identify exactly one Linux/amd64 config")
        config_digest,config=next(iter(selected.items()))
        if not config.get("rootfs",{}).get("diff_ids"):raise ValueError("Missing archived layers")
        result={"configDigest":config_digest,"platform":"linux/amd64","layers":config["rootfs"]["diff_ids"],
                "platformManifests":[]}
        if "index.json" in names:
            root=read("index.json");result["archiveIndexDigest"]=raw_sha(root)
            def visit(desc,ancestors):
                value=desc["digest"]
                if not SHA256_DIGEST.fullmatch(value) or value in ancestors:raise ValueError("Invalid OCI descriptor")
                blob="blobs/sha256/"+value.split(":")[1]
                if blob not in names:
                    platform=desc.get("platform",{})
                    explicit_other=bool(platform.get("os") and platform.get("architecture")) and (
                        platform["os"]!="linux" or platform["architecture"]!="amd64")
                    attestation=desc.get("annotations",{}).get("vnd.docker.reference.type")=="attestation-manifest"
                    if not (explicit_other or attestation):
                        raise ValueError("Missing selected or unclassified OCI descriptor")
                    result.setdefault("unavailableUnselectedDescriptors",[]).append({
                        "digest":value,"platform":platform,"attestation":attestation})
                    return
                raw=read(blob)
                if raw_sha(raw)!=value or ("size" in desc and len(raw)!=desc["size"]):
                    raise ValueError("OCI archive descriptor content differs")
                item=json.loads(raw)
                path=[*ancestors,value]
                if "manifests" in item:
                    for child in item["manifests"]:visit(child,path)
                elif item.get("config",{}).get("digest")==config_digest:
                    result["platformManifests"].append({"digest":value,"ancestry":path,
                        "layers":[layer["digest"] for layer in item.get("layers",[])]})
            for desc in json.loads(root)["manifests"]:visit(desc,[result["archiveIndexDigest"]])
            if not result["platformManifests"]:raise ValueError("No OCI platform manifest references archived config")
        if root_descriptor and not any(root_descriptor in row["ancestry"] for row in result["platformManifests"]):
            raise ValueError("No verified ancestry from BuildKit index to selected platform config")
        return result

OS_FILES={"etc/os-release","usr/lib/os-release","etc/alpine-release","etc/redhat-release",
          "etc/debian_version","lib/apk/db/installed","var/lib/dpkg/status"}
OS_PREFIXES=("var/lib/rpm/","usr/lib/sysimage/rpm/","var/lib/dpkg/status.d/")

class DigestReader:
    def __init__(self,source):
        self.source=source;self.hash=hashlib.sha256()
    def read(self,size=-1):
        data=self.source.read(size);self.hash.update(data);return data

def pydantic_graft_expected():
    return {"app/third-party/pydantic-core/sbom/native-graft.cdx.json":(3896,pydantic_native.NATIVE_GRAFT_SBOM_SHA),
            "app/.venv/lib/python3.13/site-packages/"+pydantic_native.BUNDLED_LIBGCC:pydantic_native.NATIVE[pydantic_native.BUNDLED_LIBGCC]}


def verify_saved_layers(path,obj,vendor_base=None,pydantic_graft_role=None):
    """Bind actual layer bytes and independent package-manager inventories.

    Apply OCI whiteouts to previous layers before current-layer additions.
    This only examines selected paths; it never extracts the image filesystem.
    """
    markers=set();pip_markers=set();packed=[];apk_database=None;fixture_files={};catalog_files={};vendor_files={};graft_files={}
    if pydantic_graft_role not in (None,"agent:build","agent:final"):raise ValueError("Unexpected native-graft role")
    graft_expected=pydantic_graft_expected() if pydantic_graft_role is not None else {}
    graft_ancestors={"/".join(PurePosixPath(name).parts[:i]) for name in graft_expected for i in range(1,len(PurePosixPath(name).parts))}
    metadata_source_scope=historical_metadata_scope.LayerSourceAbsence.for_image(obj)
    fixture_expected={root+relative:sha for root in SYFT_APK_FIXTURE_ROOTS for relative,sha in SYFT_APK_FIXTURE_FILES.items()}
    catalog_expected=syft_catalog_expected() if syft_build_subject(obj) else {}
    catalog_ancestors={"/".join(PurePosixPath(name).parts[:i]) for name in catalog_expected
                       for i in range(1,len(PurePosixPath(name).parts))}
    vendor_expected=syft_vendor_expected() if syft_build_subject(obj) else {}
    if vendor_expected and (not vendor_base or not vendor_base.get("layers") or len(vendor_base["layers"])!=len(vendor_base.get("packedLayerDigests",[])) or obj["layers"][:len(vendor_base["layers"])]!=vendor_base["layers"]):
        raise ValueError("Missing exact official Go base prefix for actual vendor source")
    vendor_base_length=len(vendor_base["layers"]) if vendor_expected else 0
    vendor_ancestors={"/".join(PurePosixPath(name).parts[:i]) for name in vendor_expected for i in range(1,len(PurePosixPath(name).parts))}
    def is_pip(name):
        return bool(re.search(r"(?:^|/)site-packages/(?:pip(?:/|-[^/]+\.dist-info/))",name) or re.search(r"(?:^|/)bin/pip(?:\d+(?:\.\d+)?)?$",name) or re.search(r"(?:^|/)ensurepip/_bundled/pip-[^/]+\.whl$",name))
    def under(name,path):return not path or name==path or name.startswith(path+"/")
    with tarfile.open(path,"r:*") as outer:
        entries=json.load(outer.extractfile("manifest.json"));chosen=[]
        for entry in entries:
            with outer.extractfile(entry["Config"]) as stream:
                if raw_sha(stream.read())==obj["configDigest"]:chosen.append(entry)
        if len(chosen)!=1 or len(chosen[0]["Layers"])!=len(obj["layers"]):
            raise ValueError("Archive does not bind exactly one selected layer chain")
        for layer_index,(member,expected) in enumerate(zip(chosen[0]["Layers"],obj["layers"],strict=True)):
            vendor_later=bool(vendor_expected and layer_index>=vendor_base_length)
            if member.startswith("/") or ".." in PurePosixPath(member).parts or not outer.getmember(member).isfile():
                raise ValueError("Invalid selected archive layer")
            with outer.extractfile(member) as raw:
                compressed="sha256:"+hashlib.file_digest(raw,"sha256").hexdigest()
                if member.startswith("blobs/sha256/") and member!="blobs/sha256/"+compressed[7:]:raise ValueError("Packed layer member digest differs")
                if vendor_expected and layer_index<vendor_base_length and compressed!=vendor_base["packedLayerDigests"][layer_index]:
                    raise ValueError("Actual official Go compressed layer differs")
                raw.seek(0);magic=raw.read(4);raw.seek(0)
                if magic==b"\x28\xb5\x2f\xfd":raise ValueError("Unsupported zstd layer; exact decoding required")
                data=gzip.GzipFile(fileobj=raw) if magic.startswith(b"\x1f\x8b") else raw
                reader=DigestReader(data);deletions=[];added_os=set();added_pip=set();new_db=None;db_added=False;new_fixtures={};new_catalog={};new_vendors={};new_grafts={}
                with tarfile.open(fileobj=reader,mode="r|") as layer:
                    for item in layer:
                        parts=PurePosixPath(item.name).parts
                        if item.name.startswith("/") or ".." in parts:raise ValueError("Unexpected layer path")
                        if not parts:continue
                        name="/".join(parts);parent="/".join(parts[:-1]);last=parts[-1]
                        if metadata_source_scope is not None:metadata_source_scope.observe(name,item)
                        if last==".wh..wh..opq" or last.startswith(".wh."):
                            removed=parent if last==".wh..wh..opq" else "/".join((*parts[:-1],last[4:]))
                            if vendor_later and any(under(root,removed) or under(removed,root) for root in GO_VENDOR_ROOTS):
                                raise ValueError("Layer after official Go base deletes or obscures actual vendor tree")
                            deletions.append(removed);continue
                        if vendor_later:
                            if any(under(name,root) or (under(root,name) and not item.isdir()) for root in GO_VENDOR_ROOTS):
                                raise ValueError("Layer after official Go base modifies actual vendor tree")
                            if item.issym() or item.islnk():
                                target=posixpath.normpath(item.linkname if item.islnk() or item.linkname.startswith("/") else posixpath.join(parent,item.linkname)).lstrip("/")
                                if any(under(target,root) or under(root,target) for root in GO_VENDOR_ROOTS):
                                    raise ValueError("Layer after official Go base links into actual vendor source tree")
                        if name in OS_FILES or name.startswith(OS_PREFIXES):
                            if item.isfile() or item.issym() or item.islnk():added_os.add(name)
                            elif not item.isdir():deletions.append(name)
                        if name=="lib/apk/db/installed":
                            if db_added or not item.isfile() or item.size>16*1024*1024:raise ValueError("Invalid or duplicate actual Alpine package database")
                            db_added=True;new_db=layer.extractfile(item).read()
                        if name in graft_ancestors and not item.isdir():raise ValueError("Non-directory ancestor of actual maintained native graft")
                        if name in graft_expected:
                            size,sha=graft_expected[name]
                            if name in new_grafts or not item.isfile() or item.issparse() or item.linkname or item.size!=size:raise ValueError("Unexpected actual maintained native graft member")
                            content=layer.extractfile(item).read()
                            if len(content)!=size or hashlib.sha256(content).hexdigest()!=sha:raise ValueError("Actual maintained native graft member digest differs")
                            new_grafts[name]={"bytes":size,"sha256":sha,"diffID":expected,"packedLayerDigest":compressed}
                        if name in fixture_expected:
                            if name in new_fixtures or not item.isfile() or item.size>1024*1024:
                                raise ValueError("Unexpected duplicate/nonregular upstream Syft fixture descriptor")
                            content=layer.extractfile(item).read()
                            new_fixtures[name]={"sha256":hashlib.sha256(content).hexdigest(),"bytes":len(content),"diffID":expected,"packedLayerDigest":compressed}
                        if name in catalog_ancestors and not item.isdir():
                            raise ValueError("Non-directory ancestor of upstream Syft catalog fixture")
                        if name in catalog_expected:
                            size,sha=catalog_expected[name]
                            if name in new_catalog or not item.isfile() or item.size!=size:
                                raise ValueError("Unexpected duplicate/nonregular/size of catalog fixture")
                            content=layer.extractfile(item).read()
                            actual=hashlib.sha256(content).hexdigest()
                            if actual!=sha:raise ValueError("Upstream Syft catalog fixture bytes differ")
                            new_catalog[name]={"sha256":actual,"bytes":len(content),"diffID":expected,"packedLayerDigest":compressed}
                        if name in vendor_ancestors and not item.isdir():
                            raise ValueError("Non-directory ancestor of Go compiler source manifest")
                        if name in vendor_expected:
                            size=vendor_expected[name][0]
                            if name in new_vendors or not item.isfile() or item.size!=size:
                                raise ValueError("Invalid physical Go compiler vendor manifest")
                            new_vendors[name]=vendor_manifest_identity(name,layer.extractfile(item).read(),expected,compressed,vendor_expected)
                        if is_pip(name):
                            if item.isfile() or item.issym() or item.islnk():added_pip.add(name)
                            elif not item.isdir():deletions.append(name)
                while reader.read(1024*1024):pass
                if data is not raw:data.close()
                if "sha256:"+reader.hash.hexdigest()!=expected:raise ValueError("Actual uncompressed layer differs from ordered image diffID")
                markers={x for x in markers if not any(under(x,d) for d in deletions)}|added_os
                pip_markers={x for x in pip_markers if not any(under(x,d) for d in deletions)}|added_pip
                if any(under("lib/apk/db/installed",d) for d in deletions):apk_database=None
                if db_added:apk_database=new_db
                fixture_files={name:proof for name,proof in fixture_files.items() if not any(under(name,d) for d in deletions)}
                fixture_files.update(new_fixtures)
                catalog_files={name:proof for name,proof in catalog_files.items() if not any(under(name,d) for d in deletions)}
                catalog_files.update(new_catalog)
                vendor_files={name:proof for name,proof in vendor_files.items() if not any(under(name,d) for d in deletions)}
                vendor_files.update(new_vendors)
                graft_files={name:proof for name,proof in graft_files.items() if not any(under(name,d) for d in deletions)}
                graft_files.update(new_grafts)
                packed.append(compressed)
    result={"verifiedDiffIDs":obj["layers"],"packedLayerDigests":packed,"osMarkers":sorted(markers),"pipMarkers":sorted(pip_markers)}
    if metadata_source_scope is not None:result["historicalMetadataSourceAbsence"]=metadata_source_scope.receipt(obj,packed)
    if apk_database is not None:
        pairs=[]
        for group in apk_database.decode().strip().split("\n\n"):
            p=[line[2:] for line in group.splitlines() if line.startswith("P:")];v=[line[2:] for line in group.splitlines() if line.startswith("V:")]
            if len(p)!=1 or len(v)!=1:raise ValueError("Incomplete Alpine actual installed package row")
            pairs.append([p[0],v[0]])
        if len(pairs)!=len({p[0] for p in pairs}):raise ValueError("Duplicate Alpine installed package identity")
        result["apkDatabase"]={"sha256":hashlib.sha256(apk_database).hexdigest(),"packages":sorted(pairs)}
    if graft_expected:
        if graft_files.keys()!=graft_expected.keys():raise ValueError("Missing actual maintained Pydantic native graft or its legal descriptor")
        result["pydanticNativeGraftPhysical"]={"role":pydantic_graft_role,"files":graft_files}
    if fixture_files:result["syftHistoricalSbomFixtureFiles"]=fixture_files
    if catalog_expected:
        if catalog_files.keys()!=catalog_expected.keys():raise ValueError("Missing actual upstream Syft catalog fixture")
        result["syftHistoricalCatalogFixtureFiles"]=catalog_files
    if vendor_expected:
        if vendor_files.keys()!=vendor_expected.keys():raise ValueError("Missing actual Syft compiler vendor manifests")
        result["syftGoVendorManifests"]=vendor_files
        proof=vendor_base_archive_proof(vendor_base,obj["layers"],packed)
        base_pairs=set(zip(vendor_base["layers"],vendor_base["packedLayerDigests"],strict=True))
        if any((v["diffID"],v["packedLayerDigest"]) not in base_pairs for v in vendor_files.values()):
            raise ValueError("Go compiler vendor manifest not in exact official base layers")
        result["syftGoVendorBaseProof"]=proof
    return result


def save_image(path,ref,select_platform=True):
    help_text=output("docker","image","save","--help")
    args=["docker","image","save"]
    if select_platform and "--platform" in help_text:args+=["--platform","linux/amd64"]
    run(*args,"-o",str(path),ref)

def bind_archive(obj,archived,expected_config,expected_manifest):
    if archived["configDigest"]!=expected_config or archived["layers"]!=obj["layers"] or archived["platform"]!=obj["platform"]:
        raise ValueError("Archive config or ordered diffIDs differ")
    candidates={expected_config,expected_manifest} | {x["digest"] for x in archived["platformManifests"]}
    if obj.get("platformId",obj["id"]) not in candidates:
        raise ValueError("Inspected platform ID has no matching config/manifest proof")
    obj["configDigest"]=expected_config
    obj["expectedManifestDigest"]=expected_manifest
    obj["archiveIdentity"]=archived
    return obj

def bind_config(obj,expected_config,expected_manifest):
    if not SHA256_DIGEST.fullmatch(expected_config or "") or not SHA256_DIGEST.fullmatch(expected_manifest or ""):
        raise ValueError("Incomplete config/manifest identity")
    if obj.get("platformId",obj["id"])==expected_config:
        obj["configDigest"]=expected_config;obj["expectedManifestDigest"]=expected_manifest
        obj["identityProof"]="classic engine config; raw archive verified at scan"
        return obj
    with TemporaryDirectory() as scratch:
        archive=Path(scratch)/"image.tar"
        save_image(archive,obj["ref"])
        return bind_archive(obj,archive_identity(archive),expected_config,expected_manifest)

def bind_build_output(obj,metadata):
    config=metadata.get("containerimage.config.digest")
    root=metadata.get("containerimage.digest")
    descriptor=metadata.get("containerimage.descriptor",{})
    if not SHA256_DIGEST.fullmatch(root or "") or (descriptor and descriptor.get("digest")!=root):
        raise ValueError("Missing or contradictory BuildKit output descriptor")
    if config:
        return bind_config(obj,config,root)
    # Buildx 0.39's OCI index exporter emits the index descriptor, not the
    # selected config digest. Resolve it from the actual loaded output,
    # proving the index's raw ancestry rather than inventing a config ID.
    if descriptor.get("mediaType") not in ("application/vnd.oci.image.index.v1+json",
                                          "application/vnd.docker.distribution.manifest.list.v2+json"):
        raise ValueError("Missing config digest for a non-index BuildKit export")
    if obj["id"]!=root:raise ValueError("Loaded image is not the BuildKit index")
    with TemporaryDirectory() as scratch:
        archive=Path(scratch)/"image.tar"
        save_image(archive,obj["ref"],select_platform=False)
        actual=archive_identity(archive,root_descriptor=root)
        if not any(row["digest"]==obj.get("platformId") and root in row["ancestry"]
                   for row in actual["platformManifests"]):
            raise ValueError("Inspected platform is not under the verified BuildKit index")
        bound=bind_archive(obj,actual,actual["configDigest"],root)
        bound["buildkitIndexProof"]=actual
        bound["identityProof"]="exact BuildKit index to raw platform manifest and config"
        return bound

def registry_identity(ref,directory):
    """Read the pinned public index and selected registry platform manifest."""
    directory.mkdir(parents=True,exist_ok=True)
    repository,expected=ref.rsplit("@",1)
    def raw_manifest(reference,expected_digest,label):
        data=subprocess.check_output(["docker","buildx","imagetools","inspect","--raw",reference])
        # Only the CLI's single trailing newline may be removed, and only
        # when the remaining exact bytes match the registry descriptor.
        if raw_sha(data)!=expected_digest and data.endswith(b"\n") and raw_sha(data[:-1])==expected_digest:
            data=data[:-1]
        if raw_sha(data)!=expected_digest:raise ValueError("Registry descriptor digest mismatch")
        (directory/(label+".json")).write_bytes(data)
        return json.loads(data)
    if not SHA256_DIGEST.fullmatch(expected):raise ValueError("Unpinned registry descriptor")
    doc=raw_manifest(ref,expected,"registry-root")
    manifest_digest=expected
    if "manifests" in doc:
        found=[row for row in doc["manifests"] if row.get("platform",{}).get("os")=="linux"
               and row.get("platform",{}).get("architecture")=="amd64"]
        if len(found)!=1:raise ValueError("Ambiguous Linux/amd64 registry platform")
        manifest_digest=found[0]["digest"]
        doc=raw_manifest(repository+"@"+manifest_digest,manifest_digest,"registry-platform")
    config=doc["config"]["digest"]
    if not SHA256_DIGEST.fullmatch(config):raise ValueError("Invalid registry config digest")
    return {"rootDigest":expected,"platformManifestDigest":manifest_digest,"configDigest":config,
            "compressedLayers":[layer["digest"] for layer in doc["layers"]]}

def extends(base, child):
    return (base["platform"] == child["platform"] and bool(base["layers"])
            and child["layers"][:len(base["layers"])] == base["layers"])

def capture_images(rows,bases,metadata,lookup=image,binder=bind_build_output):
    for svc,row in rows.items():
        parents=dict(bases)
        for stage,item in row["stages"].items():
            built=metadata[item["target"]]
            obj=binder(lookup(item["tag"]),built)
            if not extends(parents[item["parent"]],obj):raise ValueError("Stage base layer identity differs")
            item["image"]=parents[stage]=obj
        built=metadata[svc]
        finals=[binder(lookup(ref),built) for ref in row["finalTags"]]
        if len({(obj["configDigest"],tuple(obj["layers"])) for obj in finals})!=1:
            raise ValueError("Final aliases are inconsistent")
        row["final"]=finals[0]
        if not extends(parents[row["finalParent"]],row["final"]):raise ValueError("Final base identity differs")
    return rows

def tar_inventory(stream,track_elf=False,jar_capture=None):
    entries = {}
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        root = None
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if not parts or member.name.startswith("/") or ".." in parts:
                raise ValueError("Unexpected payload archive path")
            root = root or parts[0]
            if parts[0] != root:
                raise ValueError("Expected one selected payload")
            key = "/".join(parts[1:]) or "."
            if key in entries:
                raise ValueError("Duplicate payload path")
            if member.isfile():
                data = archive.extractfile(member)
                h = hashlib.sha256()
                capture_jar=jar_capture is not None and member.name.endswith(".jar")
                with SpooledTemporaryFile(max_size=4*1024*1024) if capture_jar else nullcontext(None) as captured:
                    magic=data.read(4);h.update(magic);size=len(magic)
                    if capture_jar and member.size<=maven_scope.MAX_ARCHIVE:captured.write(magic)
                    for block in iter(lambda: data.read(1024 * 1024), b""):
                        h.update(block);size+=len(block)
                        if capture_jar and member.size<=maven_scope.MAX_ARCHIVE:captured.write(block)
                    if size!=member.size:raise ValueError("Incomplete actual payload bytes")
                    if capture_jar:jar_capture[key]=maven_scope.archive_row(captured,size,h.hexdigest())
                entries[key] = ["file", member.mode, h.hexdigest()]
                if track_elf:entries[key].append(magic==b"\x7fELF")
            elif member.isdir(): entries[key] = ["directory", member.mode]
            elif member.issym(): entries[key] = ["symlink", member.mode, member.linkname]
            elif member.islnk(): entries[key] = ["hardlink", member.mode, member.linkname.removeprefix(root+"/")]
            else: raise ValueError("Unexpected payload entry type")
    if not entries:
        raise ValueError("Empty payload")
    return entries

def verify_archive_export_image(expected):
    actual=image(expected["ref"])
    if any(actual[key]!=expected[key] for key in ("id","platformId","platform","layers")):
        raise ValueError("Actual immutable Maven archive image changed")


def export_inventory(image_id, location, track_elf=False, jar_capture=None, expected_image=None):
    opts=[]
    if expected_image is not None:
        if expected_image["ref"]!=image_id:raise ValueError("Maven archive export ref differs")
        verify_archive_export_image(expected_image)
        opts=["--pull","never","--platform","linux/amd64","--network","none"]
    if jar_capture is not None and expected_image is None:raise ValueError("Maven archive capture lacks measured image identity")
    cid = output("docker", "create", *opts, "--entrypoint", "/evidence-not-executed", image_id)
    if not re.fullmatch(r"[0-9a-f]{64}",cid):raise ValueError("Unexpected stopped payload inspection container")
    try:
        if expected_image is not None:
            actual=output("docker","container","inspect","--format","{{.Image}}",cid)
            if actual not in {expected_image["id"],expected_image["platformId"],expected_image["configDigest"]}:
                raise ValueError("Maven archive inspection container differs from measured image")
        with subprocess.Popen(["docker", "cp", f"{cid}:{location}", "-"], stdout=subprocess.PIPE) as proc:
            entries = tar_inventory(proc.stdout,track_elf=track_elf,jar_capture=jar_capture)
            if proc.wait(): raise RuntimeError("Payload extraction failed")
        if expected_image is not None:verify_archive_export_image(expected_image)
        return entries
    finally:
        run("docker", "rm", "-v", cid, stdout=subprocess.DEVNULL)

def collect_bound_gosu_reports(stage):
    """Read only the seven named fixed build reports, never start a container."""
    verify_archive_export_image(stage)
    cid=output("docker","create","--pull","never","--platform","linux/amd64","--network","none",
               "--entrypoint","/evidence-not-executed",stage["ref"])
    if not re.fullmatch(r"[0-9a-f]{64}",cid):raise ValueError("Unexpected stopped Gosu evidence container")
    raw={}
    try:
        actual=output("docker","container","inspect","--format","{{.Image}}",cid)
        if actual not in {stage["id"],stage["platformId"],stage["configDigest"]}:
            raise ValueError("Gosu evidence container differs from selected stage")
        for name in gosu_scope.FILES:
            with subprocess.Popen(["docker","cp",f"{cid}:/tmp/{name}","-"],stdout=subprocess.PIPE) as proc:
                with tarfile.open(fileobj=proc.stdout,mode="r|*") as archive:
                    member=archive.next()
                    if member is None or member.name!=name or not member.isfile() or member.size>16*1024*1024:
                        raise ValueError("Unexpected Gosu evidence archive member")
                    data=archive.extractfile(member).read(member.size+1)
                    if len(data)!=member.size or archive.next() is not None:
                        raise ValueError("Incomplete or extra Gosu evidence archive bytes")
                    raw[name]=data
                if proc.wait():raise ValueError("Actual Gosu evidence copy failed")
        verify_archive_export_image(stage)
        return raw
    finally:
        run("docker","rm","-v",cid,stdout=subprocess.DEVNULL)


def compare_payload(before, after):
    if any(after.get(key) != value for key, value in before.items() if key != "." or len(before)==1):
        raise ValueError("Final payload differs from the selected build stage")
    if not before.keys() <= after.keys(): raise ValueError("Copied payload incomplete")
    return {"entries": len(before), "additionalFinalEntries": len(after.keys()-before.keys()),
            "sha256": hashlib.sha256(json.dumps(before, sort_keys=True, separators=(",",":")).encode()).hexdigest()}

def extract_report(image_id, location, file):
    cid=output("docker", "create", "--entrypoint", "/evidence-not-executed",image_id)
    try:
        run("docker", "cp", f"{cid}:{location}", str(file))
        if not file.is_file() or not file.stat().st_size: raise ValueError("Empty build input report")
    finally:
        run("docker", "rm", "-v", cid, stdout=subprocess.DEVNULL)

def collect_trivy_reports(image_ref, raw):
    """Only copy fixed provenance files from the selected stopped image.

    Retain safe per-file identity or explicit incompleteness even if another
    independent source receipt is missing. No scanner process is executed.
    """
    cid=output("docker","create","--entrypoint","/evidence-not-executed",image_ref)
    records=[]
    try:
        with TemporaryDirectory(dir=raw.parent) as tmp:
            for name in TRIVY_RAW_FILES:
                archive=Path(tmp)/(name+".tar")
                dest=raw/name;status="copy-error";size=None
                try:
                    with archive.open("xb") as stream:
                        run("docker","cp",f"{cid}:/opt/scanner/provenance/{name}","-",stdout=stream,stderr=subprocess.DEVNULL)
                    status="invalid-member"
                    with tarfile.open(archive,"r:*") as tar:
                        members=tar.getmembers()
                        if (len(members)!=1 or not members[0].isfile() or PurePosixPath(members[0].name).parts!=(name,) or
                                not 0 <= members[0].size <= 512*1024*1024):
                            raise ValueError("Unexpected fixed source receipt archive member")
                        member=members[0];size=member.size
                        with tar.extractfile(member) as stream,dest.open("xb") as out:
                            for data in iter(lambda:stream.read(1024*1024),b""):out.write(data)
                        if dest.stat().st_size!=size:raise ValueError("Incomplete fixed source receipt bytes")
                    status="copied" if size else "empty"
                except (OSError,ValueError,tarfile.TarError,subprocess.CalledProcessError):
                    # Exact public filenames, coarse status and measurements only.
                    # Do not emit file contents, resolved URLs, credentials or environment.
                    size=dest.stat().st_size if dest.is_file() and not dest.is_symlink() else None
                record={"name":name,"status":status,"bytes":size}
                if status in ("copied","empty"):record["sha256"]=digest(dest)
                records.append(record)
                print(f"Trivy provenance {name} {status} bytes={size}",flush=True)
    finally:
        complete=len(records)==len(TRIVY_RAW_FILES) and all(r["status"]=="copied" for r in records)
        try:dump(raw/"collection.json",{"scope":"actual selected image, fixed public provenance paths only","complete":complete,"reports":records})
        finally:run("docker","rm","-v",cid,stdout=subprocess.DEVNULL)
    if not complete:
        incomplete=[r["name"]+":"+r["status"] for r in records if r["status"]!="copied"]
        raise ValueError("Incomplete actual Trivy provenance: "+", ".join(incomplete))
    return digest(raw/"collection.json")


def actual_maven_launcher(record, home, repository, mode):
    spec=json.loads(MAVEN_SPEC.read_bytes())
    coords=maven_tool_coordinates(record,spec,home=home,repository=repository,mode=mode)
    actual={row["path"]:row["sha256"] for row in spec["jars"]}
    return spec,actual,coords


def build(directory, compose, project):
    directory.mkdir(parents=True, exist_ok=False)
    revision = output("git", "rev-parse", "HEAD")
    plan, rows = capture_plan(json.loads(output(*compose, "build", "--print")), Path.cwd(), project, include_tools=True)
    dump(directory/"targets.json", plan)
    evidence = {"revision": revision, "tree": output("git","rev-parse","HEAD^{tree}"), "builtAt": now(),
                "docker": output("docker","version","--format","{{.Server.Version}}"),
                "buildx": output("docker","buildx","version"), "services": {k:v for k,v in rows.items() if k in RECIPES}, "tools": {name:rows[name] for name in ("syft","trivy")}, "bases": {}}
    if os.environ.get("GITHUB_ACTIONS")=="true":
        wrapper_root=(Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/wrapper-home").resolve()
        active_wrapper_home=os.environ.get("MAVEN_USER_HOME")
        active_repository=os.environ.get("CARE_MAVEN_REPOSITORY")
        expected_repository=(Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/repository").resolve()
        if (not active_repository or Path(active_repository).resolve()!=expected_repository or
                not active_wrapper_home or Path(active_wrapper_home).resolve()!=wrapper_root or
                any(os.environ.get(name) for name in ("MVNW_REPOURL","MVNW_USERNAME","MVNW_PASSWORD"))):
            raise ValueError("Hosted actual Maven wrapper is not the selected official private cache")
        tools={"java":["java","-version"],"node":["node","--version"],
               "python":["python3","--version"],"maven":["./mvnw","--version"]}
        evidence["ciToolVersions"]={name:run(*command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True).stdout.strip()
                                    for name,command in tools.items()}
        evidence["runnerImage"]={name:os.environ.get(name) for name in ("ImageOS","ImageVersion","RUNNER_OS","RUNNER_ARCH")}
    if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
        # Separate actual host glibc tree and frozen musl container build tree.
        temp=Path(os.environ["RUNNER_TEMP"])
        host_apt=temp/"care-host-apt-repair";apt_dir=directory/"host-apt";apt_dir.mkdir()
        from host_apt_sources import EVIDENCE_FILES
        status=json.loads((host_apt/"status.json").read_bytes())
        proof=json.loads((host_apt/"source-provenance.json").read_bytes())
        if (status.get("exit")!=0 or status.get("step")!="complete" or
            status.get("source")!=os.environ["GITHUB_SHA"] or status.get("run")!=os.environ["GITHUB_RUN_ID"] or
            status.get("attempt")!=os.environ["GITHUB_RUN_ATTEMPT"] or status.get("job")!=os.environ["GITHUB_JOB"]):
            raise ValueError("Actual hosted Ubuntu maintenance did not complete for this run")
        apt_names=tuple(name for name in EVIDENCE_FILES
                        if name!="apt-mirrors.txt" or proof.get("mirrorListSHA256") is not None)
        for name in apt_names:
            source=host_apt/name
            if source.is_symlink() or not source.is_file() or not source.stat().st_size:raise ValueError("Missing signed APT host remediation evidence")
            (apt_dir/name).write_bytes(source.read_bytes())
        if (digest(apt_dir/"ubuntu.sources")!=proof["originalSourceSHA256"] or
            digest(apt_dir/"selected.sources")!=proof["selectedSourceSHA256"] or
            (apt_dir/"archive-keyring.sha256").read_text("ascii").strip()!=proof["archiveKeyringSHA256"] or
            (proof.get("mirrorListSHA256") is not None and digest(apt_dir/"apt-mirrors.txt")!=proof["mirrorListSHA256"])):
            raise ValueError("Original official source or keyring identity differs")
        evidence["hostAptInputs"]={name:digest(apt_dir/name) for name in apt_names}
        node_tool=temp/"care-node-tool";active=(node_tool/"tool/bin/node").resolve()
        if Path(output("which","node")).resolve()!=active:
            raise ValueError("Hosted test Node is not the selected official executable")
        node_record=json.loads((node_tool/"node-tool.json").read_bytes())
        proof=prove_host_node(node_tool/"tool")
        if (proof!=node_record["actual"] or host_node_archive_identity(node_tool/node_record["fullArchive"]["filename"])!=node_record["fullArchive"] or
            digest(node_tool/"SHASUMS256.txt")!=NODE_MANIFEST_SHA or node_record.get("originalNpmFilesNotInstalled")!=1927 or verify_node_support(node_tool)!=node_record.get("support")):
            raise ValueError("Hosted official Node executable, manifest, ABI or mapped dependencies differ")
        (directory/"node-ci-tool.json").write_bytes((node_tool/"node-tool.json").read_bytes())
        (directory/"node-ci-SHASUMS256.txt").write_bytes((node_tool/"SHASUMS256.txt").read_bytes())
        (directory/"node-ci-core-feed.json").write_bytes((node_tool/"core-feed.json").read_bytes())
        (directory/"node-ci-release-index.json").write_bytes((node_tool/"release-index.json").read_bytes())
        evidence["ciNodeInputs"]={name:digest(directory/name) for name in ("node-ci-tool.json","node-ci-SHASUMS256.txt","node-ci-core-feed.json","node-ci-release-index.json")}
        for original,name in (("care-web-npm-actual.json","web-ci-resolved-inputs.json"),
                              ("care-web-npm-platform.json","web-ci-npm-platform.json")):
            (directory/name).write_bytes((temp/original).read_bytes())
        evidence["ciNpmInputs"]={name:digest(directory/name) for name in ("web-ci-resolved-inputs.json","web-ci-npm-platform.json")}
        maven_work=temp/"care-maven-tool";maven_record=maven_work/"maven-tool.json"
        maven=json.loads(maven_record.read_bytes());spec=json.loads(MAVEN_SPEC.read_bytes())
        home=maven_wrapper_home((maven_work/"wrapper-home").resolve(),spec)
        mode="resolve" if project.endswith("preprod-ci") else "verify"
        spec,expected_jars,coords=actual_maven_launcher(maven,home,(maven_work/"repository").resolve(),mode)
        if mode=="verify" and actual_surefire_summary(SUREFIRE_DIRECTORY)!=maven.get("surefireEvidence"):
            raise ValueError("Hosted actual Surefire reports differ from current Maven execution receipt")
        application=validate_verify_application_receipt(maven,mode)
        if mode=="verify" and application!=actual_verify_application():
            raise ValueError("Hosted actual verify application differs from Maven command-end receipt")
        verified_maven_version(evidence["ciToolVersions"]["maven"],home,spec)
        physical=physical_maven_jars(home,spec)
        archive=maven_archive_identity(maven_work/("apache-maven-"+spec["version"]+"-bin.zip"),spec)
        legal=actual_maven_legal(home,spec)
        if physical!=expected_jars or archive!=maven["archive"] or legal!=maven["launcherAndNotices"]:raise ValueError("Hosted actual Maven launcher, legal files or original archive changed")
        copy=directory/"maven-ci-tool.json";copy.write_bytes(maven_record.read_bytes())
        evidence["ciMavenLauncher"]={"name":copy.name,"sha256":digest(copy),"archive":archive,"physicalJars":physical,"launcherAndNotices":legal}
        if not project.endswith("preprod-ci"):
            temp=Path(os.environ["RUNNER_TEMP"])
            for src,name in ((temp/"care-agent-wheel-tools/installer-inputs.json","python-ci-installer-inputs.json"),
                             (temp/"care-agent-installed.json","python-ci-installer-inventory.json")):
                (directory/name).write_bytes(src.read_bytes())
            evidence["ciPythonInputs"]={name:digest(directory/name) for name in ("python-ci-installer-inputs.json","python-ci-installer-inventory.json")}
    dump(directory/"build-inputs.json", evidence)
    for ref in sorted({ref for row in rows.values() for ref in row["bases"]}):
        run("docker", "pull", "--platform", "linux/amd64", ref)
        reg=registry_identity(ref,directory/"registry-bases"/ref.rsplit(":",1)[-1])
        obj=bind_config(image(ref),reg["configDigest"],reg["platformManifestDigest"])
        if not any(value.rsplit("@",1)[-1] in (reg["rootDigest"],reg["platformManifestDigest"]) for value in obj["repoDigests"]):
            raise ValueError("Missing original registry/platform digest")
        obj["registry"]=reg
        evidence["bases"][ref]=obj
    dump(directory/"build-inputs.json", evidence)
    run("docker", "buildx", "bake", "--file",str(directory/"targets.json"),"--load",
        "--metadata-file",str(directory/"build-metadata.json"),"candidate-and-inputs")
    capture_images(rows, evidence["bases"], json.loads((directory/"build-metadata.json").read_bytes()))
    for service, row in rows.items():
        if service=="syft":
            stage=row["stages"]["build"]["image"]
            original_binary=export_inventory(stage["ref"],"/opt/syft/bin/syft")
            row["copiedPayload"]=compare_payload(original_binary,export_inventory(row["final"]["ref"],"/syft"))
            if list(original_binary)!=["."] or original_binary["."][0]!="file":raise ValueError("Unexpected actual Syft binary")
            row["binarySha256"]=original_binary["."][2]
            row["copiedLicense"]=compare_payload(export_inventory(stage["ref"],"/opt/syft/provenance/LICENSE"),export_inventory(row["final"]["ref"],"/usr/share/licenses/syft/LICENSE"))
            row["maintenanceProfile"]=syft_maintenance.PROFILE
            row["sourceHelpers"]={}
            for name,location in (("build-syft.sh","/usr/local/bin/build-syft.sh"),
                                  ("maintenance-inputs-v2.tsv","/usr/local/share/carecontinuo-syft-maintenance-v2.tsv"),
                                  ("maintenance-package-closure-v2.go.mod","/usr/local/share/maintenance-package-closure-v2.go.mod"),
                                  ("maintenance-package-closure-v2.go.sum","/usr/local/share/maintenance-package-closure-v2.go.sum")):
                actual=export_inventory(stage["ref"],location,expected_image=stage)
                expected=digest(Path("deploy/docker/syft")/name)
                if set(actual)!={"."} or actual["."][0]!="file" or actual["."][2]!=expected:
                    raise ValueError("Actual same-stage Syft maintenance source helper differs")
                row["sourceHelpers"][name]=expected
            syft_maintenance.verify_helpers(row)
            raw=directory/"syft-tool";raw.mkdir()
            for name in SYFT_RAW_FILES:
                extract_report(stage["ref"],"/opt/syft/provenance/"+name,raw/name)
            if (raw/"binary.sha256").read_text(encoding="utf8").strip().split()[0]!=row["binarySha256"]:
                raise ValueError("Raw Syft compiler output differs from actual copied binary")
            row["resolvedInputs"]={name:digest(raw/name) for name in SYFT_RAW_FILES}
            row["officialGoVendorPhysicalProof"]=go_vendor_scope.collect_proof(service,stage,lambda location: export_inventory(stage["ref"],location,expected_image=stage))
            dump(directory/"build-inputs.json",evidence)
            continue
        if service=="trivy":
            stage=row["stages"]["scanner-tools"]["image"]
            original_binary=export_inventory(stage["ref"],"/opt/scanner/bin/trivy")
            row["copiedPayload"]=compare_payload(original_binary,export_inventory(row["final"]["ref"],"/usr/local/bin/trivy"))
            if list(original_binary)!=["."] or original_binary["."][0]!="file":raise ValueError("Unexpected actual Trivy binary")
            row["binarySha256"]=original_binary["."][2]
            row["copiedLicense"]=compare_payload(export_inventory(stage["ref"],"/opt/scanner/provenance/LICENSE"),export_inventory(row["final"]["ref"],"/usr/share/licenses/trivy/LICENSE"))
            row["sourceHelpers"]={}
            for name,location in (("build-scanner.sh","/usr/local/bin/build-scanner"),("verify-module.go","/usr/local/bin/verify-module.go"),("module-materials.sh","/usr/local/bin/module-materials.sh")):
                actual=export_inventory(stage["ref"],location)
                expected=digest(Path("deploy/docker/trivy")/name)
                if list(actual)!=["."] or actual["."][0]!="file" or actual["."][2]!=expected:raise ValueError("Actual Trivy source helper differs from current source")
                row["sourceHelpers"][name]=expected
            raw=directory/"trivy-tool";raw.mkdir()
            row["provenanceCollectionSha256"]=collect_trivy_reports(stage["ref"],raw)
            row["resolvedInputs"]={name:digest(raw/name) for name in TRIVY_RAW_FILES}
            row["toolSourceProof"]=validate_trivy_raw({name:(raw/name).read_bytes() for name in TRIVY_RAW_FILES},row["binarySha256"],row["binarySha256"])
            row["officialGoVendorPhysicalProof"]=go_vendor_scope.collect_proof(service,stage,lambda location: export_inventory(stage["ref"],location,expected_image=stage))
            dump(directory/"build-inputs.json",evidence)
            continue
        stage_name, src, dst = PAYLOADS[service]
        stage = row["stages"][stage_name]["image"]
        # For the agent, obtain actual ELF magic from the same export bytes
        # used by the existing copied-payload hash check, with no second pull.
        api_application_archives={} if service=="api" else None
        before_payload=export_inventory(stage["ref"],src,track_elf=service in {"agent","postgres"},jar_capture=api_application_archives,
            expected_image=stage if service in {"api","postgres"} else None)
        after_payload=export_inventory(row["final"]["ref"],dst,track_elf=service in {"agent","postgres"},
            expected_image=row["final"] if service in {"api","postgres"} else None)
        row["copiedPayload"]=compare_payload(before_payload,after_payload)
        stage_name, path = REPORTS[service]
        name = service + "-resolved-inputs" + Path(path).suffix
        extract_report(row["stages"][stage_name]["image"]["ref"],path,directory/name)
        row["resolvedInputs"] = {"name":name, "sha256":digest(directory/name)}
        if service=="api":
            raw=directory/"api-maven-tool.json"; spec=json.loads(MAVEN_SPEC.read_bytes())
            home=maven_wrapper_home(Path("/app/build-inputs/maven-tool/wrapper-home"),spec)
            extract_report(stage["ref"],"/app/build-inputs/maven-tool/maven-tool.json",raw)
            maven=json.loads(raw.read_bytes())
            spec,expected_jars,coords=actual_maven_launcher(maven,home,Path("/app/build-inputs/maven-tool/repository"),"package")
            physical={};launcher_archives={}
            for folder in ("boot","lib"):
                captured={}
                actual=export_inventory(stage["ref"],str(home/folder),jar_capture=captured,expected_image=stage)
                launcher_archives.update({folder+"/"+relative:value for relative,value in captured.items()})
                for rel,item in actual.items():
                    if item[0] not in ("file","directory"):raise ValueError("Unexpected linked Maven launcher stage input")
                    if item[0]=="file" and rel.endswith(".jar"):
                        physical[folder+"/"+rel]=item[2]
            if physical!=expected_jars:raise ValueError("Actual same-stage Maven launcher JAR bytes differ")
            with TemporaryDirectory(dir=directory) as tmp:
                archive_name="apache-maven-"+spec["version"]+"-bin.zip"
                archive=Path(tmp)/archive_name
                extract_report(stage["ref"],"/app/build-inputs/maven-tool/"+archive_name,archive)
                actual_archive=maven_archive_identity(archive,spec)
            if actual_archive!=maven["archive"]:raise ValueError("Actual stage Maven publisher archive differs")
            legal={}
            with TemporaryDirectory(dir=directory) as tmp:
                for i,name in enumerate(spec["launcherAndNotices"]):
                    path=Path(tmp)/str(i);extract_report(stage["ref"],str(home/name),path)
                    legal[name]={"bytes":path.stat().st_size,"sha256":digest(path)}
            if legal!=spec["launcherAndNotices"] or legal!=maven["launcherAndNotices"]:raise ValueError("Actual stage Maven launcher/legal files differ")
            repository="/app/build-inputs/maven-tool/repository"
            inputs=(directory/row["resolvedInputs"]["name"]).read_text(encoding="utf8").splitlines()
            recorded=maven_artifact_map(inputs,repository)
            repository_archives={}
            actual=export_inventory(stage["ref"],repository,jar_capture=repository_archives,expected_image=stage)
            if any(item[0] not in ("file","directory") for item in actual.values()):
                raise ValueError("Unexpected linked file in the actual isolated Maven build repository")
            physical_repository={relative:item[2] for relative,item in actual.items() if item[0]=="file" and relative.endswith((".jar",".pom"))}
            if recorded!=physical_repository:raise ValueError("Maven artifact inventory does not match actual same-stage physical repository")
            row["mavenResolvedPhysical"]={"repository":repository,"count":len(recorded),"sha256":maven_artifact_map_digest(recorded),"configDigest":stage["configDigest"]}
            row["mavenLauncher"]={"name":raw.name,"sha256":digest(raw),"archive":actual_archive,"physicalJars":physical,"launcherAndNotices":legal}
            if set(api_application_archives)!={"."} or before_payload["."][2]!=after_payload["."][2]:
                raise ValueError("Missing same-build actual copied Maven application JAR")
            row["mavenApplicationArchiveSHA256"]=before_payload["."][2]
            archive_binding={"mode":"package","revision":revision,"builderConfigDigest":stage["configDigest"],"builderOrderedDiffIDs":stage["layers"],
                             "finalConfigDigest":row["final"]["configDigest"],"finalOrderedDiffIDs":row["final"]["layers"],"copiedPayload":row["copiedPayload"]}
            row["mavenArchiveScope"]=maven_scope.scope_report(repository_archives,launcher_archives,api_application_archives["."],
                expected_repository={k:v for k,v in recorded.items() if k.endswith(".jar")},expected_launcher=physical,
                application_sha=row["mavenApplicationArchiveSHA256"],binding=archive_binding)
        if service=="web":
            platform=directory/"web-npm-platform.json"
            extract_report(row["stages"][stage_name]["image"]["ref"],"/app/npm-platform.json",platform)
            row["npmPlatform"]={"name":platform.name,"sha256":digest(platform)}
        if service=="agent":
            extra=directory/"agent-installer-inputs.json"
            extract_report(row["stages"][stage_name]["image"]["ref"],"/app/build-tools/installer-inputs.json",extra)
            row["pythonInstallerInputs"]={"name":extra.name,"sha256":digest(extra)}
            installer=json.loads(extra.read_bytes())
            row["pythonNativePhysical"]=verify_native_archives(installer["nativeWheelEvidence"],
                installer["actualSelectedWheels"],"musl",before_payload,after_payload)
            legal_before=export_inventory(stage["ref"],"/app/third-party/jiter",expected_image=stage)
            legal_after=export_inventory(row["final"]["ref"],"/app/third-party/jiter",expected_image=row["final"])
            expected_legal=jiter.verified_legal_payload()
            for actual in (legal_before,legal_after):
                if any(item[0] not in ("file","directory") for item in actual.values()) or {path:item[2] for path,item in actual.items() if item[0]=="file"}!=expected_legal:
                    raise ValueError("Actual maintained Jiter source/NOTICE payload differs")
            if legal_before.keys()!=legal_after.keys():raise ValueError("Final maintained Jiter notice paths differ")
            row["maintainedJiterLegalPhysical"]={"files":len(expected_legal),
                "sourceIndexSHA256":jiter.SOURCE_INDEX_SHA,
                "expectedFileMapSHA256":hashlib.sha256(json.dumps(expected_legal,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
                "builderConfigDigest":stage["configDigest"],"finalConfigDigest":row["final"]["configDigest"],
                "copiedPayload":compare_payload(legal_before,legal_after)}
            legal_before=export_inventory(stage["ref"],"/app/third-party/pydantic-core",expected_image=stage)
            legal_after=export_inventory(row["final"]["ref"],"/app/third-party/pydantic-core",expected_image=row["final"])
            expected_legal=pydantic_native.verified_legal_payload()
            for actual in (legal_before,legal_after):
                if any(item[0] not in ("file","directory") for item in actual.values()) or {path:item[2] for path,item in actual.items() if item[0]=="file"}!=expected_legal:
                    raise ValueError("Actual maintained Pydantic source/NOTICE payload differs")
            if legal_before.keys()!=legal_after.keys():raise ValueError("Final maintained Pydantic notice paths differ")
            row["maintainedPydanticLegalPhysical"]={"files":len(expected_legal),
                "sourceIndexSHA256":pydantic_native.SOURCE_INDEX_SHA,
                "expectedFileMapSHA256":hashlib.sha256(json.dumps(expected_legal,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
                "builderConfigDigest":stage["configDigest"],"finalConfigDigest":row["final"]["configDigest"],
                "copiedPayload":compare_payload(legal_before,legal_after)}
        if service=="postgres":
            extra=directory/"gosu-build-info.txt"
            extract_report(row["stages"][stage_name]["image"]["ref"],"/tmp/gosu-build-info",extra)
            row["linkedGoBuildInfoSha256"]=digest(extra)
            raw_gosu=collect_bound_gosu_reports(stage)
            row["gosuActualDependencyAndELFScope"]=gosu_scope.proof(raw_gosu,
                source_locks={name:digest(Path("deploy/docker/postgres")/name) for name in ("go.mod","go.sum")},
                before=before_payload,after=after_payload,builder=stage,final=row["final"],build_info=extra.read_bytes())
            row["copiedGosuLicense"]=compare_payload(
                export_inventory(row["stages"][stage_name]["image"]["ref"],"/src/LICENSE"),
                export_inventory(row["final"]["ref"],"/usr/share/licenses/gosu/LICENSE"))
        dump(directory/"build-inputs.json", evidence)
    print("Build inputs and copied payloads bound to",revision,flush=True)

def package_rows(data):
    rows=data.get("Results")
    if not isinstance(rows,list):raise ValueError("Missing result rows")
    rows=[x for x in rows if x.get("Target") and x.get("Class") in ("os-pkgs","lang-pkgs")]
    if not any(isinstance(x.get("Packages"),list) and len(x["Packages"]) for x in rows):
        raise ValueError("No actual nonempty package analysis")
    return rows

def finding_counts(data):
    package_rows(data)
    counts=dict.fromkeys(SEVERITIES,0)
    for row in data["Results"]:
        for finding in row.get("Vulnerabilities") or []:
            counts[finding["Severity"].upper()]+=1
    return counts

def syft_catalog_evidence(report,obj):
    """Bind exact raw finding identities to physical source descriptors only.

    A finding without an attributable file path remains explicitly unresolved;
    a shared layer and matching catalog text cannot establish reporter UID ownership.
    Nothing here changes findings, risk disposition, or the release gate.
    """
    expected=syft_catalog_expected(); archive=obj.get("archiveCoverage",{})
    actual=archive.get("syftHistoricalCatalogFixtureFiles",{})
    layers=archive.get("verifiedDiffIDs",[]);packed=archive.get("packedLayerDigests",[])
    if layers!=obj["layers"] or len(layers)!=len(packed) or actual.keys()!=expected.keys():
        raise ValueError("Missing actual Syft catalog layer identity")
    layer_pairs=set(zip(layers,packed,strict=True))
    for path,(size,sha) in expected.items():
        row=actual[path]
        if row.get("sha256")!=sha or row.get("bytes")!=size or (row.get("diffID"),row.get("packedLayerDigest")) not in layer_pairs:
            raise ValueError("Unbound actual Syft catalog fixture")
    bound=[];unknown=[];unattributed=[]
    requests_paths={root+SYFT_REQUESTS_FIXTURE for root in SYFT_APK_FIXTURE_ROOTS}
    for row in report["Results"]:
        packages=row.get("Packages",[])
        for finding in row.get("Vulnerabilities") or []:
            identifier=finding.get("PkgIdentifier",{});uid=identifier.get("UID"); purl=identifier.get("PURL")
            explicit=finding.get("PkgPath");target=row.get("Target"); path=explicit or target
            relevant=path in expected or any((path or "").startswith(root) for root in SYFT_APK_FIXTURE_ROOTS)
            request_candidate=purl==SYFT_REQUESTS_PURL and not explicit and path not in expected
            if not relevant and not request_candidate:continue
            base={"findingId":finding.get("VulnerabilityID"),"uid":uid,"purl":purl,
                  "package":finding.get("PkgName"),"version":finding.get("InstalledVersion"),
                  "type":row.get("Type"),"target":target,"reportedPath":explicit,"layer":finding.get("Layer",{})}
            matches=[p for p in packages if uid and p.get("Identifier",{}).get("UID")==uid]
            if len(matches)!=1 or not purl or not base["findingId"]:
                unattributed.append({**base,"reason":"missing or ambiguous raw package UID/PURL"});continue
            pkg=matches[0]
            if (pkg.get("Identifier",{}).get("PURL")!=purl or pkg.get("Name")!=base["package"] or
                    pkg.get("Version")!=base["version"] or pkg.get("Layer",{})!=base["layer"]):
                unattributed.append({**base,"reason":"raw package coordinate/layer mismatch"});continue
            pair=(base["layer"].get("DiffID"),base["layer"].get("Digest"))
            if request_candidate:
                matching_paths=sorted(p for p in requests_paths if (actual[p]["diffID"],actual[p]["packedLayerDigest"])==pair)
                unknown.append({**base,"possibleDescriptorPaths":matching_paths,"packageReportedPath":pkg.get("FilePath"),
                                "reason":"report lacks attributable source path; UID ownership unknown"});continue
            if path not in actual or (actual[path]["diffID"],actual[path]["packedLayerDigest"])!=pair or (
                    explicit and pkg.get("FilePath")!=explicit) or (not explicit and pkg.get("FilePath") not in (None,"",path)):
                unattributed.append({**base,"reason":"source path/actual layer attribution differs"});continue
            bound.append({**base,"physicalPath":path,"pathEvidence":"package-and-finding" if explicit else "report-target",
                          **actual[path],"disposition":"not decided; independent applicability review required"})
    return {"scope":"Original findings retained; physical descriptor identity only, no applicability clearance",
            "physicallyBound":bound,"requestDescriptorsWithoutPath":unknown,"unattributed":unattributed,
            "completeAttribution":not (unknown or unattributed)}


PYDANTIC_GRAFT_PURL="pkg:apk/alpine/libgcc@15.2.0-r5?arch=x86_64"
PYDANTIC_GRAFT_DISPLAY_NAMES=frozenset(("libgcc",pydantic_native.BUNDLED_LIBGCC,Path(pydantic_native.BUNDLED_LIBGCC).name))


def pydantic_graft_purl(value):
    # Compare package/version/architecture and the exact known Alpine source line, not separator or qualifier order.
    if not isinstance(value,str):return False
    try:
        u=urlsplit(value);q=parse_qsl(u.query,strict_parsing=True,keep_blank_values=True)
        if u.scheme!="pkg" or u.netloc or u.fragment or unquote(u.path)!="apk/alpine/libgcc@15.2.0-r5" or len(q)!=len(dict(q)):return False
        p=dict(q)
        return (set(p)<={"arch","distro","upstream"} and p.get("arch","x86_64")=="x86_64"
                and ("distro" not in p or re.fullmatch(r"alpine-3\.24(?:\.[0-9]+)?",p["distro"]) is not None)
                and p.get("upstream","gcc")=="gcc")
    except (TypeError,ValueError):return False


def actual_pydantic_bundled_descriptor(obj,extra,packages,components,installed_version):
    archive=obj.get("archiveCoverage",{});graft=archive.get("pydanticNativeGraftPhysical")
    expected=pydantic_graft_expected();pairs=set(zip(archive.get("verifiedDiffIDs",[]),archive.get("packedLayerDigests",[])))
    if (not isinstance(graft,dict) or graft.get("role") not in ("agent:build","agent:final")
            or archive.get("verifiedDiffIDs")!=obj["layers"] or len(archive.get("packedLayerDigests",[]))!=len(obj["layers"])
            or set(graft.get("files",{}))!=set(expected)):return None
    actual=graft["files"]
    if any((r.get("bytes"),r.get("sha256"))!=expected[name] or (r.get("diffID"),r.get("packedLayerDigest")) not in pairs for name,r in actual.items()):return None
    if len(extra)!=1:return None
    n,v=next(iter(extra))
    if n not in PYDANTIC_GRAFT_DISPLAY_NAMES or v!="15.2.0-r5":return None
    rows=[p for p in packages if (p.get("Name"),installed_version(p))==(n,v)]
    if len(rows)!=1 or not pydantic_graft_purl(rows[0].get("Identifier",{}).get("PURL")):return None
    reports=[c for c in components if pydantic_graft_purl(c.get("purl"))]
    if len(reports)!=1 or reports[0].get("name") not in PYDANTIC_GRAFT_DISPLAY_NAMES or reports[0].get("version")!=v:return None
    physical_pairs={(r["diffID"],r["packedLayerDigest"]) for r in actual.values()}
    layer=rows[0].get("Layer") or {};rp=(layer.get("DiffID"),layer.get("Digest"))
    # A scanner may not independently emit a layer for an imported SBOM component.
    # Exact image identity, complete root DB, unique matching PURL and both actual
    # physically verified public descriptor/native member bytes still bind this role.
    if any(rp) and rp not in physical_pairs:return None
    props=reports[0].get("properties",[])
    d=[p.get("value") for p in props if p.get("name")=="aquasecurity:trivy:LayerDiffID"]
    p=[p.get("value") for p in props if p.get("name")=="aquasecurity:trivy:LayerDigest"]
    if (d or p) and (len(d)!=1 or len(p)!=1 or (d[0],p[0]) not in physical_pairs):return None
    return {"coordinate":["libgcc","15.2.0-r5"],"purl":PYDANTIC_GRAFT_PURL,"role":"actual wheel-bundled native source-bound library, not root APK installation","nativeMemberSHA256":pydantic_native.NATIVE[pydantic_native.BUNDLED_LIBGCC][1],"supplementalDescriptorSHA256":pydantic_native.NATIVE_GRAFT_SBOM_SHA,"rawLayerReported":bool(any(rp)),"sbomLayerReported":bool(d and p)}


def verify_image_reports(report,sbom,obj,*,diagnostic=None):
    """The fields follow Trivy's JSON and CycloneDX report schema."""
    diagnostic={} if diagnostic is None else diagnostic
    diagnostic["phase"]="image-identity"
    metadata=report.get("Metadata",{})
    if metadata.get("ImageID")!=obj["configDigest"] or metadata.get("DiffIDs")!=obj["layers"]:
        raise ValueError("Scanner report config/diffIDs differ from verified archive")
    diagnostic["phase"]="package-inventory"
    rows=package_rows(report)
    packages={cls:[item for row in rows if row.get("Class")==cls for item in row.get("Packages",[])]
              for cls in ("os-pkgs","lang-pkgs")}
    if metadata.get("OS"):
        if not metadata["OS"].get("Family") or not metadata["OS"].get("Name") or not packages["os-pkgs"]:
            raise ValueError("OS image without identified and measured operating system packages")
    elif (packages["os-pkgs"] or not packages["lang-pkgs"] or
          obj.get("archiveCoverage",{}).get("osMarkers")!=[] or
          obj.get("archiveCoverage",{}).get("verifiedDiffIDs")!=obj["layers"]):
        raise ValueError("No OS metadata without actual selected layer evidence of absent OS markers")
    diagnostic["phase"]="sbom-identity"
    props=sbom.get("metadata",{}).get("component",{}).get("properties",[])
    def values(key):
        return [x.get("value") for x in props if x.get("name")=="aquasecurity:trivy:"+key]
    if values("ImageID")!=[obj["configDigest"]] or Counter(values("DiffID"))!=Counter(obj["layers"]):
        raise ValueError("SBOM identity differs from verified archive")
    components=sbom.get("components",[])
    if not components:raise ValueError("Empty component list")
    available={(c.get("name"),c.get("version")) for c in components}
    def installed_version(package):
        version=package.get("Version","")
        release=package.get("Release")
        epoch=package.get("Epoch")
        if release and not version.endswith("-"+str(release)):version+="-"+str(release)
        if epoch not in (None,0,"0","") and not version.startswith(str(epoch)+":"):version=str(epoch)+":"+version
        return version
    graft_descriptor=None;graft_raw_coordinate=None
    if metadata.get("OS",{}).get("Family")=="alpine":
        actual={tuple(p) for p in obj.get("archiveCoverage",{}).get("apkDatabase",{}).get("packages",[])}
        reported={(p["Name"],installed_version(p)) for p in packages["os-pkgs"]}
        diagnostic.update({"rootCount":len(actual),"reportedCount":len(reported),"extraCount":len(reported-actual),"missingCount":len(actual-reported)})
        if actual and actual<=reported and reported-actual and obj.get("archiveCoverage",{}).get("pydanticNativeGraftPhysical"):
            diagnostic["phase"]="bundled-descriptor"
            graft_descriptor=actual_pydantic_bundled_descriptor(obj,reported-actual,packages["os-pkgs"],components,installed_version)
            diagnostic["bundledMatched"]=graft_descriptor is not None
            if graft_descriptor is not None:graft_raw_coordinate=next(iter(reported-actual))
    diagnostic["phase"]="component-set"
    if any((p.get("Name"),installed_version(p))!=graft_raw_coordinate and (p.get("Name"),installed_version(p)) not in available for p in packages["os-pkgs"]):
        raise ValueError("Operating-system scan and SBOM component sets disagree")
    coverage={"osPackages":len(packages["os-pkgs"]),"languagePackages":len(packages["lang-pkgs"]),
              "sbomComponents":len(components),"metadataConfigDigest":metadata["ImageID"]}
    if metadata.get("OS",{}).get("Family")=="alpine":
        actual={tuple(p) for p in obj.get("archiveCoverage",{}).get("apkDatabase",{}).get("packages",[])}
        reported={(p["Name"],installed_version(p)) for p in packages["os-pkgs"]}
        diagnostic["phase"]="root-apk-coverage"
        if not actual or not actual<=reported:
            raise ValueError("Alpine scan omitted actual selected-layer APK database packages")
        extra=reported-actual
        if extra and graft_descriptor is not None:
            coverage.update({"osPackages":len(actual),"reportedOSPackageDescriptors":len(reported),"bundledNativeAPKDescriptors":[graft_descriptor],"findingScope":"All scanner findings retained; actual bundled native component separated from installed root APK roster"})
        elif extra:
            diagnostic["phase"]="bundled-descriptor" if obj.get("archiveCoverage",{}).get("pydanticNativeGraftPhysical") else "foreign-descriptors"
            fixture_expected={root+relative:sha for root in SYFT_APK_FIXTURE_ROOTS for relative,sha in SYFT_APK_FIXTURE_FILES.items()}
            fixture_actual=obj.get("archiveCoverage",{}).get("syftHistoricalSbomFixtureFiles",{})
            # Only the exact known upstream Syft build-tag and four historical
            # descriptors may differ from the root APK database. Any absent,
            # altered, foreign or unbound input is still incomplete coverage.
            if (not re.fullmatch(r"carecontinuo-[a-z0-9-]+-evidence-syft-build:local",obj.get("ref", "")) or
                    extra!=set(SYFT_APK_FIXTURE_PURLS) or fixture_actual.keys()!=fixture_expected.keys() or
                    any(fixture_actual[name].get("sha256")!=sha or not fixture_actual[name].get("bytes") or
                        fixture_actual[name].get("diffID") not in obj["layers"] for name,sha in fixture_expected.items())):
                raise ValueError("Unexpected Alpine packages beyond actual root APK database")
            foreign=[]
            for package in packages["os-pkgs"]:
                coordinate=(package["Name"],installed_version(package))
                if coordinate not in extra:continue
                purl=SYFT_APK_FIXTURE_PURLS[coordinate];layer=package.get("Layer",{})
                diffid=layer.get("DiffID");packed=layer.get("Digest")
                if (package.get("Identifier",{}).get("PURL")!=purl or not any(
                      row["diffID"]==diffid and row["packedLayerDigest"]==packed for row in fixture_actual.values()) or not any(
                      c.get("purl")==purl and {("aquasecurity:trivy:LayerDiffID",diffid),("aquasecurity:trivy:LayerDigest",packed)}<=
                      {(p.get("name"),p.get("value")) for p in c.get("properties",[])} for c in components)):
                    raise ValueError("Unbound historical Syft fixture package descriptor")
                foreign.append({"purl":purl,"diffID":diffid,"packedLayerDigest":packed})
            if len(foreign)!=len(extra):raise ValueError("Duplicate historical Syft package descriptors")
            coverage.update({"osPackages":len(actual),"reportedOSPackageDescriptors":len(reported),
                             "foreignHistoricalSbomDescriptors":foreign,
                             "findingScope":"All original report findings retained; root installed coverage separated only"})
    if syft_build_subject(obj):coverage["historicalCatalogEvidence"]=syft_catalog_evidence(report,obj)
    diagnostic["phase"]="complete"
    return coverage

def scan_image(folder, obj, scanner, cache, vendor_base=None, pydantic_graft_role=None):
    folder.mkdir()
    result={"image":obj,"scanner":scanner,"at":now(),"status":"incomplete"}
    try:
        with TemporaryDirectory(dir=folder) as temp:
            archive=Path(temp)/"image.tar"
            save_image(archive,obj["ref"])
            bind_archive(obj,archive_identity(archive),obj["configDigest"],obj["expectedManifestDigest"])
            result["archiveSha256"]=digest(archive)
            obj["archiveCoverage"]=verify_saved_layers(archive,obj,vendor_base,pydantic_graft_role)
            cmd=["docker","run","--rm","--network","none","--user","0:0","-e","TRIVY_CACHE_DIR=/root/.cache/trivy","-v",cache+":/root/.cache/trivy",
                 "--mount",f"type=bind,source={Path(temp).resolve()},target=/input,readonly",
                 "--mount",f"type=bind,source={folder.resolve()},target=/reports",scanner["ref"]]
            common=["image","--input","/input/image.tar","--offline-scan","--skip-db-update","--skip-java-db-update"]
            run(*cmd,*common,"--scanners","vuln","--list-all-pkgs","--format","json","--output","/reports/vulnerabilities.json")
            report=json.loads((folder/"vulnerabilities.json").read_bytes())
            result["findings"]=finding_counts(report)
            run(*cmd,*common,"--format","cyclonedx","--output","/reports/sbom.json")
            sbom=json.loads((folder/"sbom.json").read_bytes())
            result["reportSha256"]=digest(folder/"vulnerabilities.json")
            result["sbomSha256"]=digest(folder/"sbom.json")
            result["coverageDiagnostic"]={}
            result["coverage"]=verify_image_reports(report,sbom,obj,diagnostic=result["coverageDiagnostic"])
            result["status"]="measured"
    except (subprocess.CalledProcessError,OSError,ValueError,KeyError) as error:
        result["errorCategory"]=type(error).__name__
    finally:
        dump(folder/"identity.json",result)
    return result

def maven_artifact_map(lines,repository):
    base=str(repository).rstrip("/");artifacts={}
    if not base.startswith("/") or ".." in PurePosixPath(base).parts:raise ValueError("Unexpected actual Maven repository")
    for line in lines:
        sha,sep,relative=line.partition("  "+base+"/")
        parts=PurePosixPath(relative).parts
        if (not sep or not re.fullmatch(r"[0-9a-f]{64}",sha) or not parts or relative.startswith("/") or
                any(p in (".","..") for p in parts) or str(PurePosixPath(relative))!=relative or
                not relative.endswith((".jar",".pom")) or relative in artifacts):
            raise ValueError("Missing, malformed or duplicate actual Maven artifact fingerprint")
        artifacts[relative]=sha
    if not artifacts:raise ValueError("Empty physical Maven artifact inventory")
    return artifacts


def maven_artifact_map_digest(artifacts):
    return hashlib.sha256(json.dumps(artifacts,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


def maven_inventory(lines,repository="/root/.m2/repository"):
    coords=set();base=str(repository).rstrip("/")
    if not base.startswith("/") or ".." in PurePosixPath(base).parts:raise ValueError("Unexpected actual Maven repository")
    pattern=re.compile(r"^[0-9a-f]{64}  "+re.escape(base)+r"/(.+)/([^/]+)/([^/]+)/[^/]+\.(jar|pom)$")
    for line in lines:
        match=pattern.fullmatch(line)
        if not match:raise ValueError("Malformed Maven build artifact inventory")
        group,artifact,version,_=match.groups()
        group=group.replace("/",".")
        if not all(re.fullmatch(r"[\w.\-+]+",x) for x in (group,artifact,version)):
            raise ValueError("Unexpected Maven coordinate")
        coords.add((group+":"+artifact,version))
    if not coords:raise ValueError("Empty Maven inventory")
    return sorted(coords)

def osv_query(queries, file):
    if not queries:raise ValueError("No dependency coverage")
    merged=[{} for q in queries];pages=[];completed=set()
    try:
        for start in range(0,len(queries),80):
            pending=[(i,queries[i]) for i in range(start,min(start+80,len(queries)))];page_count=0
            while pending:
                page_count+=1
                if page_count>50:raise ValueError("Official advisory pagination did not terminate")
                batch=[q for _,q in pending]
                req=urllib.request.Request("https://api.osv.dev/v1/querybatch",data=json.dumps({"queries":batch}).encode(),headers={"Content-Type":"application/json"})
                with urllib.request.urlopen(req,timeout=90) as response:
                    if response.geturl()!="https://api.osv.dev/v1/querybatch" or response.status!=200:raise ValueError("Unexpected official advisory response endpoint")
                    raw=response.read(4*1024*1024+1)
                if len(raw)>4*1024*1024 or not raw:raise ValueError("Invalid official advisory response size")
                pages.append({"queryIndices":[i for i,_ in pending],"queries":batch,"responseBase64":base64.b64encode(raw).decode()})
                answer=json.loads(raw)
                if set(answer)!={"results"} or len(answer["results"])!=len(pending):raise ValueError("Incomplete OSV response")
                following=[]
                for (index,q),row in zip(pending,answer["results"],strict=True):
                    if not isinstance(row,dict) or set(row)-{"vulns","next_page_token"} or not isinstance(row.get("vulns",[]),list):raise ValueError("Unexpected advisory result schema")
                    known={x["id"] for x in merged[index].get("vulns",[])}
                    for finding in row.get("vulns",[]):
                        if not isinstance(finding,dict) or not isinstance(finding.get("id"),str) or not finding["id"]:raise ValueError("Missing advisory identity")
                        if finding["id"] not in known:merged[index].setdefault("vulns",[]).append(finding);known.add(finding["id"])
                    token=row.get("next_page_token")
                    if token:
                        if not isinstance(token,str) or len(token)>8192 or token==q.get("page_token"):raise ValueError("Invalid advisory continuation")
                        following.append((index,{**queries[index],"page_token":token}))
                    else:completed.add(index)
                pending=following
    finally:
        dump(file,{"at":now(),"queries":queries,"responses":merged,"originalPages":pages,"complete":len(completed)==len(queries)})
    if len(completed)!=len(queries):raise ValueError("Incomplete official advisory coverage")
    return sum(len(row.get("vulns",[])) for row in merged)

def dependency_queries(ecosystem, pairs):
    result=[]
    for name,version in sorted(set(pairs)):
        if not isinstance(name,str) or not isinstance(version,str) or not name or not version:
            raise ValueError("Incomplete package identity")
        result.append({"package":{"ecosystem":ecosystem,"name":name},"version":version})
    return result

def checked_npm(tree_path,platform_path,lock_path,expected_libc,reports,scope):
    platform=json.loads(platform_path.read_bytes())
    if platform.get("lockSha256")!=digest(lock_path) or platform.get("libc")!=expected_libc or not re.fullmatch(r"v24\.\d+\.\d+",platform.get("nodeVersion","")):
        raise ValueError("Actual npm platform, Node version or build lock identity differs")
    raw=json.loads(tree_path.read_bytes());lock=json.loads(lock_path.read_bytes())
    if raw.get("schema")!="care-physical-npm-lock-v1" or raw.get("lockSha256")!=digest(lock_path) or raw.get("platform")!=platform:
        raise ValueError("Expected actual physical installed npm lock evidence")
    evidence,_=npm_graph_plan(lock,platform)
    for key in ("actualPaths","declaredOnlyPaths","selectedGraphExclusions"):
        if raw.get(key)!=evidence[key]:raise ValueError("Physical installed graph differs from exact npm lock plan")
    entries={row["path"]:row for row in raw["packages"]}
    if len(entries)!=len(raw["packages"]) or sorted(entries)!=evidence["actualPaths"]:
        raise ValueError("Actual installed paths/metadata missing")
    # Every actually extracted registry package, file identity and bin target
    # must agree with the original physical lock. This is not an invented npm ls.
    desired={};total_files=0
    root=lock["packages"][""]
    direct=set(root.get("dependencies",{}))|set(root.get("devDependencies",{}))
    for path,row in entries.items():
        locked=lock["packages"][path];name=path.rsplit("node_modules/",1)[1]
        if row["name"]!=(locked.get("name") or name) or row["version"]!=locked["version"] or row["artifact"]["integrity"]!=locked["integrity"] or not row["artifact"]["url"].startswith("https://registry.npmjs.org/") or row["artifact"]["url"].split("registry.npmjs.org/",1)[1]!=locked["resolved"].split("/",3)[3]:
            raise ValueError("Actual official npm package identity differs")
        md=row["dependencyMetadata"]
        if any((md.get(k) or {})!=(locked.get(k) or {}) for k in ("dependencies","optionalDependencies","peerDependencies","peerDependenciesMeta","engines")) or any((md.get(k) or [])!=(locked.get(k) or []) for k in ("os","cpu","libc")):
            raise ValueError("Actual installed package dependency/platform metadata differs")
        if locked.get("license") and row.get("license")!=locked["license"]:raise ValueError("Actual installed license differs")
        expected_bin=locked.get("bin") or {}
        if isinstance(expected_bin,str):expected_bin={name.rsplit("/",1)[-1]:expected_bin}
        expected_bin={k:v.removeprefix("./") for k,v in expected_bin.items()}
        if row.get("bin")!=expected_bin:raise ValueError("Installed package's executable map differs")
        filemap={f["path"]:f for f in row["files"]};total_files+=len(filemap)
        if len(filemap)!=len(row["files"]) or "package.json" not in filemap or any(not re.fullmatch(r"[a-f0-9]{64}",f["sha256"]) or f["bytes"]<0 for f in filemap.values()):
            raise ValueError("Actual file inventory missing or invalid")
        alias_paths=set()
        for alias in row.get("normalizedMemberAliases",[]):
            key=alias["path"];members=alias["members"]
            if (key in alias_paths or key not in filemap or len(members)<2 or len(set(members))!=len(members) or
                alias.get("sha256")!=filemap[key]["sha256"] or alias.get("bytes")!=filemap[key]["bytes"] or not isinstance(alias.get("mode"),int)):
                raise ValueError("Invalid canonical package member alias receipt")
            for member in members:
                parts=PurePosixPath(member).parts
                if member.startswith("/") or ".." in parts or "\\" in member or "/".join(parts)!=row["archiveRoot"]+"/"+key:
                    raise ValueError("Published member alias does not resolve to one canonical path")
            alias_paths.add(key)
        context=path.rsplit("/node_modules/",1)[0]+"/node_modules" if "/node_modules/" in path else "node_modules"
        for command,entry in expected_bin.items():
            link=context+"/.bin/"+command;priority=context=="node_modules" and name in direct
            prev=desired.get(link)
            if prev and prev[2]==priority:raise ValueError("Ambiguous actual executable link")
            if prev and prev[2]:continue
            target=posixpath.relpath(path+"/"+entry,posixpath.dirname(link))
            desired[link]=(target,filemap[entry]["sha256"],priority)
    links={x["path"]:(x["target"],x["targetSha256"]) for x in raw["binLinks"]}
    if len(links)!=len(raw["binLinks"]) or links!={k:v[:2] for k,v in desired.items()}:
        raise ValueError("Actual physical executable links differ from lock")
    evidence["actualFileCount"]=total_files;evidence["actualBinLinkCount"]=len(links)
    evidence["actualTreeSha256"]=digest(tree_path);evidence["actualPlatformSha256"]=digest(platform_path)
    evidence["lockSha256"]=platform["lockSha256"];evidence["nodeVersion"]=platform["nodeVersion"]
    dump(reports/(scope+"-coverage.json"),evidence)
    return evidence

def npm_subset(queries, raw, raw_path, out):
    # The full npm lock's actual OSV response includes both installed-platform
    # sets. Reuse it only with exact coordinate matching and original raw SHA.
    def key(q):return (q["package"]["ecosystem"],q["package"]["name"],q["version"])
    positions={key(q):i for i,q in enumerate(raw["queries"])}
    if len(positions)!=len(raw["queries"]) or len(raw["responses"])!=len(positions) or not raw.get("complete"):
        raise ValueError("Incomplete or ambiguous official npm lock response")
    indices=[positions[key(q)] for q in queries]
    rows=[raw["responses"][i] for i in indices]
    dump(out,{"at":raw["at"],"reusedFrom":raw_path.name,"sourceReportSha256":digest(raw_path),
              "sourceIndices":indices,"queries":queries,"responses":rows,"complete":len(rows)==len(queries)})
    return sum(len(row.get("vulns",[])) for row in rows)


def go_packages(value):
    decoder=json.JSONDecoder()
    packages=[]
    while value.strip():
        data,index=decoder.raw_decode(value.lstrip())
        value=value.lstrip()[index:]
        if not data.get("Main"):
            dep=data.get("Replace",data)
            if not dep.get("Version") or not dep.get("Path"):
                raise ValueError("Unbound Go module")
            packages.append((dep["Path"],dep["Version"]))
    return packages

def python_name(name):
    return re.sub(r"[-_.]+","-",name).lower()

def python_packages(data):
    return [(python_name(x["name"]),x["version"]) for x in data]

def checked_python_installer(file,inventory,group):
    data=json.loads(file.read_bytes())
    lock=Path("agent/uv.lock");project=Path("agent/pyproject.toml")
    if (data.get("group")!=group or data.get("lockSha256")!="sha256:"+digest(lock) or
        data.get("projectSha256")!="sha256:"+digest(project) or
        data.get("actualInventorySha256")!="sha256:"+digest(inventory) or data.get("environment",{}).get("sys_platform")!="linux"):
        raise ValueError("Actual wheel installer evidence differs from expected lock/project/platform")
    actual=set(python_packages(json.loads(inventory.read_bytes())))
    selected={(python_name(row["name"]),row["version"]) for row in data["actualSelectedWheels"]}
    if selected!=actual or len(selected)!=len(data["actualSelectedWheels"]):
        raise ValueError("Actual installed Python coordinates disagree with selected wheels")
    declared=tomllib.loads(lock.read_text(encoding="utf8"))["package"]
    registry={(python_name(row["name"]),row["version"]):row for row in declared if row["source"]=={"registry":"https://pypi.org/simple"}}
    derivative_count=0
    pydantic_count=0
    for row in data["actualSelectedWheels"]:
        if row["name"]=="jiter" and jiter.is_selected(row):
            if group!="runtime":raise ValueError("Unexpected maintained Jiter in CI glibc role")
            jiter.origin(registry[("jiter",jiter.UPSTREAM_VERSION)])
            jiter.cargo_coordinates()
            derivative_count+=1
        elif row["name"]=="pydantic-core" and pydantic_native.is_selected(row):
            if group!="runtime":raise ValueError("Unexpected maintained Pydantic in CI glibc role")
            pydantic_native.origin(registry[("pydantic-core",pydantic_native.UPSTREAM_VERSION)])
            pydantic_native.cargo_coordinates()
            pydantic_count+=1
        else:
            if "maintenanceDerivation" in row:raise ValueError("Unexpected maintained Python distribution")
            candidates=registry[(python_name(row["name"]),row["version"])]["wheels"]
            if not any(w["hash"]==row["sha256"] and w["url"]==row["url"] and w["size"]==row["size"] for w in candidates):
                raise ValueError("Actual wheel identity is not in lock")
    if derivative_count!=int(group=="runtime") or pydantic_count!=int(group=="runtime"):
        raise ValueError("Formal musl runtime must contain exactly the maintained Jiter and Pydantic derivatives")
    tools={(python_name(row["name"]),row["version"]) for row in data["toolchain"]}
    if tools!={("installer","1.1.0"),("packaging","26.3")} or len(data["toolchain"])!=len(tools):
        raise ValueError("Unexpected actual wheel installer tool chain")
    abi="musl" if group=="runtime" else "glibc"
    _,native,coords=verify_native_selected(data["nativeWheelEvidence"],data["actualSelectedWheels"],abi)
    coverage={"inputSHA256":digest(file),"abi":abi,"wheels":[
        {"name":x["name"],"version":x["version"],"wheelSha256":x["wheelSha256"],
         **({"maintenanceDerivation":x["maintenanceDerivation"]} if "maintenanceDerivation" in x else {}),
         "nativeMembers":x["nativeMembers"],"publisherDocuments":[
          {k:d[k] for k in ("member","bytes","sha256","cargoDeclarations","documentRole") if k in d}
          for d in x["publisherDocuments"]]}
         for x in data["nativeWheelEvidence"]["wheels"] if x["nativeMembers"]],
        "nativeELFs":len(native),"publisherCargoCoordinates":coords,
        "unboundBundledNativeMembers":unbound_bundled_members(data["nativeWheelEvidence"]),
        "role":"Actual installed ELF and RECORD-bound Cargo declarations (upstream or explicitly maintained derivative); not independent linker proof. Extra bundled ELF origins remain incomplete until independently bound to their actual versions and advisory scope."}
    return sorted(actual),sorted(registry),sorted(tools),coverage


def host_maven_inventory(repo,file):
    if repo.is_symlink() or not repo.is_dir():raise ValueError("Missing actual private Maven repository")
    rows=[]
    for extension in ("jar","pom"):
        for path in repo.rglob("*."+extension):
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(repo.resolve()):raise ValueError("Unexpected resolved Maven artifact")
            rows.append(digest(path)+"  "+path.as_posix())
    file.write_text("\n".join(sorted(rows))+"\n",encoding="utf8")
    return maven_inventory(rows,repo.as_posix())

def parse_json_records(text):
    decoder=json.JSONDecoder();result=[]
    while text.strip():
        row,index=decoder.raw_decode(text.lstrip());text=text.lstrip()[index:];result.append(row)
    return result


def syft_tool_coordinates(directory,reports):
    raw=directory/"syft-tool";record=json.loads((directory/"build-inputs.json").read_bytes())["tools"]["syft"]
    if {name:digest(raw/name) for name in SYFT_RAW_FILES}!=record["resolvedInputs"]:
        raise ValueError("Same-Bake Syft source evidence differs")
    source=json.loads((raw/"official-source.json").read_bytes());patch=json.loads((raw/"xnet-source.json").read_bytes())
    if (source.get("Path"),source.get("Version"),source.get("Sum"),source.get("Origin",{}).get("Hash"))!=("github.com/anchore/syft","v1.58.0","h1:5kkSfVrbJLKl0KjjgPnGNVFN7JLdXM//ACTHuzucBjk=","0849d9ac0695f61ecbfa508ae7371db90d35ddea") or (patch.get("Path"),patch.get("Version"),patch.get("Sum"))!=("golang.org/x/net","v0.64.0","h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM="):
        raise ValueError("Syft official source/patch identity differs")
    syft_maintenance.verify_helpers(record)
    pins=syft_maintenance.read_pins()
    if syft_maintenance.validate_package_closure((raw/"go.mod").read_bytes(),(raw/"go.sum").read_bytes(),(raw/"original-go.sum").read_bytes()) is not True:
        raise ValueError("Actual complete Syft package lock not retained")
    version_bytes=(raw/"version.txt").read_text(encoding="utf8")
    if not re.search(r"(?<![A-Za-z0-9.-])"+re.escape(syft_maintenance.PROFILE)+r"(?![A-Za-z0-9.-])",version_bytes):
        raise ValueError("Actual Syft maintenance executable profile differs")
    original=json.loads((raw/"original-go-mod.json").read_bytes());patched=json.loads((raw/"patched-go-mod.json").read_bytes())
    def selected_module(row):
        if row.get("Main"):return None
        if row.get("Replace"):raise ValueError("Unexpected actual Syft selected module replacement")
        resolved=row
        if resolved.get("Error") or not resolved.get("Path") or not resolved.get("Version"):
            raise ValueError("Unbound Syft dependency")
        return (resolved["Path"],resolved["Version"].removeprefix("v"))
    selected_list=[p for row in parse_json_records((raw/"selected-modules.json").read_text(encoding="utf8")) if (p:=selected_module(row))]
    download_rows=parse_json_records((raw/"module-downloads.json").read_text(encoding="utf8"))
    download_list=[p for row in download_rows if (p:=selected_module(row))]
    selected,downloads=set(selected_list),set(download_list)
    if (len(selected_list)!=len(selected) or len(download_list)!=len(downloads) or not selected or selected!=downloads or
            any(not row.get("Sum") or not row.get("GoModSum") or row.get("Error") for row in download_rows)):
        raise ValueError("Incomplete selected Syft download identity")
    maintenance=syft_maintenance.validate_requirements(original,patched,selected,(raw/"module-graph.txt").read_text(encoding="utf8"),pins)
    def package_modules(name):
        modules=set()
        for line in (raw/name).read_text(encoding="utf8").splitlines():
            fields=line.split("\t")
            if len(fields)==1:continue # stdlib package
            if len(fields)==3 and fields[1]=="github.com/anchore/syft" and not fields[2]:continue # main module
            if len(fields)!=3 or not fields[2]:raise ValueError("Unknown Syft actual package/module provenance")
            modules.add((fields[1],fields[2].removeprefix("v")))
        return modules
    compiled=package_modules("compiled-packages.txt");tests=package_modules("test-packages.txt")
    linked=set()
    info=(raw/"build-info.txt").read_text(encoding="utf8").splitlines()
    if not info or not info[0].endswith("go1.27.5"):raise ValueError("Actual Syft compiled Go version differs")
    for line in info:
        fields=line.split("\t")
        if line.startswith("\tdep\t"):
            if len(fields)<5 or not fields[4].startswith("h1:"):raise ValueError("Unbound actual linked Syft module")
            linked.add((fields[2],fields[3].removeprefix("v")))
        if line.startswith("\t=>\t"):raise ValueError("Unexpected actual compiled Syft module replacement")
    if not compiled or not linked or not linked<=compiled<=selected or not tests<=selected or ("golang.org/x/net","0.64.0") not in linked:
        raise ValueError("Syft compiled, test, linked, selected module coverage differs")
    # Snapshot actual pre-exhaustive cache ZIPs as additional provenance.
    # Go escapes upper-case module path characters with ! + lowercase.
    def decode_go(value):return re.sub(r"!([a-z])",lambda m:m[1].upper(),value)
    physical=set()
    for line in (raw/"actual-module-zips.txt").read_text(encoding="utf8").splitlines():
        match=re.fullmatch(r"\./(.+)/@v/(v[^/]+)\.zip",line)
        if not match:raise ValueError("Unknown actual downloaded Syft cache path")
        physical.add((decode_go(match[1]),match[2].removeprefix("v")))
    def material_inventory(name):
        rows={}
        for line in (raw/name).read_text(encoding="utf8").splitlines():
            match=re.fullmatch(r"([0-9a-f]{64})  \./(.+)/@v/(v[^/]+)\.(zip|mod|info)",line)
            if not match or any(p in ("", ".", "..") for p in match[2].split("/")):
                raise ValueError("Unexpected Syft physical module-file identity")
            key=(decode_go(match[2]),match[3].removeprefix("v"),match[4])
            if key in rows:raise ValueError("Duplicate Syft physical module file")
            rows[key]=match[1]
        if not rows:raise ValueError("Empty Syft physical module-file inventory")
        return rows
    actual_before=material_inventory("actual-module-materials.txt")
    actual_after=material_inventory("actual-module-materials-after-audit.txt")
    audit_material=material_inventory("audit-module-materials.txt")
    if (actual_before!=actual_after or actual_before.items()-audit_material.items() or
            {key[:2] for key in actual_before if key[2]=="zip"}!=physical or
            any((module,version,kind) not in audit_material for module,version in downloads for kind in ("zip","mod","info"))):
        raise ValueError("Actual Syft compiler cache changed or exhaustive publisher audit lacks physical inputs")
    if syft_maintenance.validate_download_pins(download_rows,actual_before,audit_material,pins) is not True:
        raise ValueError("Incomplete actual Syft maintenance pin verification")
    origins={("github.com/anchore/syft","1.58.0")}
    if not linked<=physical or not physical<=selected|origins:
        # Never hide an earlier downloaded old/nonselected component. It stays
        # in the raw build cache and must be measured independently as well.
        if not linked<=physical:raise ValueError("Actual linked Syft package material was not identified")
    actual_material_coordinates={key[:2] for key in actual_before}
    audit_material_coordinates={key[:2] for key in audit_material}
    actual_metadata={key[:2] for key in actual_before if key[2] in ("mod","info")}
    audit_metadata={key[:2] for key in audit_material if key[2] in ("mod","info")}
    audit_zips={key[:2] for key in audit_material if key[2]=="zip"}
    # The actual module resolver may traverse old, nonselected descriptors.
    # Even a physically present .mod/.info without a ZIP is in the original
    # advisory query. It is a distinct role, not proof of compiled code or
    # a reason to suppress any finding.
    combined=selected|actual_material_coordinates|audit_material_coordinates|origins|{("stdlib","1.27.5")}
    if (raw/"binary.sha256").read_text(encoding="utf8").strip().split()[0]!=record["binarySha256"]:raise ValueError("Syft exact binary evidence changed")
    summary={"source":sorted(origins),"binarySha256":record["binarySha256"],"selected":sorted(selected),"compiled":sorted(compiled),"tests":sorted(tests),"linked":sorted(linked),
             "actualDownloadBeforeAudit":sorted(physical),"additionalVerifiedDownloadForAudit":sorted(audit_zips-physical),
             "actualMetadataCoordinates":sorted(actual_metadata),"actualMetadataOnly":sorted(actual_material_coordinates-physical),
             "isolatedAuditMetadataCoordinates":sorted(audit_metadata),"isolatedAuditMetadataOnly":sorted(audit_material_coordinates-audit_zips),
             "actualModuleFiles":len(actual_before),"isolatedAuditModuleFiles":len(audit_material),
             "actualCacheUnchangedByIndependentAudit":True,
             "maintenanceCandidate":{**maintenance,"manifestSHA256":syft_maintenance.MANIFEST_SHA256,"actualPinArchiveModInfoVerified":True,"actualReviewedPackageClosureLockRetained":True},
             "allAdvisoryCoordinates":sorted(combined),"rawSha256":record["resolvedInputs"]}
    dump(reports/"syft-tool-coverage.json",summary)
    return sorted(combined)


def trivy_tool_coordinates(directory,reports):
    raw=directory/"trivy-tool"
    record=json.loads((directory/"build-inputs.json").read_bytes())["tools"]["trivy"]
    collection=json.loads((raw/"collection.json").read_bytes())
    expected=[{"name":name,"status":"copied","bytes":(raw/name).stat().st_size,"sha256":digest(raw/name)} for name in TRIVY_RAW_FILES]
    if digest(raw/"collection.json")!=record["provenanceCollectionSha256"] or not collection.get("complete") or collection.get("reports")!=expected or any(not r["bytes"] for r in expected):
        raise ValueError("Actual Trivy completeness receipt differs")
    inputs={name:(raw/name).read_bytes() for name in TRIVY_RAW_FILES}
    if {name:digest(raw/name) for name in TRIVY_RAW_FILES}!=record["resolvedInputs"]:
        raise ValueError("Same-Bake Trivy source evidence differs")
    summary=validate_trivy_raw(inputs,record["binarySha256"],record["binarySha256"])
    if summary!=record["toolSourceProof"]:raise ValueError("Actual Trivy source proof changed")
    roles=trivy_module_roles(inputs)
    (reports/"trivy-tool-roles.json").write_bytes(roles)
    dump(reports/"trivy-tool-coverage.json",summary)
    pairs,_=trivy_module_coordinates(inputs)
    return [(name,version.removeprefix("v")) for name,version in pairs]


def risk_context(policy,record,preprod):
    # Only public Git object headers; never private event fields. PR logic is
    # unchanged. Formal main/dispatch uses the separately exact reviewed scope.
    event,ref=os.environ.get("GITHUB_EVENT_NAME"),os.environ.get("GITHUB_REF")
    pr=event=="pull_request" and ref=="refs/pull/35/merge"
    candidate=event in {"push","workflow_dispatch"} and ref=="refs/heads/main" and isinstance(policy.get("formalReleaseScope"),dict)
    if not (pr or candidate):return None
    def header(commit):
        return output("git","cat-file","commit",commit).split("\n\n",1)[0].splitlines()
    def parents(commit,lines):
        return [commit]+[line.removeprefix("parent ") for line in lines if line.startswith("parent ")]
    try:
        merge=parents(record["revision"],header(record["revision"]))
        src=header(merge[2]) if len(merge)==3 else []
        source=parents(merge[2],src) if src else []
        formal=None
        if candidate:
            trees=[line.removeprefix("tree ") for line in src if line.startswith("tree ")]
            if len(trees)!=1:return None
            formal={"sourceTree":trees[0],"pomSHA256":digest(Path("pom.xml"))}
    except (subprocess.CalledProcessError,OSError,ValueError):return None
    return accepted_risk.bind_context(policy,os.environ,record,merge,source,preprod=preprod,formal=formal)

def current_idp_deployment_role(compose,cid,public_source_hashes):
    """Only structural facts for this exact running synthetic IDP and Web.
    Read no realm bytes, secret mount source, environment, or network addresses.
    """
    project=output("docker","inspect","--format",'{{index .Config.Labels "com.docker.compose.project"}}',cid)
    names=output("docker","inspect","--format",'{{range $k, $_ := .NetworkSettings.Networks}}{{println $k}}{{end}}',cid).splitlines()
    only_identity=False
    if project=="carecontinuo-preprod-ci" and names==[project+"_identity"]:
        metadata=output("docker","network","inspect","--format",
            '{{.Internal}} {{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.network"}}',names[0])
        only_identity=metadata=="true "+project+" identity"
    configured=json.loads(output("docker","inspect","--format","{{json .HostConfig.PortBindings}}",cid))
    published=json.loads(output("docker","inspect","--format","{{json .NetworkSettings.Ports}}",cid))
    no_direct=not configured and not any((published or {}).values())
    expected_realm=realm_generation.current_ci_source(Path.cwd(),public_source_hashes)
    template=realm_generation.exact_mount_template(expected_realm[0] if expected_realm is not None else None)
    exact_realm=False
    if template is not None:
        exact_realm=output("docker","inspect","--format",template,cid)=="true"
        # Recheck the same fixed generated file metadata after inspecting
        # the actual running container; never follow/read another source.
        exact_realm=exact_realm and realm_generation.current_ci_source(Path.cwd(),public_source_hashes)==expected_realm
    webids=output(*compose,"ps","-q","web").splitlines()
    loopback=False
    if len(webids)==1:
        ports=json.loads(output("docker","inspect","--format","{{json .NetworkSettings.Ports}}",webids[0]))
        actual=ports.get("8443/tcp") or []
        nginx_source=json.dumps(str(Path("deploy/preprod/nginx.conf").resolve()))
        # Preserve the prior exact public nginx mount requirement. Return
        # booleans only, never print an unexpected mounted Source.
        mount=output("docker","inspect","--format",
            '{{range .Mounts}}{{if eq .Destination "/etc/nginx/conf.d/default.conf"}}{{println (and (eq .Type "bind") (eq .RW false) (eq .Source '+nginx_source+'))}}{{end}}{{end}}',webids[0])
        loopback=(len(actual)==1 and actual[0].get("HostIp")=="127.0.0.1" and
                  actual[0].get("HostPort")=="18443" and
                  all(not value for key,value in ports.items() if key!="8443/tcp") and
                  mount=="true")
    return {"onlyInternalIdentityNetwork":only_identity,"noDirectPublishedPorts":no_direct,
            "exactReadOnlyRealmMount":exact_realm,"webLoopbackOnly":loopback}


def resolved_dependencies(directory, reports, preprod, actual_syft_vendor_coordinates, risk_policy, risk_context):
    queries={}
    build_record=json.loads((directory/"build-inputs.json").read_bytes())
    api_build=build_record["services"]["api"]
    repo_path="/app/build-inputs/maven-tool/repository"
    raw_maven=(directory/"api-resolved-inputs.sha256").read_text(encoding="utf8").splitlines()
    maven_stage_artifacts=maven_artifact_map(raw_maven,repo_path)
    if api_build.get("mavenResolvedPhysical")!={"repository":repo_path,"count":len(maven_stage_artifacts),"sha256":maven_artifact_map_digest(maven_stage_artifacts),
            "configDigest":api_build["stages"]["build"]["image"]["configDigest"]}:
        raise ValueError("Current Maven advisory inventory is not the same-stage physical repository")
    queries["maven-build"]=dependency_queries("Maven",maven_inventory(raw_maven,repo_path))
    maven_stage=build_record["services"]["api"]["mavenLauncher"]
    maven_file=directory/"api-maven-tool.json"
    spec=json.loads(MAVEN_SPEC.read_bytes())
    home=maven_wrapper_home(Path("/app/build-inputs/maven-tool/wrapper-home"),spec)
    maven=json.loads(maven_file.read_bytes())
    spec,expected_jars,maven_coords=actual_maven_launcher(maven,home,Path("/app/build-inputs/maven-tool/repository"),"package")
    if (maven_stage["name"]!=maven_file.name or digest(maven_file)!=maven_stage["sha256"] or
            maven_stage["physicalJars"]!=expected_jars or maven_stage["archive"]!=maven["archive"] or maven_stage["launcherAndNotices"]!=maven["launcherAndNotices"]):
        raise ValueError("Actual same-stage Maven startup proof changed")
    maven_stage_realms=verify_maven_realms(maven,"package",(directory/"api-resolved-inputs.sha256").read_text(encoding="utf8").splitlines())
    queries["maven-launcher"]=dependency_queries("Maven",maven_coords)
    stage_scope=api_build["mavenArchiveScope"]
    archive_binding={"mode":"package","revision":build_record["revision"],"builderConfigDigest":api_build["stages"]["build"]["image"]["configDigest"],
                     "builderOrderedDiffIDs":api_build["stages"]["build"]["image"]["layers"],"finalConfigDigest":api_build["final"]["configDigest"],
                     "finalOrderedDiffIDs":api_build["final"]["layers"],"copiedPayload":api_build["copiedPayload"]}
    actual_stage_scope=maven_scope.scope_report(stage_scope["repositoryArchives"],stage_scope["launcherArchives"],stage_scope["application"],
        expected_repository={k:v for k,v in maven_stage_artifacts.items() if k.endswith(".jar")},expected_launcher=expected_jars,
        application_sha=api_build["mavenApplicationArchiveSHA256"],binding=archive_binding)
    if stage_scope!=actual_stage_scope:raise ValueError("Actual same-stage Maven archive scope changed")
    queries["maven-build"]=dependency_queries("Maven",maven_scope.advisory_coordinates(maven_inventory(raw_maven,repo_path),actual_stage_scope))
    archive_gaps=int(not stage_scope["physicalArchiveCoverageComplete"]);ci_archive_scope=None
    lock=Path("web/package-lock.json")
    npm=checked_npm(directory/"web-resolved-inputs.json",directory/"web-npm-platform.json",
                    lock,"musl",reports,"npm-build")
    queries["npm-build"]=dependency_queries("npm",npm["actualPackages"])
    queries["npm-lock"]=dependency_queries("npm",npm["declaredLockPackages"])
    native_file=directory/"agent-installer-inputs.json"
    agent_record=build_record["services"]["agent"]
    if agent_record["pythonInstallerInputs"]!={"name":native_file.name,"sha256":digest(native_file)} or agent_record["resolvedInputs"]!={"name":"agent-resolved-inputs.json","sha256":digest(directory/"agent-resolved-inputs.json")}:
        raise ValueError("Actual stage wheel installer identity differs")
    runtime,python_lock,tools,native_runtime=checked_python_installer(native_file,
            directory/"agent-resolved-inputs.json","runtime")
    physical=agent_record["pythonNativePhysical"]
    if physical["matchedNativeELFs"]!=native_runtime["nativeELFs"] or physical["publisherCargoCoordinates"]!=len(native_runtime["publisherCargoCoordinates"]) or physical["matchedNativeEvidenceFiles"]<=physical["matchedNativeELFs"]:
        raise ValueError("Missing actual native final payload binding")
    legal=agent_record["maintainedJiterLegalPhysical"]
    expected_legal=jiter.verified_legal_payload()
    if (legal["files"]!=len(expected_legal) or legal["sourceIndexSHA256"]!=jiter.SOURCE_INDEX_SHA or
        legal["expectedFileMapSHA256"]!=hashlib.sha256(json.dumps(expected_legal,sort_keys=True,separators=(",",":")).encode()).hexdigest() or
        legal["builderConfigDigest"]!=agent_record["stages"]["build"]["image"]["configDigest"] or
        legal["finalConfigDigest"]!=agent_record["final"]["configDigest"] or legal["copiedPayload"]["additionalFinalEntries"]!=0):
        raise ValueError("Missing actual maintained Jiter final source/NOTICE bytes")
    legal=agent_record["maintainedPydanticLegalPhysical"]
    expected_legal=pydantic_native.verified_legal_payload()
    if (legal["files"]!=len(expected_legal) or legal["sourceIndexSHA256"]!=pydantic_native.SOURCE_INDEX_SHA or
        legal["expectedFileMapSHA256"]!=hashlib.sha256(json.dumps(expected_legal,sort_keys=True,separators=(",",":")).encode()).hexdigest() or
        legal["builderConfigDigest"]!=agent_record["stages"]["build"]["image"]["configDigest"] or
        legal["finalConfigDigest"]!=agent_record["final"]["configDigest"] or legal["copiedPayload"]["additionalFinalEntries"]!=0):
        raise ValueError("Missing actual maintained Pydantic final source/NOTICE bytes")
    native_scopes={"runtime":native_runtime}
    queries["python-runtime"]=dependency_queries("PyPI",runtime)
    queries["python-lock"]=dependency_queries("PyPI",python_lock)
    # Keep local distribution identity and original PyPI lock advisory scope
    # separate; also audit the exact current Jiter build/test dependency lock.
    queries["jiter-maintained-locked-source"]=dependency_queries("crates.io",jiter.cargo_coordinates())
    queries["python-toolchain"]=dependency_queries("PyPI",tools)
    queries["go-build"]=dependency_queries("Go",go_packages(
        (directory/"postgres-resolved-inputs.json").read_text(encoding="utf-8")))
    syft_source=syft_tool_coordinates(directory,reports)
    # The actual official Go compiler source tree is independently measured in
    # the same Syft build image, not inferred from application executable deps.
    syft_coverage=reports/"syft-tool-coverage.json"
    syft_summary=json.loads(syft_coverage.read_bytes())
    syft_summary["actualOwnGoVendorCoordinates"]=sorted(actual_syft_vendor_coordinates)
    syft_summary["actualGoCompilerCoordinate"]=["toolchain","1.27.5"]
    complete_syft=set(syft_source)|actual_syft_vendor_coordinates|{("toolchain","1.27.5")}
    syft_summary["completeSourceAndCompilerVendorAdvisoryCoordinates"]=sorted(complete_syft)
    dump(syft_coverage,syft_summary)
    queries["syft-tool"]=dependency_queries("Go",complete_syft)
    queries["trivy-tool"]=dependency_queries("Go",trivy_tool_coordinates(directory,reports))
    # Only the single-purpose CI runner's dependency repository is in scope;
    # never enumerate a user's global Maven cache in a local acceptance run.
    if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
        node_receipt=json.loads((directory/"node-ci-tool.json").read_bytes())
        node_proof=json.loads((directory/"build-inputs.json").read_bytes())["ciNodeInputs"]
        if {name:digest(directory/name) for name in node_proof}!=node_proof or node_receipt["support"]["coreFeedSha256"]!=digest(directory/"node-ci-core-feed.json") or node_receipt["support"]["officialReleaseIndexSha256"]!=digest(directory/"node-ci-release-index.json"):
            raise ValueError("Actual selected host Node release/core-source evidence differs")
        host=node_receipt["actual"];distro=host["distribution"]
        actual_libraries={(p["source"],p["sourceVersion"]) for row in host["dynamicLibraries"] for p in row.get("installedPackages",[])}
        if distro!={"id":"ubuntu","version":"26.04"} or not actual_libraries:raise ValueError("Missing exact intended Node host mapped library source identities")
        apt=json.loads((directory/"build-inputs.json").read_bytes())["hostAptInputs"]
        if {name:digest(directory/"host-apt"/name) for name in apt}!=apt:raise ValueError("Actual signed host remediation report changed")
        sources={(row[2],row[3]) for line in (directory/"host-apt/after.tsv").read_text(encoding="utf8").splitlines() if (row:=line.split("\t")) and len(row)==4}
        if len(sources)!=1 or not sources<=actual_libraries or next(iter(sources))[0]!="glibc":raise ValueError("Signed APT updated package source does not match the actually mapped runtime")
        queries["node-host-os"]=dependency_queries("Ubuntu:"+distro["version"]+":LTS",actual_libraries)
        # Official Node core advisory evidence covers the exact publisher
        # release. Separately measure embedded JS packages with known npm
        # coordinate names declared by the actual executable at runtime.
        runtime=host["runtime"]["versions"]
        names={"acorn":"acorn","acorn_import_attributes":"acorn-import-attributes","amaro":"amaro","cjs_module_lexer":"cjs-module-lexer","undici":"undici"}
        # Node v24.24.0 reports native merve rather than the old JS cjs-module-lexer key.
        # Query other recognized JS components only when actual process.versions reports them.
        if not {"acorn","undici"}<=set(runtime):raise ValueError("Expected actual Node embedded JavaScript versions missing")
        queries["node-embedded-npm"]=dependency_queries("npm",[(package,runtime[key]) for key,package in names.items() if key in runtime])
        ci_npm=checked_npm(directory/"web-ci-resolved-inputs.json",directory/"web-ci-npm-platform.json",
                           lock,"glibc",reports,"npm-ci")
        if ci_npm["declaredLockPackages"]!=npm["declaredLockPackages"]:
            raise ValueError("Hosted and build-stage npm locks differ")
        queries["npm-ci"]=dependency_queries("npm",ci_npm["actualPackages"])
        ci_repository=(Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/repository").resolve()
        if Path(os.environ.get("CARE_MAVEN_REPOSITORY", "")).resolve()!=ci_repository:
            raise ValueError("Missing actual isolated Maven repository mapping")
        queries["maven-ci"]=dependency_queries("Maven",host_maven_inventory(
            ci_repository,reports/"maven-ci-artifacts.sha256"))
        ci_maven=build_record["ciMavenLauncher"]
        ci_file=directory/"maven-ci-tool.json"
        ci_spec=json.loads(MAVEN_SPEC.read_bytes())
        ci_home=maven_wrapper_home((Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/wrapper-home").resolve(),ci_spec)
        ci_receipt=json.loads(ci_file.read_bytes())
        ci_spec,ci_expected,ci_coords=actual_maven_launcher(ci_receipt,ci_home,ci_repository,"resolve" if preprod else "verify")
        if (ci_maven["name"]!=ci_file.name or digest(ci_file)!=ci_maven["sha256"] or ci_maven["physicalJars"]!=ci_expected
                or ci_maven["archive"]!=ci_receipt["archive"] or ci_maven["archive"]!=maven_stage["archive"]
                or ci_maven["launcherAndNotices"]!=ci_receipt["launcherAndNotices"] or ci_maven["launcherAndNotices"]!=maven_stage["launcherAndNotices"] or ci_coords!=maven_coords):
            raise ValueError("Actual hosted and same-Bake Maven startup identities differ")
        ci_artifact_lines=(reports/"maven-ci-artifacts.sha256").read_text(encoding="utf8").splitlines()
        ci_maven_realms=verify_maven_realms(ci_receipt,"resolve" if preprod else "verify",ci_artifact_lines)
        ci_artifacts=maven_artifact_map(ci_artifact_lines,ci_repository.as_posix())
        ci_jars={k:v for k,v in ci_artifacts.items() if k.endswith(".jar")}
        # Only this job's private isolated repository, verified official launcher
        # and actual verify-mode application JAR. No user/global cache or raw
        # class bytes are retained. Resolve-only preproduction has no host app.
        ci_repository_archives={name:maven_scope.host_archive(ci_repository/name,ci_repository,sha) for name,sha in ci_jars.items()}
        ci_launcher_archives={name:maven_scope.host_archive(ci_home/name,ci_home,sha) for name,sha in ci_expected.items()}
        app_proof=validate_verify_application_receipt(ci_receipt,"resolve" if preprod else "verify")
        ci_app=None if preprod else maven_scope.host_archive(Path.cwd()/app_proof["path"],Path.cwd()/"target",app_proof["sha256"])
        if not preprod and ci_app["bytes"]!=app_proof["bytes"]:
            raise ValueError("Actual host verify archive length differs from Maven command-end receipt")
        ci_archive_scope=maven_scope.scope_report(ci_repository_archives,ci_launcher_archives,ci_app,expected_repository=ci_jars,
            expected_launcher=ci_expected,application_sha=None if preprod else app_proof["sha256"],
            binding={"mode":"resolve" if preprod else "verify","revision":build_record["revision"],"mavenReceiptSHA256":digest(ci_file),
                     "actualVerifyApplication":app_proof,"repositoryFingerprintSHA256":maven_artifact_map_digest(ci_artifacts)})
        archive_gaps+=int(not ci_archive_scope["physicalArchiveCoverageComplete"])
        queries["maven-ci"]=dependency_queries("Maven",maven_scope.advisory_coordinates(maven_inventory(ci_artifact_lines,ci_repository.as_posix()),ci_archive_scope))
        # Query the exactly identical verified launcher artifact once; its host
        # and builder physical evidence remain separate. Realm scans stay separate.
        if not preprod:
            py=Path("agent/.venv/bin/python")
            if not py.is_file():raise ValueError("Missing test environment")
            names=output(str(py),"-c",
                         "import importlib.metadata as m,json;print(json.dumps([{'name':x.metadata['Name'],'version':x.version} for x in m.distributions()]))")
            (reports/"python-ci-installed.json").write_text(names+"\n",encoding="utf-8")
            ci_file=directory/"python-ci-installer-inputs.json"
            ci_inventory=directory/"python-ci-installer-inventory.json"
            if build_record["ciPythonInputs"]!={p.name:digest(p) for p in (ci_file,ci_inventory)}:
                raise ValueError("Actual host wheel installer identity differs")
            ci,ci_lock,ci_tools,native_ci=checked_python_installer(ci_file,ci_inventory,"dev")
            host_installer=json.loads(ci_file.read_bytes())
            native_ci["currentHostPhysical"]=verify_native_host(host_installer["nativeWheelEvidence"],
                host_installer["actualSelectedWheels"],"glibc",Path("agent/.venv"))
            native_scopes["ci"]=native_ci
            if ci_lock!=python_lock or ci_tools!=tools or set(ci)!=set(python_packages(json.loads(names))):
                raise ValueError("Actual CI Python dependency tree or toolchain changed")
            queries["python-ci"]=dependency_queries("PyPI",ci)
    native_union={tuple(pair) for scope in native_scopes.values() for pair in scope["publisherCargoCoordinates"]}
    queries["python-native-wheel"]=dependency_queries("crates.io",native_union)
    incomplete_native=sum(len(scope["unboundBundledNativeMembers"]) for scope in native_scopes.values())
    dump(reports/"python-native-wheel-coverage.json",{"scopes":native_scopes,
        "queriedPublisherCargoCoordinates":sorted(native_union),"incompleteBundledNativeMembers":incomplete_native})
    expected={"maven-build":{"org.springframework:spring-webmvc","org.springframework.boot:spring-boot-starter-webmvc"},
              "npm-build":{"vue","vite"},"python-runtime":{"fastapi","openai","pydantic"},
              "go-build":{"github.com/moby/sys/user","golang.org/x/sys"},"syft-tool":{"github.com/anchore/syft","golang.org/x/net","stdlib"},
              "trivy-tool":{"github.com/aquasecurity/trivy","golang.org/x/net","stdlib","toolchain"}}
    for scope,names in expected.items():
        if not names <= {entry["package"]["name"] for entry in queries.get(scope,[])}:
            raise ValueError("Actual resolved dependency graph lacks required project components: "+scope)
    result={}
    vendor_gaps=0
    npm_raw=reports/"npm-lock-osv.json"
    result["npm-lock"]={"coordinates":len(queries["npm-lock"]),"findings":osv_query(queries["npm-lock"],npm_raw)}
    npm_report=json.loads(npm_raw.read_bytes())
    for scope,query in queries.items():
        if scope=="npm-lock":continue
        findings=npm_subset(query,npm_report,npm_raw,reports/(scope+"-osv.json")) if scope in ("npm-build","npm-ci") else osv_query(query,reports/(scope+"-osv.json"))
        result[scope]={"coordinates":len(query),"findings":findings}
        if scope=="maven-build":
            result[scope]["physicalArchiveScope"]={"sha256":maven_scope.sha(maven_scope.canonical(stage_scope)),
                "counts":stage_scope["counts"],"physicalArchiveCoverageComplete":stage_scope["physicalArchiveCoverageComplete"],
                "verifiedEmbeddedPublicCoordinates":sorted(maven_scope.embedded_coordinates(stage_scope)),
                "declaredPublicMetadataCoordinates":stage_scope["declaredPublicMetadataCoordinates"],
                "publicMetadataCoordinateRole":stage_scope["publicMetadataCoordinateRole"],
                "advisoryDisposition":stage_scope["advisoryDisposition"]}
        if scope=="maven-ci" and ci_archive_scope is not None:
            result[scope]["physicalArchiveScope"]=ci_archive_scope
        if scope in ("maven-build","maven-ci"):
            raw=json.loads((reports/(scope+"-osv.json")).read_bytes())
            if scope=="maven-build":
                desc=maven_descriptor_scope.disposition(scope,preprod,raw,stage_scope,maven_stage_artifacts,maven_stage_realms,maven,material_wire_sha=digest(directory/"api-resolved-inputs.sha256"))
            else:
                desc=maven_descriptor_scope.disposition(scope,preprod,raw,ci_archive_scope,ci_artifacts,ci_maven_realms,ci_receipt,material_wire_sha=digest(reports/"maven-ci-artifacts.sha256"))
            if desc["rawOriginalFindings"]!=findings:raise ValueError("Maven descriptor scope does not account for all original raw findings")
            result[scope]["reviewedDescriptorScopeDisposition"]=desc
            result[scope]["unresolvedFindings"]=desc["unresolvedFindings"]
        if scope in ("syft-tool","trivy-tool"):
            disposition=current_tool_disposition(scope.removesuffix("-tool"),directory,reports,build_record,Path(__file__).resolve().parents[2],actual_syft_vendor_coordinates if scope=="syft-tool" else None)
            if disposition["rawOriginalFindings"]!=findings:
                raise ValueError("Reviewed tool scope does not account for every original finding")
            result[scope]["reviewedScopeDisposition"]=disposition
            vendor_gaps+=int(disposition["goVendorScopeDisposition"]["matched"] is not True)
            result[scope]["unresolvedFindings"]=disposition["unresolvedFindings"]
            accepted=accepted_risk.tool_risk(risk_policy,risk_context,scope.removesuffix("-tool"),
                build_record["tools"][scope.removesuffix("-tool")],directory,
                json.loads((reports/(scope+"-osv.json")).read_bytes()),digest(reports/(scope+"-osv.json")),
                disposition,actual_syft_vendor_coordinates if scope=="syft-tool" else None,
                (reports/"trivy-tool-roles.json").read_bytes() if scope=="trivy-tool" else None)
            result[scope]["acceptedRiskDisposition"]=accepted
            result[scope]["unresolvedFindings"]=accepted["unresolvedFindings"]
        if scope in ("jiter-maintained-locked-source","python-native-wheel"):
            raw=reports/(scope+"-osv.json")
            accepted=accepted_risk.publisher_source_risks(risk_policy,risk_context,scope,native_scopes,json.loads(raw.read_bytes()),digest(raw),findings)
            result[scope]["acceptedRiskDisposition"]=accepted
            result[scope]["unresolvedFindings"]=accepted["unresolvedFindings"]
        if scope=="node-host-os":
            accepted=accepted_risk.host_risks(risk_policy,risk_context,host,
                json.loads((reports/(scope+"-osv.json")).read_bytes()),digest(reports/(scope+"-osv.json")),findings)
            result[scope]["acceptedRiskDisposition"]=accepted
            result[scope]["unresolvedFindings"]=accepted["unresolvedFindings"]
        dump(reports/"resolved-advisories-summary.json",result)
    return sum(item.get("unresolvedFindings",item["findings"]) for item in result.values()),incomplete_native,archive_gaps,vendor_gaps

def scan_source(directory,reports,scanner,cache):
    # The retained source report is vulnerability-only: never upload secret
    # matches or private configuration. Existing secret guard remains separate.
    with TemporaryDirectory(dir=directory) as tmp:
        source=Path(tmp)/"source"; source.mkdir()
        with subprocess.Popen(["git","archive","--format=tar","HEAD"],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode="r|") as archive:
                archive.extractall(source,filter="data")
            if proc.wait():raise RuntimeError("Tracked source archive failed")
        args=["docker","run","--rm","--network","none","--user","0:0","-e","TRIVY_CACHE_DIR=/root/.cache/trivy","-v",cache+":/root/.cache/trivy",
              "--mount",f"type=bind,source={source.resolve()},target=/source,readonly",
              "--mount",f"type=bind,source={reports.resolve()},target=/reports"]
        if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
            repo=(Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/repository").resolve()
            if not repo.is_dir() or Path(os.environ.get("CARE_MAVEN_REPOSITORY"," ")).resolve()!=repo:
                raise ValueError("Missing actual private Maven repository for source scan")
            args+=["--mount",f"type=bind,source={repo},target=/root/.m2/repository,readonly"]
        run(*args,scanner["ref"],"fs","/source","--scanners","vuln","--offline-scan","--skip-db-update","--skip-java-db-update",
            "--list-all-pkgs","--format","json","--output","/reports/source-vulnerabilities.json")
    raw=json.loads((reports/"source-vulnerabilities.json").read_bytes())
    required={"pom.xml","package-lock.json","uv.lock"}
    found={PurePosixPath(r.get("Target","")).name for r in raw.get("Results",[]) if r.get("Packages")}
    if not required <= found:raise ValueError("Tracked dependency lock coverage incomplete")
    return sum(finding_counts(raw).values())

def scan(directory, compose, preprod):
    record=json.loads((directory/"build-inputs.json").read_bytes())
    if record["revision"]!=output("git","rev-parse","HEAD"):raise ValueError("Build evidence is stale")
    reports=directory/"stage-reports"; reports.mkdir()
    unique={}
    risk_policy=accepted_risk.policy_document()
    context=risk_context(risk_policy,record,preprod)
    idp_role=None
    def add(obj, consumer):
        current=image(obj["ref"])
        if current["layers"]!=obj["layers"] or current["platformId"]!=obj["platformId"]:
            raise ValueError("Image changed since build")
        unique.setdefault(obj["configDigest"],{"object":obj,"consumers":[]})["consumers"].append(consumer)
    for ref,obj in record["bases"].items():add(obj,"base:"+ref)
    for service,row in record["services"].items():
        for name,item in row["stages"].items():add(item["image"],service+":"+name)
        ids=output(*compose,"ps","-q",service).splitlines()
        final=row["final"]
        if not ids:raise ValueError("Missing running service")
        for cid in ids:
            live=image(output("docker","inspect","--format","{{.Image}}",cid))
            if live["layers"]!=final["layers"] or live["platformId"] not in (final["platformId"],final["configDigest"]):
                raise ValueError("Running service image is not the captured final build")
        add(row["final"],service+":final")
    if preprod:
        ids=output(*compose,"ps","-q","idp").splitlines()
        if len(ids)!=1:raise ValueError("Missing preproduction identity service")
        idp=image(output("docker","inspect","--format","{{.Image}}",ids[0]))
        ref=next((item for item in idp["repoDigests"] if "keycloak" in item),None)
        if not ref:raise ValueError("Missing actual Keycloak registry digest")
        r=registry_identity(ref,reports/"registry-idp")
        add(bind_config(idp,r["configDigest"],r["platformManifestDigest"]),"preprod:idp")
        if context is not None:
            try:idp_role=current_idp_deployment_role(compose,ids[0],risk_policy["keycloak"]["publicMitigationSourceSHA256"])
            except (subprocess.CalledProcessError,OSError,ValueError,TypeError,KeyError):idp_role=None
    if set(record.get("tools",{}))!={"syft","trivy"}:raise ValueError("Missing same-Bake verification tools")
    for name,tool in record["tools"].items():
        for stage,item in tool["stages"].items():add(item["image"],name+":"+stage)
        add(tool["final"],name+":final")
    scanner=record["tools"]["trivy"]["final"]
    if not re.fullmatch(r"carecontinuo-[a-z0-9-]+-trivy:local",scanner["ref"]):raise ValueError("Unscoped actual scanner reference")
    cache=output("docker","volume","create","--label","app.carecontinuo.scan=stage-raw")
    try:
        cmd=["docker","run","--rm","--user","0:0","-e","TRIVY_CACHE_DIR=/root/.cache/trivy","-v",cache+":/root/.cache/trivy",scanner["ref"]]
        run(*cmd,"image","--download-db-only")
        run(*cmd,"image","--download-java-db-only")
        dump(reports/"scanner.json",{"image":scanner,"binarySha256":record["tools"]["trivy"]["binarySha256"],"sourceProof":record["tools"]["trivy"]["toolSourceProof"],"version":output(*cmd,"version")})
        all_results={}
        syft_stage=record["tools"]["syft"]["stages"]["build"]
        syft_vendor_base=reviewed_syft_vendor_base(record["bases"][syft_stage["parent"]],syft_stage["image"])
        for index,item in enumerate(unique.values()):
            entry=scan_image(reports/f"image-{index+1:02}",item["object"],scanner,cache,syft_vendor_base if "syft:build" in item["consumers"] else None,
                item["consumers"][0] if item["consumers"] in (["agent:build"],["agent:final"]) else None)
            entry["consumers"]=item["consumers"]
            if entry["consumers"]==["preprod:idp"] and entry["status"]=="measured":
                original=reports/f"image-{index+1:02}"/"vulnerabilities.json"
                accepted=accepted_risk.image_risks(risk_policy,context,entry,json.loads(original.read_bytes()),digest(original),
                    {name:digest(Path(name)) for name in risk_policy["keycloak"]["publicMitigationSourceSHA256"]},
                    idp_role,sum(entry["findings"].values()))
                entry["acceptedRiskDisposition"]=accepted
                entry["actualDeploymentRole"]=idp_role
            all_results[str(index+1)]=entry
            dump(reports/"index.json",all_results)
        # Original base counts stay immutable; only exact descendant scans
        # can prove each original finding has actually been removed/patched.
        comparisons={}
        def official_compare(ecosystem,name,version,fixed,obj):
            key=(ecosystem,name,version,fixed)
            if key in comparisons:return comparisons[key]
            # Actual Alpine package manager from the verified descendant;
            # no new package-manager download or generic version guess.
            if ecosystem=="alpine" and re.fullmatch(r"[A-Za-z0-9._+~-]+",fixed) and re.fullmatch(r"[A-Za-z0-9._+~-]+",version):
                value=output("docker","run","--rm","--network","none","--entrypoint","/sbin/apk",obj["ref"],"version","-t",version,fixed)
                if value not in ("<","=",">"):raise ValueError("Alpine comparison did not return a known result")
                result={"method":"actual-apk-version-t","toolImageConfigDigest":obj["configDigest"],"comparison":value,"atOrAboveFixed":value in ("=",">")}
            elif ecosystem=="gobinary":
                result={"method":"Go stable module/release branch floor only","atOrAboveFixed":stable_go_floor(name,version,fixed)}
            elif ecosystem=="python-pkg":
                tool=record["services"]["agent"]["stages"]["build"]["image"]
                code="import sys; sys.path.insert(0,'/app/build-tools/tool-root'); from packaging.version import Version; print(all(Version(sys.argv[1])>=Version(x.strip()) for x in sys.argv[2].split(',')))"
                value=output("docker","run","--rm","--network","none","--entrypoint","/usr/local/bin/python",tool["ref"],"-I","-B","-c",code,version,fixed)
                if value not in ("True","False"):raise ValueError("Unknown packaging version comparison")
                result={"method":"actual-PyPA-packaging-Version","toolImageConfigDigest":tool["configDigest"],"atOrAboveFixed":value=="True"}
            else:result={"method":"unsupported-authoritative-version-comparison","atOrAboveFixed":False}
            comparisons[key]=result;return result
        base_dispositions=base_disposition(record,all_results,reports,official_compare)
        dump(reports/"base-dispositions.json",base_dispositions)
        syft_builders=[row for row in all_results.values() if "syft:build" in row["consumers"]]
        if len(syft_builders)!=1 or syft_builders[0]["status"]!="measured":raise ValueError("Missing measured actual Syft compiler stage")
        actual_syft_vendor_coordinates=verify_syft_vendor_identity(syft_builders[0]["image"],syft_stage["image"],syft_vendor_base)
        dependency_findings,incomplete_native,incomplete_maven_archives,incomplete_vendor_scope=resolved_dependencies(directory,reports,preprod,actual_syft_vendor_coordinates,risk_policy,context)
        # Separate only the measured current Syft build helper from products and its own final image.
        current_dependency_summary=json.loads((reports/"resolved-advisories-summary.json").read_bytes())
        current_syft_scope=current_dependency_summary.get("syft-tool",{}).get("reviewedScopeDisposition",{})
        syft_finals=[entry for entry in all_results.values() if entry.get("consumers")==["syft:final"]]
        if len(syft_finals)==1:
            for index,entry in all_results.items():
                if entry.get("consumers")==["syft:build"] and entry.get("status")=="measured":
                    original=reports/f"image-{int(index):02}"/"vulnerabilities.json"
                    entry["acceptedRiskDisposition"]=accepted_risk.syft_auxiliary_build_risks(risk_policy,context,record["tools"]["syft"],current_syft_scope,entry,syft_finals[0],json.loads(original.read_bytes()),digest(original))
            dump(reports/"index.json",all_results)
        source_findings=scan_source(directory,reports,scanner,cache)
        dump(reports/"source-summary.json",{"revision":record["revision"],"findings":source_findings,
                                           "sha256":digest(reports/"source-vulnerabilities.json")})
        gosu_collection=record["services"]["postgres"].get("gosuActualDependencyAndELFScope",{})
        incomplete_gosu=not gosu_collection.get("scopeCompleteForCollection") or gosu_collection.get("state")!="not-observed-in-complete-graph-and-nm"
        expired_risk_window=context is not None and datetime.now(timezone.utc)>=datetime.fromisoformat(context["expiresAt"])
        if expired_risk_window:
            summary=reports/"resolved-advisories-summary.json"
            decisions=json.loads(summary.read_bytes())
            for scope in decisions.values():
                if "acceptedRiskDisposition" in scope:
                    scope["acceptedRiskDisposition"]=accepted_risk.expire(scope["acceptedRiskDisposition"])
                    scope["unresolvedFindings"]=scope["acceptedRiskDisposition"]["unresolvedFindings"]
            dump(summary,decisions)
            for entry in all_results.values():
                if "acceptedRiskDisposition" in entry:entry["acceptedRiskDisposition"]=accepted_risk.expire(entry["acceptedRiskDisposition"])
            dump(reports/"index.json",all_results)
        if (source_findings or dependency_findings or incomplete_native or incomplete_maven_archives or incomplete_vendor_scope or incomplete_gosu or expired_risk_window or base_dispositions["unresolvedOriginalFindings"] or base_dispositions["incompleteBaseCount"] or
            any(r["status"]!="measured" or (not all(c.startswith("base:") for c in r["consumers"]) and r.get("acceptedRiskDisposition",{}).get("unresolvedFindings",sum(r["findings"].values()))) for r in all_results.values())):
            try:
                advisory_summary=json.loads((reports/"resolved-advisories-summary.json").read_bytes())
                projection=go_vendor_scope.safe_gate_projection(source_findings,dependency_findings,incomplete_native,incomplete_maven_archives,incomplete_vendor_scope,incomplete_gosu,expired_risk_window,base_dispositions,all_results,advisory_summary,
                    hosted=os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo",preprod=preprod)
                projection["gosuScope"] = gosu_scope.safe_projection(gosu_collection)
                projection["mavenDescriptorScopes"] = maven_descriptor_scope.safe_projection(advisory_summary)
                projection["reviewedBaseRootComponents"] = safe_root_component_projection(base_dispositions)
                projection["syftMaintenanceCandidate"] = syft_maintenance.safe_projection(advisory_summary)
                projection["agentCoverageDiagnostics"]={r["consumers"][0]:go_vendor_scope.safe_image_coverage_diagnostic(r) for r in all_results.values() if r.get("consumers") in (["agent:build"],["agent:final"])}
            except (OSError,ValueError,TypeError,KeyError,AttributeError):
                projection={"projectionUnavailable":True}
            print("Stage scan aggregate blocked: "+json.dumps(projection,sort_keys=True,separators=(",",":")),flush=True)
            raise SystemExit("Known findings or incomplete stage reports require triage")
    finally:
        run("docker","volume","rm",cache)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=["build","scan"])
    parser.add_argument("directory",type=Path)
    parser.add_argument("--project",required=True)
    parser.add_argument("--preprod",action="store_true")
    parser.add_argument("--env-file")
    args=parser.parse_args()
    compose=["docker","compose","--project-directory",".","-p",args.project]
    if args.preprod:
        if not args.env_file:parser.error("preprod requires its synthetic env file")
        compose+=["-f","deploy/compose/preprod.yaml","--env-file",args.env_file]
    directory=args.directory.resolve()
    if args.phase=="build":build(directory,compose,args.project)
    else:scan(directory,compose,args.preprod)

if __name__=="__main__":main()
