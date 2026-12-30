"""Exact implementation-code scope for historical metadata without source.

This supplement cannot dispose any selected, post-audit ZIP, compiled, tested,
linked, replacement, compiler/vendor, or unproven physical source coordinate.
"""
import hashlib,json,posixpath,re
from pathlib import Path, PurePosixPath
import go_norm_alias_scope as norm

POLICY_SHA256 = "e0926e6e89a854af2ccd8110f8a02f61c84d7eef8d8c45c670c085b826c0c35a"
POLICY = Path(__file__).with_name("reviewed-tool-historical-metadata-scope-v1.json")
HEX=re.compile(r"[0-9a-f]{64}")
STAGES={"trivy":"scanner-tools","syft":"build"}
CODE_ROLES={"s2-compression-implementation","grpc-xds-server-implementation","ssh-transport-implementation","otlp-exporter-implementation","log-entry-writer-implementation","lzma-decoder-implementation","grpc-http2-implementation","http2-implementation","websocket-mask-implementation","ssh-key-callback-implementation"}


def policy_document():
    raw=POLICY.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=POLICY_SHA256:raise ValueError("Changed reviewed historical metadata scope")
    d=json.loads(raw)
    if d.get("schema")!="carecontinuo-exact-historical-metadata-code-scope-v1" or set(d["tools"])!=set(STAGES) or len(d["officialAdvisories"])!=13:raise ValueError("Invalid reviewed metadata scope")
    return d


def entries(doc,tool):
    scope=doc["tools"][tool];rows={}
    if scope["expectedRows"]!={"trivy":30,"syft":136}[tool]:raise ValueError("Changed historical metadata row count")
    for r in scope["rows"]:
        key=(*r["coordinate"],r["id"])
        if len(key)!=3 or key in rows:raise ValueError("Duplicate historical metadata coordinate")
        rows[key]=r
    if len(rows)!=scope["expectedRows"]:raise ValueError("Incomplete historical metadata rows")
    return rows


def escaped_module(name):
    return re.sub(r"[A-Z]",lambda m:"!"+m[0].lower(),name)


class LayerSourceAbsence:
    """Observe all ordered layer paths, including removed or linked roots.

    Syft keeps its current module cache and source in the build image. Trivy's
    exact reviewed recipe uses cache-mounted /mods and tmpfs /work; neither may
    export source contents. The actual historical .mod/.info (never ZIP),
    complete compiler/test/link and vendor/replace roles remain separate checks.
    """
    def __init__(self,tool,doc):
        self.tool=tool;self.coordinates={k[:2] for k in entries(doc,tool)}|set(norm.historical_rows(tool));self.roots={};self.ancestors={};self.observed=set()
        if tool=="trivy":
            for path in ("mods","work"):self.roots[path]=set(self.coordinates)
        else:
            for name,version in self.coordinates:
                stem=escaped_module(name)+"@v"+version
                for path in ("work/mod/"+stem,"work/source/"+stem,"work/mod/cache/download/"+escaped_module(name)+"/@v/v"+version+".zip","work/mod/cache/download/"+escaped_module(name)+"/@v/v"+version+".ziphash"):
                    self.roots.setdefault(path,set()).add((name,version))
        for root,coords in self.roots.items():
            parts=root.split("/")
            for i in range(1,len(parts)):self.ancestors.setdefault("/".join(parts[:i]),set()).update(coords)

    @classmethod
    def for_image(cls,obj):
        ref=obj.get("ref","")
        for tool,stage in STAGES.items():
            if re.fullmatch(r"carecontinuo-[a-z0-9-]+-evidence-"+tool+"-"+stage+r":local",ref):return cls(tool,policy_document())
        return None

    def mark(self,name,*,ancestor=False,allow_mount_root=False):
        if not name:
            if ancestor:self.observed.update(self.coordinates)
            return
        parts=name.split("/")
        for i in range(1,len(parts)+1):
            root="/".join(parts[:i])
            if root in self.roots and not (allow_mount_root and i==len(parts) and self.tool=="trivy"):
                self.observed.update(self.roots[root])
        if ancestor:self.observed.update(self.ancestors.get(name,set()))

    def observe(self,name,item):
        parent,last=posixpath.split(name)
        if last==".wh..wh..opq" or last.startswith(".wh."):
            removed=parent if last==".wh..wh..opq" else posixpath.join(parent,last[4:])
            self.mark(removed,ancestor=True);return
        self.mark(name,ancestor=not item.isdir(),allow_mount_root=item.isdir())
        if item.issym() or item.islnk():
            target=posixpath.normpath(item.linkname if item.islnk() or item.linkname.startswith("/") else posixpath.join(parent,item.linkname)).lstrip("/")
            # An unresolved escaping link has no trustworthy source absence.
            if not item.linkname or target==".." or target.startswith("../"):
                self.observed.update(self.coordinates)
            else:self.mark(target,ancestor=True)

    def receipt(self,obj,packed):
        if not obj["layers"] or len(packed)!=len(obj["layers"]):raise ValueError("Incomplete historical source path layer chain")
        return {"policySHA256":POLICY_SHA256,"normAliasSourceScopeSHA256":norm.POLICY_SHA256,"tool":self.tool,"configDigest":obj["configDigest"],"verifiedDiffIDs":obj["layers"],"verifiedPackedDigests":packed,
                "checkedCoordinates":[list(c) for c in sorted(self.coordinates)],"absentInEverySelectedLayer":[list(c) for c in sorted(self.coordinates-self.observed)]}


def current_absent(tool,doc,stage,measurement):
    if not measurement or measurement.get("status")!="measured" or measurement.get("consumers")!=[tool+":"+STAGES[tool]]:return set()
    image=measurement.get("image",{});arc=image.get("archiveCoverage",{});proof=arc.get("historicalMetadataSourceAbsence",{})
    coords={k[:2] for k in entries(doc,tool)}|set(norm.historical_rows(tool));checked=[list(c) for c in sorted(coords)]
    if (image.get("configDigest")!=stage.get("configDigest") or image.get("layers")!=stage.get("layers") or not image.get("layers") or
            proof.get("configDigest")!=image["configDigest"] or proof.get("verifiedDiffIDs")!=image["layers"] or arc.get("verifiedDiffIDs")!=image["layers"] or
            proof.get("verifiedPackedDigests")!=arc.get("packedLayerDigests") or not isinstance(proof.get("verifiedPackedDigests"),list) or len(proof["verifiedPackedDigests"])!=len(image["layers"]) or
            any(type(x) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}",x) for x in (*image["layers"],*proof["verifiedPackedDigests"])) or
            proof.get("tool")!=tool or proof.get("policySHA256")!=POLICY_SHA256 or proof.get("normAliasSourceScopeSHA256")!=norm.POLICY_SHA256 or proof.get("checkedCoordinates")!=checked):return set()
    raw=proof.get("absentInEverySelectedLayer")
    if not isinstance(raw,list) or any(not isinstance(c,list) or len(c)!=2 or any(type(x) is not str for x in c) for c in raw):return set()
    absent={tuple(c) for c in raw}
    return absent if len(raw)==len(absent) and absent<=coords else set()


def exact_code_scope(doc, key, modified, current, reviewed_role, absent, prior):
    if not prior or current is None or key[:2] not in absent or reviewed_role!="HistoricalMetadataOnly":return None
    if prior.get("modified")!=modified or prior.get("coordinate")!=list(key[:2]) or prior.get("id")!=key[2]:return None
    required={k:prior[k] for k in ("sourceRoles","beforeMaterialSHA256","isolatedAuditMaterialSHA256")}
    if current!=required:return None
    official=doc["officialAdvisories"].get(key[2],{})
    if (not HEX.fullmatch(official.get("rawSHA256", "")) or modified not in official.get("currentProviderModified",[]) or official.get("codeScope") not in CODE_ROLES or
            not any(a.get("package")=={"ecosystem":"Go","name":key[0]} for a in official.get("affected",[]))):return None
    if official.get("sourceRecordKind")=="official-osv-record":
        if not HEX.fullmatch(official.get("summarySHA256", "")):return None
    elif (key[2]!="GHSA-fjhj-hvgg-j937" or official.get("sourceRecordKind")!="prior-independently-reviewed-full-github-nine-rows" or len(official.get("affected",[]))!=9 or official.get("rawSHA256")!="fe0f2f5848fde663381fa2731a652938db1e11cb2e1b3fd903861545c3c68146"):return None
    return {"reviewedRole":"HistoricalMetadataOnly","method":"exact-official-implementation-code-absent-in-metadata-only-coordinate","supportingOfficialIDs":[key[2]],"ownOfficialRecordSHA256":official["rawSHA256"],"codeScope":official["codeScope"],"historicalMetadataPolicySHA256":POLICY_SHA256}
