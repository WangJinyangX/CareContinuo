import base64
import copy
import gzip
import hashlib
import io
import json
import tarfile
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from build_inputs import verify_saved_layers
import historical_metadata_scope as m
import go_norm_alias_scope as norm
from reviewed_tool_scope import disposition, role_kind


def digest(c):return "sha256:"+c*64


def wire(rows):
    pairs={}
    for key,modified in rows:pairs.setdefault(key[:2],[]).append({"id":key[2],"modified":modified})
    q=[{"package":{"ecosystem":"Go","name":n},"version":v} for n,v in sorted(pairs)]
    a=[{"vulns":pairs[(x["package"]["name"],x["version"])]} for x in q]
    return {"queries":q,"responses":a,"complete":True,"originalPages":[{"queries":q,"queryIndices":list(range(len(q))),"responseBase64":base64.b64encode(json.dumps({"results":a}).encode()).decode()}]}


def actual(row):return {k:copy.deepcopy(row[k]) for k in ("sourceRoles","beforeMaterialSHA256","isolatedAuditMaterialSHA256")}


class ReviewedHistoricalMetadataTests(unittest.TestCase):
    def setUp(self):self.policy=m.policy_document()

    def test_exact_all166_rows_replay_without_changing_original_counts(self):
        for tool,count in (("trivy",30),("syft",136)):
            with self.subTest(tool=tool):
                rows=m.entries(self.policy,tool);self.assertEqual(len(rows),count)
                scope={k[:2]:actual(v) for k,v in rows.items()}
                self.assertTrue(all(role_kind(tool,r)=="HistoricalMetadataOnly" for r in scope.values()))
                prior={"reviewedPriorRun":1,"advisories":{},"tools":{tool:{"expectedReviewedCandidateCount":0,"reviewedCoordinateRows":[]}}}
                key=next(iter(rows));unknown=(*key[:2],"GO-SYNTHETIC-UNKNOWN")
                records=wire([(k,row["modified"]) for k,row in rows.items()]+[(unknown,"2026-12-30T00:00:00Z")]);before=copy.deepcopy(records)
                d=disposition(tool,prior,records,scope,True,(),set(),self.policy,set(scope))
                self.assertEqual((d["rawOriginalFindings"],d["matchedReviewedNotApplicable"],d["unresolvedFindings"]),(count+1,count,1))
                self.assertEqual(d["unresolvedOriginalRows"][0]["id"],unknown[2]);self.assertEqual(records,before)
                post=copy.deepcopy(scope);post[key[:2]]["sourceRoles"]["selected"]=True;post[key[:2]]["isolatedAuditMaterialSHA256"]["zip"]="f"*64
                bad=disposition(tool,prior,records,post,True,(),set(),self.policy,set(scope));self.assertLess(bad["matchedReviewedNotApplicable"],count)
                bad=disposition(tool,prior,records,scope,True,(),set(),self.policy,set(scope)-{key[:2]});self.assertLess(bad["matchedReviewedNotApplicable"],count)
                bad=disposition(tool,prior,records,scope,False,(),set(),self.policy,set(scope));self.assertEqual(bad["matchedReviewedNotApplicable"],0)
                bad=disposition(tool,prior,records,scope,True,{key[0]},set(),self.policy,set(scope));self.assertLess(bad["matchedReviewedNotApplicable"],count)

    def test_precise_norm_two_raw_historical_rows_require_actual_no_source_and_both_ids(self):
        for tool,count in (("trivy",5),("syft",15)):
            rows=norm.historical_rows(tool);self.assertEqual(len(rows),count)
            self.assertTrue(set(rows)<=m.LayerSourceAbsence(tool,self.policy).coordinates)
            scope={k:actual(v) for k,v in rows.items()}
            self.assertTrue(all(role_kind(tool,r)=="HistoricalMetadataOnly" for r in scope.values()))
            pairs=[((*k,i),"2026-12-30T20:14:46.12269Z") for k in rows for i in sorted(norm.IDS)]
            prior={"reviewedPriorRun":1,"advisories":{},"tools":{tool:{"expectedReviewedCandidateCount":0,"reviewedCoordinateRows":[]}}}
            def result(p=pairs,s=scope,absent=set(scope),identity=True,replacements=()):
                return disposition(tool,prior,wire(p),s,identity,replacements,set(),self.policy,absent)
            self.assertEqual(result()["matchedReviewedNotApplicable"],2*count)
            k=next(iter(scope));changed=copy.deepcopy(scope);changed[k]["beforeMaterialSHA256"]["mod"]="f"*64
            for kwargs in ({"absent":set(scope)-{k}},{"s":changed},{"p":[x for x in pairs if x[0]!=(*k,norm.GHSA_ID)]},
                           {"p":[(a,"unknown") if a==(*k,norm.GO_ID) else (a,b) for a,b in pairs]}):
                self.assertEqual(result(**kwargs)["matchedReviewedNotApplicable"],2*(count-1))
            self.assertEqual(result(identity=False)["matchedReviewedNotApplicable"],0)
            self.assertEqual(result(replacements={k[0]})["matchedReviewedNotApplicable"],0)

    def test_changed_role_provider_package_or_physical_hash_never_matches(self):
        for tool in m.STAGES:
            k,row=next(iter(m.entries(self.policy,tool).items()));cur=actual(row);role=role_kind(tool,cur)
            self.assertIsNotNone(m.exact_code_scope(self.policy,k,row["modified"],cur,role,{k[:2]},row))
            for kind in ("provider","zip","role","physical","absent","wrong-module","selected"):
                with self.subTest(tool=tool,kind=kind):
                    a=copy.deepcopy(cur);v=row["modified"];key=k;scope={k[:2]};rk=role
                    if kind=="provider":v="wrong-current-provider"
                    if kind=="zip":a["isolatedAuditMaterialSHA256"]["zip"]="a"*64
                    if kind=="role":rk="selectedPostAuditZIPOnly"
                    if kind=="physical":a["beforeMaterialSHA256"]["mod"]="b"*64
                    if kind=="absent":scope=set()
                    if kind=="wrong-module":key=(k[0]+"/other",k[1],k[2]);scope={key[:2]}
                    if kind=="selected":a["sourceRoles"]["selected"]=True
                    self.assertIsNone(m.exact_code_scope(self.policy,key,v,a,rk,scope,row))

    def test_syft_source_archive_paths_and_links_fail_closed_without_scan(self):
        base=m.LayerSourceAbsence("syft",self.policy);coord=sorted(base.coordinates)[0];name,version=coord
        root="work/mod/"+m.escaped_module(name)+"@v"+version
        obj={"configDigest":digest("c"),"layers":[digest("a")]};packed=[digest("b")]
        state=base.receipt(obj,packed);self.assertIn(list(coord),state["absentInEverySelectedLayer"])
        for variant in ("source-file","source-directory","zip","ziphash","whiteout","ancestor-link","link-target","escaping-link"):
            with self.subTest(variant=variant):
                x=m.LayerSourceAbsence("syft",self.policy);path=root+"/file.go";item=tarfile.TarInfo(path)
                if variant=="source-directory":path=root;item=tarfile.TarInfo(path);item.type=tarfile.DIRTYPE
                if variant in ("zip","ziphash"):path="work/mod/cache/download/"+m.escaped_module(name)+"/@v/v"+version+"."+variant;item=tarfile.TarInfo(path)
                if variant=="whiteout":parent,last=root.rsplit("/",1);path=parent+"/.wh."+last;item=tarfile.TarInfo(path)
                if variant=="ancestor-link":path="work/mod";item=tarfile.TarInfo(path);item.type=tarfile.SYMTYPE;item.linkname="/other"
                if variant=="link-target":path="other";item=tarfile.TarInfo(path);item.type=tarfile.LNKTYPE;item.linkname=root+"/file.go"
                if variant=="escaping-link":path="other";item=tarfile.TarInfo(path);item.type=tarfile.SYMTYPE;item.linkname="../../unknown"
                x.observe(path,item);self.assertNotIn(list(coord),x.receipt(obj,packed)["absentInEverySelectedLayer"])
        # A distinct sibling version and normal ancestors are not the root.
        item=tarfile.TarInfo(root+"-different/file.go");base.observe(item.name,item)
        parent=tarfile.TarInfo("work/mod");parent.type=tarfile.DIRTYPE;base.observe(parent.name,parent)
        self.assertIn(list(coord),base.receipt(obj,packed)["absentInEverySelectedLayer"])

    def test_real_synthetic_oci_archive_binds_historical_absence_to_layer_chain(self):
        def make(path,include_source):
            layer=io.BytesIO()
            with tarfile.open(fileobj=layer,mode="w:") as f:
                for name in ("mods","work"):
                    d=tarfile.TarInfo(name);d.type=tarfile.DIRTYPE;f.addfile(d)
                if include_source:
                    data=b"synthetic source";item=tarfile.TarInfo("mods/actual-synthetic/source.go");item.size=len(data);f.addfile(item,io.BytesIO(data))
            data=layer.getvalue();diff="sha256:"+hashlib.sha256(data).hexdigest();compressed=gzip.compress(data,mtime=0)
            blob="blobs/sha256/"+hashlib.sha256(compressed).hexdigest();config=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":[diff]}}).encode();cfg="sha256:"+hashlib.sha256(config).hexdigest()
            manifest=json.dumps([{"Config":"config.json","Layers":[blob]}]).encode()
            with tarfile.open(path,"w:") as f:
                for n,b in (("manifest.json",manifest),("config.json",config),(blob,compressed)):
                    item=tarfile.TarInfo(n);item.size=len(b);f.addfile(item,io.BytesIO(b))
            return {"configDigest":cfg,"layers":[diff],"ref":"carecontinuo-ci-evidence-trivy-scanner-tools:local"}
        for include in (False,True):
            with TemporaryDirectory() as tmp:
                p=Path(tmp)/"image.tar";obj=make(p,include);actual=verify_saved_layers(p,obj)
                proof=actual["historicalMetadataSourceAbsence"]
                self.assertEqual(proof["verifiedDiffIDs"],obj["layers"])
                self.assertEqual(proof["verifiedPackedDigests"],actual["packedLayerDigests"])
                self.assertEqual(proof["absentInEverySelectedLayer"],[] if include else proof["checkedCoordinates"])

    def test_trivy_mounts_and_measured_proof_identity(self):
        t=m.LayerSourceAbsence("trivy",self.policy);obj={"ref":"carecontinuo-ci-evidence-trivy-scanner-tools:local","configDigest":digest("c"),"layers":[digest("a")]};p=[digest("b")]
        for path in ("mods","work"):
            item=tarfile.TarInfo(path);item.type=tarfile.DIRTYPE;t.observe(path,item)
        proof=t.receipt(obj,p);self.assertEqual(len(proof["absentInEverySelectedLayer"]),len(t.coordinates))
        row={"status":"measured","consumers":["trivy:scanner-tools"],"image":{**obj,"archiveCoverage":{"verifiedDiffIDs":obj["layers"],"packedLayerDigests":p,"historicalMetadataSourceAbsence":proof}}}
        self.assertEqual(m.current_absent("trivy",self.policy,obj,row),t.coordinates)
        for v in ("identity","stage","packed","missing","invalid"):
            with self.subTest(v=v):
                bad=copy.deepcopy(row);a=bad["image"]["archiveCoverage"]
                if v=="identity":bad["image"]["configDigest"]=digest("d")
                if v=="stage":bad["consumers"]=["trivy:scanner-runtime"]
                if v=="packed":a["packedLayerDigests"]=[digest("9")]
                if v=="missing":del a["historicalMetadataSourceAbsence"]
                if v=="invalid":a["historicalMetadataSourceAbsence"]["absentInEverySelectedLayer"].append(["unreviewed","0"])
                self.assertEqual(m.current_absent("trivy",self.policy,obj,bad),set())
        item=tarfile.TarInfo("mods/actual-unexpected/source.go");t.observe(item.name,item)
        self.assertEqual(t.receipt(obj,p)["absentInEverySelectedLayer"],[])


if __name__=="__main__":unittest.main()
