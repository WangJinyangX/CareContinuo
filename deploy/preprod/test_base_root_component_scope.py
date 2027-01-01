import copy
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from base_resolution import (disposition, reviewed_syft_root_components,
                             syft_root_component_repair, SYFT_FOREIGN_PURLS, safe_root_component_projection)


def dig(ch):return "sha256:"+ch*64


class ExactGoBaseRootComponentTests(unittest.TestCase):
    def fixture(self):
        policy=reviewed_syft_root_components();rule=policy["rootPackages"]["busybox"]
        ident="CVE-2026-124747";src={"configDigest":policy["baseConfigDigest"],"layers":[dig("a")]}
        finding={"id":ident,"package":"busybox","originalVersion":rule["old"],"fixedVersionFromOriginal":rule["fixed"][ident],"ecosystem":"alpine","class":"os-pkgs"}
        obj={"configDigest":dig("b"),"layers":[dig("a"),dig("c")],"ref":"carecontinuo-ci-evidence-syft-build:local"}
        obj["archiveCoverage"]={"verifiedDiffIDs":obj["layers"],"packedLayerDigests":[dig("d"),dig("e")],"apkDatabase":{"sha256":"f"*64,"packages":[["busybox",rule["current"]]]}}
        root_layer={"DiffID":dig("c"),"Digest":dig("e")}
        raw_pkg={"Name":"busybox","Version":rule["current"],"Identifier":{"PURL":rule["purl"],"UID":rule["uid"]},"Layer":root_layer}
        others=[];foreign=[]
        for ix,purl in enumerate(sorted(SYFT_FOREIGN_PURLS)):
            name,v=purl.split("/")[-1].split("?",1)[0].split("@")
            pkg={"Name":name,"Version":v,"Identifier":{"PURL":purl,"UID":f"fixture-{ix}"},"Layer":{"DiffID":dig("a"),"Digest":dig("d")}}
            others.append(pkg);foreign.append({"purl":purl,"diffID":dig("a"),"packedLayerDigest":dig("d")})
        metadata={"ImageID":obj["configDigest"],"DiffIDs":obj["layers"],"OS":{"Family":"alpine","Name":"3.24.4"}}
        report={"Metadata":metadata,"Results":[{"Target":"os","Type":"alpine","Class":"os-pkgs","Packages":[raw_pkg,*others],"Vulnerabilities":[{"VulnerabilityID":"synthetic-unrelated","PkgName":"other","InstalledVersion":"1","Severity":"HIGH"}]}]}
        component={"name":"busybox","version":rule["current"],"purl":rule["purl"],"properties":[{"name":"aquasecurity:trivy:LayerDiffID","value":dig("c")},{"name":"aquasecurity:trivy:LayerDigest","value":dig("e")}]}
        sbom={"metadata":{"component":{"properties":[{"name":"aquasecurity:trivy:ImageID","value":obj["configDigest"]}]+[{"name":"aquasecurity:trivy:DiffID","value":x} for x in obj["layers"]]}},"components":[component]}
        crow={"image":obj,"consumers":["syft:build"],"status":"measured","findings":{"HIGH":1},"coverage":{"metadataConfigDigest":obj["configDigest"],"osPackages":1,"foreignHistoricalSbomDescriptors":foreign}}
        e={"stage":"syft:build","bound":True,"measured":True,"rawCounts":{"HIGH":1}}
        return policy,policy["baseRef"],src,finding,e,report,crow,sbom

    @staticmethod
    def compare(*args):return {"method":"actual-apk-version-t","comparison":"=","atOrAboveFixed":True,"toolImageConfigDigest":args[-1]["configDigest"]}

    def test_exact_public_policy_and_actual_root_component_only(self):
        policy,*_=self.fixture();self.assertEqual(len(policy["rootPackages"]),6)
        self.assertEqual(sum(len(r["fixed"]) for r in policy["rootPackages"].values()),43)
        args=self.fixture();repair=syft_root_component_repair(*args,self.compare)
        self.assertEqual(repair["otherActualStageFindingsRemain"],1)
        self.assertEqual(repair["currentRootOriginalIDPositiveCount"],0)
        self.assertEqual(repair["disposition"],"reviewed-exact-root-apk-component-fixed-other-stage-findings-retained")
        self.assertEqual(len(args[5]["Results"][0]["Vulnerabilities"]),1)

    def test_unknown_role_version_coverage_and_current_root_finding_are_not_disposed(self):
        for scenario in ("wrong-base","wrong-stage","wrong-id","wrong-fixed","wrong-version","wrong-root-uid","duplicate-root","wrong-layer","missing-sbom","foreign-unknown","current-positive","ambiguous-positive","wrong-apk-compare"):
            with self.subTest(scenario=scenario):
                a=list(self.fixture());policy,ref,src,finding,e,report,crow,sbom=a;raw=report["Results"][0];pkg=raw["Packages"][0];rule=policy["rootPackages"]["busybox"]
                cmp=self.compare
                if scenario=="wrong-base":a[1]+="-wrong"
                if scenario=="wrong-stage":e["stage"]="api:build"
                if scenario=="wrong-id":finding["id"]="unknown"
                if scenario=="wrong-fixed":finding["fixedVersionFromOriginal"]="1.37.0-r36"
                if scenario=="wrong-version":crow["image"]["archiveCoverage"]["apkDatabase"]["packages"][0][1]=rule["old"]
                if scenario=="wrong-root-uid":pkg["Identifier"]["UID"]="wrong"
                if scenario=="duplicate-root":raw["Packages"].append(copy.deepcopy(pkg))
                if scenario=="wrong-layer":pkg["Layer"]["Digest"]=dig("9")
                if scenario=="missing-sbom":sbom["components"]=[]
                if scenario=="foreign-unknown":crow["coverage"]["foreignHistoricalSbomDescriptors"][0]["purl"]="wrong"
                if scenario=="current-positive":raw["Vulnerabilities"].append({"VulnerabilityID":finding["id"],"PkgName":"busybox","InstalledVersion":rule["current"],"PkgIdentifier":pkg["Identifier"],"Layer":pkg["Layer"]})
                if scenario=="ambiguous-positive":raw["Vulnerabilities"].append({"VulnerabilityID":finding["id"],"PkgName":"busybox","InstalledVersion":"1.30.1-r5"})
                if scenario=="wrong-apk-compare":cmp=lambda *_:{"method":"synthetic","atOrAboveFixed":True,"comparison":"="}
                self.assertIsNone(syft_root_component_repair(*a,cmp))

    def test_current_uid_is_actual_unique_canonical_not_historical_equivalence(self):
        a=self.fixture();raw=a[5]["Results"][0];pkg=raw["Packages"][0]
        old=a[0]["rootPackages"]["busybox"]["uid"];pkg["Identifier"]["UID"]="123abc"
        current=syft_root_component_repair(*a,self.compare)
        self.assertEqual(current["currentRootPackageUID"],"123abc")
        self.assertEqual(current["historicalReviewedRootPackageUID"],old)
        for uid in ("0","01","ABC","not-hex","a"*17):
            pkg["Identifier"]["UID"]=uid
            self.assertIsNone(syft_root_component_repair(*a,self.compare))
        pkg["Identifier"]["UID"]="123abc";foreign=raw["Packages"][1];orig=foreign["Identifier"]["UID"]
        foreign["Identifier"]["UID"]="123abc"
        self.assertIsNone(syft_root_component_repair(*a,self.compare))
        foreign["Identifier"]["UID"]=orig
        for uid in ("123abc",old):
            raw["Vulnerabilities"].append({"VulnerabilityID":a[3]["id"],"PkgName":"busybox",
                "InstalledVersion":"1.30.1-r5","PkgIdentifier":{"UID":uid},"Layer":pkg["Layer"]})
            self.assertIsNone(syft_root_component_repair(*a,self.compare))
            raw["Vulnerabilities"].pop()

    def test_additional_alpine_result_without_inventory_cannot_hide_a_positive(self):
        for inventory in (None,[]):
            for identified in (True,False):
                with self.subTest(inventory=inventory,identified=identified):
                    a=self.fixture();finding=a[3];raw=a[5]["Results"][0];pkg=raw["Packages"][0]
                    positive={"VulnerabilityID":finding["id"],"PkgName":"busybox","InstalledVersion":pkg["Version"],"Severity":"HIGH"}
                    if identified:positive.update({"PkgIdentifier":pkg["Identifier"],"Layer":pkg["Layer"]})
                    extra={"Type":"alpine","Class":"os-pkgs","Target":"other","Vulnerabilities":[positive]}
                    if inventory is not None:extra["Packages"]=inventory
                    a[5]["Results"].append(extra)
                    self.assertIsNone(syft_root_component_repair(*a,self.compare))

    def test_bound_foreign_same_id_is_still_original_stage_finding_not_root(self):
        a=self.fixture();finding=a[3];raw=a[5]["Results"][0]
        p=next(p for p in raw["Packages"][1:] if p["Name"]=="busybox")
        raw["Vulnerabilities"].append({"VulnerabilityID":finding["id"],"PkgName":"busybox","InstalledVersion":p["Version"],"PkgIdentifier":p["Identifier"],"Layer":p["Layer"],"Severity":"HIGH"})
        a[4]["rawCounts"]["HIGH"]=2
        repair=syft_root_component_repair(*a,self.compare);self.assertEqual(repair["otherActualStageFindingsRemain"],2)
        self.assertEqual(len(raw["Vulnerabilities"]),2)
        raw["Vulnerabilities"][-1]["PkgIdentifier"]={**p["Identifier"],"UID":"wrong"}
        self.assertIsNone(syft_root_component_repair(*a,self.compare))

    def test_fixed_public_root_check_counts_preserve_unknown_and_missing(self):
        args=self.fixture();d={}
        result=syft_root_component_repair(*args,self.compare,diagnostic=d)
        self.assertTrue(result);self.assertEqual(d["reviewedRootComponentCheck"],"provedRootRepair")
        bad=list(self.fixture());bad[6]["image"]["archiveCoverage"]["apkDatabase"]["packages"][0][1]="wrong"
        d={};self.assertIsNone(syft_root_component_repair(*bad,self.compare,diagnostic=d))
        self.assertEqual(d["reviewedRootComponentCheck"],"currentRootVersionOrRosterMismatch")
        policy,ref,src,finding,*_=args
        def project(rows):return safe_root_component_projection({"bases":[{"base":ref,"findingDispositions":rows}]})
        marker="UNTRUSTED_PRIVATE_FREE_TEXT"
        f={**finding,"resolved":False,"descendants":[{"stage":"syft:build","reviewedRootComponentCheck":marker}],
           "target":marker}
        out=project([f]);self.assertEqual(out["reviewedOriginalObserved"],1)
        self.assertEqual(out["reviewedOriginalMissing"],42)
        self.assertEqual(out["components"]["busybox"]["unknownCheckCount"],1)
        self.assertEqual(out["components"]["busybox"]["unresolved"],1)
        self.assertNotIn(marker,json.dumps(out))
        self.assertEqual(project([f,f]),{"available":False})
        out=project([{**f,"descendants":[{"stage":"syft:build","reviewedRootComponentCheck":"currentRootVersionOrRosterMismatch"}]}])
        self.assertEqual(out["components"]["busybox"]["checks"]["currentRootVersionOrRosterMismatch"],1)

    def test_integrated_base_disposition_never_clears_actual_stage(self):
        policy,ref,src,finding,e,child,crow,sbom=self.fixture();r=policy["rootPackages"]["busybox"]
        original={"Metadata":{"ImageID":src["configDigest"],"DiffIDs":src["layers"],"OS":{"Family":"alpine","Name":"3.24"}},"Results":[{"Target":"os","Type":"alpine","Class":"os-pkgs","Packages":[{"Name":"busybox","Version":r["old"]}],"Vulnerabilities":[{"VulnerabilityID":finding["id"],"PkgName":"busybox","InstalledVersion":r["old"],"FixedVersion":finding["fixedVersionFromOriginal"],"Severity":"HIGH"}]}]}
        clean_obj={"configDigest":dig("8"),"layers":[dig("a"),dig("7")]};clean={"Metadata":{"ImageID":clean_obj["configDigest"],"DiffIDs":clean_obj["layers"],"OS":{"Family":"alpine","Name":"3.24"}},"Results":[{"Target":"os","Type":"alpine","Class":"os-pkgs","Packages":[{"Name":"busybox","Version":r["current"]}],"Vulnerabilities":[]}]}
        record={"revision":"synthetic","bases":{ref:src},"services":{},"tools":{"syft":{"stages":{"build":{"parent":ref,"image":crow["image"]}},"finalParent":ref,"final":clean_obj}}}
        with TemporaryDirectory() as tmp:
            path=Path(tmp);results={"1":{"image":src,"status":"measured","findings":{"HIGH":1},"consumers":["base:"+ref]},"2":crow,"3":{"image":clean_obj,"status":"measured","findings":{"HIGH":0},"consumers":["syft:final"]}}
            for i,report in enumerate((original,child,clean),1):
                folder=path/f"image-{i:02}";folder.mkdir();data=json.dumps(report).encode();(folder/"vulnerabilities.json").write_bytes(data);results[str(i)]["reportSha256"]=hashlib.sha256(data).hexdigest()
            data=json.dumps(sbom).encode();(path/"image-02/sbom.json").write_bytes(data);crow["sbomSha256"]=hashlib.sha256(data).hexdigest()
            result=disposition(record,results,path,self.compare)
            self.assertEqual((result["rawOriginalFindingCount"],result["resolvedByActualDescendants"],result["unresolvedOriginalFindings"]),(1,1,0))
            self.assertEqual(crow["findings"],{"HIGH":1})
            self.assertEqual((path/"image-02/vulnerabilities.json").read_bytes(),json.dumps(child).encode())
            (path/"image-02/sbom.json").write_bytes(b"mismatch")
            self.assertEqual(disposition(record,results,path,self.compare)["unresolvedOriginalFindings"],1)


if __name__=="__main__":unittest.main()
