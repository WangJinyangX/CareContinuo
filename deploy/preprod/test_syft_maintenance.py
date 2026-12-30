import ast, copy, json, unittest
from pathlib import Path
import syft_maintenance as s


class SyftMaintenanceTests(unittest.TestCase):
    def fixture(self):
        pins=s.read_pins()
        original={"Module":{"Path":"github.com/anchore/syft"},"Require":[{"Path":"golang.org/x/net","Version":"v0.63.0"},{"Path":"golang.org/x/crypto","Version":"v0.59.0"}]}
        maintained=copy.deepcopy(original);maintained["Require"][0]["Version"]="v0.64.0";maintained["Require"][1]["Version"]="v0.60.0"
        maintained["Require"] += [{"Path":n,"Version":v["version"],"Indirect":True} for n,v in pins.items()]
        selected={(row["Path"],row["Version"].removeprefix("v")) for row in maintained["Require"]}
        graph="".join("github.com/anchore/syft "+n+"@v"+v+"\n" for n,v in sorted(selected))
        return original,maintained,selected,graph,pins

    def test_exact_eleven_official_pins_and_mvs_proof(self):
        a=self.fixture();v=s.validate_requirements(*a)
        self.assertEqual(v["approvedPinnedCoordinateCount"],11)
        self.assertEqual(v["addedRootRequirements"],11)
        self.assertFalse(v["actualNewScopeIndependentlyReviewed"])
        old,new,selected,graph,pins=a
        m,ref=next(iter(pins.items()))
        new["Require"].append({"Path":"example.org/new","Version":"v1.2.3","Indirect":True})
        selected.add(("example.org/new","1.2.3"))
        with self.assertRaises(ValueError):s.validate_requirements(old,new,selected,graph,pins)
        graph+=m+"@"+ref["version"]+" example.org/new@v1.2.3\n"
        self.assertEqual(s.validate_requirements(old,new,selected,graph,pins)["addedRootRequirements"],12)

    def test_go_domain_only_module_and_fixed_actual_closure_lock(self):
        a=list(self.fixture());old,new,selected,graph,pins=a
        domain={"Path":"go4.org","Version":"v0.0.0-20230225012048-214862532bf5","Indirect":True}
        old["Require"].append(domain);new["Require"].append(domain.copy());selected.add((domain["Path"],domain["Version"].removeprefix("v")))
        self.assertTrue(s.validate_requirements(old,new,selected,graph,pins)["originalRolesAndMinimumVersionsRetained"])
        for n in ("plain","-bad.org",".bad.org","bad.org.","a..b","con.org","GO4.org"):
            with self.subTest(module=n):self.assertFalse(s.MODULE.fullmatch(n))
        mod=s.CLOSURE_MOD.read_bytes();lock=s.CLOSURE_SUM.read_bytes();prior=lock.splitlines(keepends=True)[0]
        self.assertTrue(s.validate_package_closure(mod,lock,prior))
        for m,actual,original in ((mod+b"\n",lock,prior),(mod,b"".join(lock.splitlines(keepends=True)[1:]),prior),(mod,lock+prior,prior),(mod,lock,b"example.org/old v1.0.0 h1:"+b"A"*43+b"=\n")):
            with self.assertRaises(ValueError):s.validate_package_closure(m,actual,original)

    def test_missing_pins_unexplained_downgrade_or_replacement_refused(self):
        for case in ("missing","version","selected","removed","downgrade","direct-role","replacement"):
            a=list(self.fixture());old,new,selected,graph,pins=a
            with self.subTest(case=case):
                if case=="missing":new["Require"].pop()
                if case=="version":new["Require"][-1]["Version"]="v0.0.1"
                if case=="selected":selected.remove((new["Require"][-1]["Path"],new["Require"][-1]["Version"].removeprefix("v")))
                if case=="removed":new["Require"].pop(0)
                if case=="downgrade":new["Require"][0]["Version"]="v0.62.0"
                if case=="direct-role":new["Require"][0]["Indirect"]=True
                if case=="replacement":new["Replace"]=[{"Old":{"Path":"example.org/x"},"New":{"Path":"example.org/y"}}]
                with self.assertRaises(ValueError):s.validate_requirements(old,new,selected,graph,pins)

    def test_actual_download_metadata_and_physical_zip_identity(self):
        pins=s.read_pins();rows=[{"Path":n,"Version":p["version"],"Sum":p["sum"],"GoModSum":p["goModSum"]} for n,p in pins.items()]
        audit={(n,p["version"].removeprefix("v"),k):h for n,p in pins.items() for k,h in p["materials"].items()}
        self.assertTrue(s.validate_download_pins(rows,{},audit,pins))
        key=next(iter(audit))
        for f in ("Sum","GoModSum","Version","Replace"):
            bad=copy.deepcopy(rows);bad[0][f]="changed"
            with self.assertRaises(ValueError):s.validate_download_pins(bad,{},audit,pins)
        for before,after in (({}, {**audit,key:"0"*64}),({key:"0"*64},audit)):
            with self.assertRaises(ValueError):s.validate_download_pins(rows,before,after,pins)
        with self.assertRaises(ValueError):s.validate_download_pins(rows+[rows[0]],{},audit,pins)

    def test_fixed_digest_projection_not_an_actual_scope_approval(self):
        hashes={"binarySHA256":"a"*64,"recipeSHA256":"b"*64,"sourceHelpers":dict.fromkeys(s.SOURCE_HELPER_NAMES,"c"*64),
                "rawEvidenceSHA256":dict.fromkeys(s.RAW_DIGEST_NAMES,"d"*64),"maintenanceManifestSHA256":s.MANIFEST_SHA256}
        hashes["sourceHelpers"]["maintenance-inputs-v2.tsv"]=s.MANIFEST_SHA256
        hashes["sourceHelpers"]["maintenance-package-closure-v2.go.mod"]=s.CLOSURE_MOD_SHA256
        hashes["sourceHelpers"]["maintenance-package-closure-v2.go.sum"]=s.CLOSURE_SUM_SHA256
        counts=dict.fromkeys(("selected","compiled","tested","linked","preAuditZIP","isolatedAuditAdditionalZIP","rawOriginal",
                             "priorReviewedRowsExactRole","priorReviewedRowsProviderMatches","priorMetadataRowsCurrentMatch"),1)
        facts={"compiledExactGoVendorNorm":True,"testedExactGoVendorNorm":True,"officialGoVendorScopeMatched":False}
        def proj(h,c,f=facts):return s.safe_projection({"syft-tool":{"reviewedScopeDisposition":{"maintenanceCandidateProjection":{"publicIdentity":h,"counts":c,"fixedRoleFacts":f}}}})
        good=proj(hashes,counts);self.assertTrue(good["available"]);self.assertFalse(good["independentNewIdentityReviewed"])
        secret="UNTRUSTED_PRIVATE"
        bad=copy.deepcopy(hashes);bad["rawEvidenceSHA256"][secret]="f"*64
        for h,c in ((bad,counts),({**hashes,"binarySHA256":secret},counts),(hashes,{**counts,"selected":True})):
            got=proj(h,c);self.assertFalse(got["available"]);self.assertNotIn(secret,json.dumps(got))
        self.assertEqual(proj(hashes,counts,{**facts,"compiledExactGoVendorNorm":secret}),{"available":False})

    def test_old_review_identity_remains_actual_not_candidate_flag(self):
        p=Path(s.__file__).with_name("reviewed_tool_scope.py");tree=ast.parse(p.read_text())
        fn=next(x for x in ast.walk(tree) if isinstance(x,ast.FunctionDef) and x.name=="current_tool_disposition")
        call=next(x for x in ast.walk(fn) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=="disposition")
        self.assertIsInstance(call.args[4],ast.Name);self.assertEqual(call.args[4].id,"actual_identity_matches")
        script=(s.RECIPE_ROOT/"build-syft.sh").read_text()
        self.assertIn(s.MANIFEST_SHA256,script)
        self.assertIn('verify_maintenance_inputs "$GOMODCACHE" present',script)
        self.assertIn('verify_maintenance_inputs "$audit_cache" all',script)


if __name__=="__main__":unittest.main()
