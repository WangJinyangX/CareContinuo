"""Pure exact vendor material and current-role boundary regressions."""
import copy
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import seal_evidence as seal
from unittest.mock import patch
import go_vendor_scope as g
import go_norm_alias_scope as norm
from reviewed_tool_scope import GO_VENDOR_MANIFESTS


class ExactGoVendorScopeTests(unittest.TestCase):
    def setUp(self):
        self.doc = g.policy_document()
        self.official = {pair for _, _, coords in GO_VENDOR_MANIFESTS.values() for pair in coords}
        self.records = {(*r["coordinate"], r["id"]): r["providerModified"] for r in self.doc["onlyExactReviewedToolVendorCoordinates"]}
        self.records[(*norm.VENDOR,norm.GO_ID)]="2026-12-30T20:14:46.12269Z"
        self.records[(*norm.VENDOR,norm.GHSA_ID)]="2026-12-30T20:14:46.122690Z"
        self.historical = ("golang.org/x/text", "0.29.0", g.UNFIXED)
        self.records[self.historical] = "2026-12-01T00:00:00Z"
        self.stage = {"id": "sha256:" + "1"*64, "platformId": "sha256:" + "2"*64, "configDigest": "sha256:" + "2"*64,
                      "platform": "linux/amd64", "layers": ["sha256:" + "3"*64]}
        self.rows = {key: {"sourceRoles": copy.deepcopy(g.TRIVY_VENDOR_ROLE), "beforeMaterialSHA256": copy.deepcopy(g.NO_MATERIALS),
                           "isolatedAuditMaterialSHA256": copy.deepcopy(g.NO_MATERIALS)} for key in self.official}
        self.raw_unchanged = copy.deepcopy(self.records)

    def prior(self, records, identity=True):
        return {"actualIdentityMatches": identity, "matchedOriginalRows": [], "unresolvedOriginalRows": [
                {"coordinate": list(k[:2]), "id": k[2], "modified": v, "reason": "unresolved"} for k, v in records.items()],
                "matchedReviewedNotApplicable": 0, "unresolvedFindings": len(records), "rawOriginalFindings": len(records)}

    def proof(self, tool):
        return {"tool": tool, "stage": copy.deepcopy(self.stage), "officialDistributionSHA256": g.ARCHIVE_SHA,
                "sourceRoot": g.ROOTS[tool], "trees": {k: g.expected_tree(v) for k, v in g.TREE_SPECS.items()}}

    def measured(self, tool):
        return {"status": "measured", "consumers": [tool + ":" + g.STAGES[tool]],
                "image": dict(copy.deepcopy(self.stage), archiveCoverage={"verifiedDiffIDs": self.stage["layers"][:]} )}

    def apply(self, tool="trivy", **overrides):
        args = {"tool": tool, "records": self.records, "actual_rows": self.rows if tool == "trivy" else {}, "replacements": set(),
                "actual_vendor": self.official, "official_vendor": self.official, "stage": self.stage, "proof": self.proof(tool), "measured": self.measured(tool)}
        args.update(overrides)
        args.setdefault("disposition", self.prior(args["records"]))
        before = copy.deepcopy(args["disposition"])
        result = g.apply_scope(**args)
        self.assertEqual(args["disposition"], before)
        self.assertEqual(result["rawOriginalFindings"], len(args["records"]))
        self.assertEqual(result["rawOriginalFindings"], result["matchedReviewedNotApplicable"]+result["unresolvedFindings"])
        return result

    def assertBlocked(self, result):
        self.assertFalse(result["goVendorScopeDisposition"]["matched"])
        self.assertEqual(result["matchedReviewedNotApplicable"], 0)
        self.assertEqual(result["rawOriginalFindings"], result["unresolvedFindings"])

    def test_both_tools_exact_20_keep_two_actual_unfixed_and_historical(self):
        for tool in ("trivy", "syft"):
            with self.subTest(tool=tool):
                result = self.apply(tool)
                scope = result["goVendorScopeDisposition"]
                self.assertTrue(scope["matched"])
                self.assertEqual((20, 7, 11, 2), tuple(scope[k] for k in ("rawVendorOriginalFindings", "matchedAbsentImplementation", "matchedOfficialGoPatchedScope", "unresolvedVendorOriginalFindings")))
                self.assertEqual({(*r["coordinate"], r["id"]) for r in result["unresolvedOriginalRows"]}, {self.historical,(*norm.VENDOR,norm.GO_ID),(*norm.VENDOR,norm.GHSA_ID)})
                self.assertEqual(self.records, self.raw_unchanged)
                self.assertFalse(norm.IDS&{r["id"] for r in result["matchedOriginalRows"]})
                self.assertEqual(len(scope["currentNormTwoOriginalRecords"]),2)

    def test_new_missing_changed_vendor_record_or_roster_block(self):
        key=next(iter(self.records))
        changed=dict(self.records);changed[key]="2026-12-31T00:00:00Z"
        missing=dict(self.records);missing.pop(key)
        extra=dict(self.records);extra[(*key[:2], "GO-2099-9999")]=self.records[key]
        for records in (changed, missing, extra, {self.historical:self.records[self.historical]}):
            with self.subTest(records=len(records)):
                self.assertBlocked(self.apply(records=records))
        self.assertBlocked(self.apply(actual_vendor=self.official-{key[:2]}))
        alias_missing=dict(self.records);alias_missing.pop((*norm.VENDOR,norm.GHSA_ID))
        self.assertBlocked(self.apply(records=alias_missing))
        alias_changed=dict(self.records);alias_changed[(*norm.VENDOR,norm.GHSA_ID)]="2026-12-31T01:02:03Z"
        self.assertBlocked(self.apply(records=alias_changed))

    def test_wrong_tool_source_role_external_physical_and_replacement_block(self):
        key=next(iter(self.records))[:2]
        self.assertBlocked(self.apply(disposition=self.prior(self.records, False)))
        for role in ("selected", "compiled", "tested", "auditOnlyDownload", "presentBeforeExhaustiveAudit"):
            rows=copy.deepcopy(self.rows);rows[key]["sourceRoles"][role]=True
            self.assertBlocked(self.apply(actual_rows=rows))
        rows=copy.deepcopy(self.rows);rows[key]["sourceRoles"]["goToolVendor"]=1
        self.assertBlocked(self.apply(actual_rows=rows))
        rows=copy.deepcopy(self.rows);rows[key]["isolatedAuditMaterialSHA256"]["zip"]="a"*64
        self.assertBlocked(self.apply(actual_rows=rows))
        self.assertBlocked(self.apply("syft",actual_rows={key:{"sourceRoles": dict(g.SYFT_EXTERNAL_ROLE,compiled=True),"beforeMaterialSHA256":g.NO_MATERIALS,"isolatedAuditMaterialSHA256":g.NO_MATERIALS}}))
        self.assertBlocked(self.apply(replacements={key[0]+"/nested"}))

    def test_physical_mismatch_tool_root_mode_graph_and_archive_fail_closed(self):
        cases=[]
        for field,value in (("tool","syft"),("sourceRoot","/other"),("officialDistributionSHA256","b"*64)):
            p=self.proof("trivy");p[field]=value;cases.append(p)
        p=self.proof("trivy");del p["trees"]["src/vendor"];cases.append(p)
        p=self.proof("trivy");p["trees"]["bin"]["sha256"]="f"*64;cases.append(p)
        p=self.proof("trivy");p["stage"]["layers"]=["sha256:"+"f"*64];cases.append(p)
        for proof in cases+[None]:self.assertBlocked(self.apply(proof=proof))
        for field,value in (("status","incomplete"),("consumers",["syft:build"])):
            m=self.measured("trivy");m[field]=value;self.assertBlocked(self.apply(measured=m))
        m=self.measured("trivy");m["image"]["archiveCoverage"]["verifiedDiffIDs"]=[];self.assertBlocked(self.apply(measured=m))
        m=self.measured("trivy");m["image"]["configDigest"]="sha256:"+"f"*64;self.assertBlocked(self.apply(measured=m))

    def test_tree_identity_regular_topology_mode_and_extra(self):
        orig={".":["directory",0o755],"a":["file",0o644,"a"*64]}
        identity=g.tree_identity(orig)
        self.assertEqual((2,1,1),(identity["entries"],identity["files"],identity["directories"]))
        changed=copy.deepcopy(orig);changed["a"][1]=0o755;self.assertNotEqual(g.tree_identity(changed),identity)
        changed=copy.deepcopy(orig);changed["b"]=["file",0o644,"b"*64];self.assertNotEqual(g.tree_identity(changed),identity)
        for name,row in (("a",["symlink",0o755,"b"]),("a",["hardlink",0o644,"b"]),("../escape",["file",0o644,"a"*64]),("a/b",["file",0o644,"a"*64]),("a//b",["file",0o644,"a"*64]),("a",["file",True,"a"*64])):
            changed=copy.deepcopy(orig);changed[name]=row
            with self.assertRaises(ValueError):g.tree_identity(changed)

    def test_collect_proof_only_exact_six_current_tool_root_names(self):
        seen=[]
        def inventory(location):
            seen.append(location);return {".":["file",0o644,"a"*64]}
        proof=g.collect_proof("syft",self.stage,inventory)
        self.assertEqual(seen,[g.ROOTS["syft"]+"/"+name for name in g.TREE_SPECS])
        self.assertFalse(g.proof_matches("syft",self.stage,proof,self.measured("syft")))
        self.assertEqual(set(proof["trees"]),set(g.TREE_SPECS))

    def test_policy_hash_required(self):
        with patch.object(g,"POLICY_SHA","0"*64):
            with self.assertRaises(ValueError):g.policy_document()

    def test_aggregate_is_only_fixed_typed_fields(self):
        secret="UNTRUSTED-FREE-TEXT/never-print"
        result=g.safe_gate_projection(1,2,3,4,1,True,True,{"unresolvedOriginalFindings":5,"incompleteBaseCount":0},
            {secret:{"status":"measured","consumers":[secret],"findings":dict.fromkeys(g.SEVERITIES,0)|{"HIGH":3},"error":secret},
             "2":{"status":"incomplete","consumers":["trivy:scanner-tools"],"findings":{"HIGH":secret}}},
            {secret:{"findings":1},"trivy-tool":{"findings":19,"unresolvedFindings":1,"acceptedRiskDisposition":{"acceptedRiskFindings":0},"raw":secret}})
        self.assertNotIn(secret,json.dumps(result));self.assertEqual(result["incompleteGoVendorScope"],1)
        self.assertEqual(result["unknownDependencyScopeCount"],1);self.assertIsNone(result["dependencyUnresolvedFinalSummary"])
        self.assertEqual(result["stageGroups"]["unknown"]["raw"],3);self.assertEqual(result["stageGroups"]["trivy"]["unknownCount"],1)
        self.assertEqual(result["dependencyScopes"]["trivy-tool"],{"raw":19,"unresolved":1,"acceptedRisk":0})


    def test_missing_and_malformed_severity_counts_are_not_zero(self):
        valid=dict.fromkeys(g.SEVERITIES,0)|{"HIGH":2}
        wrong={"1":{"status":"incomplete","consumers":["trivy:scanner-tools"]}}
        variants=[{}, {"HIGH":0}, valid|{"UNRECOGNIZED":0}, valid|{"HIGH":False}, valid|{"HIGH":"2"}, valid|{"LOW":-1}, []]
        for i,findings in enumerate(variants,2):
            wrong[str(i)]={"status":"incomplete","consumers":["trivy:scanner-tools"],"findings":findings,
                           "acceptedRiskDisposition":{"unresolvedFindings":0}}
        wrong["9"]={"status":"incomplete","consumers":["trivy:scanner-tools"],"findings":valid}
        wrong["10"]={"status":"measured","consumers":["trivy:scanner-tools"],"findings":valid,
                     "acceptedRiskDisposition":{"unresolvedFindings":1}}
        projection=g.safe_gate_projection(0,0,0,0,0,False,False,{},wrong,{})
        self.assertEqual(projection["stageGroups"]["trivy"],{"measured":1,"incomplete":9,"raw":4,"unresolved":3,"unknownCount":8})

    def test_missing_dependency_scopes_block_favorable_final_summary(self):
        def project(rows,hosted=False,preprod=False):
            return g.safe_gate_projection(0,0,0,0,0,False,False,{},{},rows,hosted=hosted,preprod=preprod)
        empty=project({});self.assertEqual(empty["missingDependencyScopeCount"],len(g.COMMON_SCOPES));self.assertIsNone(empty["dependencyUnresolvedFinalSummary"])
        common={scope:{"findings":0} for scope in g.COMMON_SCOPES}
        actual=project(common);self.assertEqual(actual["missingDependencyScopeCount"],0);self.assertEqual(actual["dependencyUnresolvedFinalSummary"],0)
        for scope in ("trivy-tool","syft-tool","jiter-maintained-locked-source"):
            missing=dict(common);missing.pop(scope);actual=project(missing)
            self.assertEqual(actual["missingDependencyScopeCount"],1);self.assertIsNone(actual["dependencyUnresolvedFinalSummary"])
        hosted=common|{scope:{"findings":0} for scope in g.HOST_SCOPES}
        self.assertEqual(project(hosted,True,True)["dependencyUnresolvedFinalSummary"],0)
        self.assertEqual(project(hosted,True,False)["missingDependencyScopeCount"],1)
        self.assertIsNone(project(hosted,True,False)["dependencyUnresolvedFinalSummary"])
        self.assertEqual(project(hosted|{"python-ci":{"findings":5}},True,False)["dependencyUnresolvedFinalSummary"],5)


    def test_maintained_jiter_exact_reporting_scope_and_raw_inventory(self):
        name="jiter-maintained-locked-source"
        exact="stage-reports/"+name+"-osv.json"
        for hosted,preprod in ((False,False),(False,True),(True,False),(True,True)):
            with self.subTest(hosted=hosted,preprod=preprod):
                required=g.required_dependency_scopes(hosted,preprod)
                self.assertIn(name,required)
                rows={scope:{"findings":0} for scope in required}
                rows[name]={"findings":2,"unresolvedFindings":1}
                def project(inputs):
                    return g.safe_gate_projection(0,1,0,0,0,False,False,{},{},inputs,hosted=hosted,preprod=preprod)
                actual=project(rows)
                self.assertEqual(actual["unknownDependencyScopeCount"],0)
                self.assertEqual(actual["dependencyScopes"][name],{"raw":2,"unresolved":1,"acceptedRisk":0})
                self.assertEqual(actual["dependencyUnresolvedFinalSummary"],1)
                missing=dict(rows);missing.pop(name)
                self.assertEqual(project(missing)["missingDependencyScopeCount"],1)
                self.assertIsNone(project(missing)["dependencyUnresolvedFinalSummary"])
                unknown=rows|{name+"-other":{"findings":0}}
                self.assertEqual(project(unknown)["unknownDependencyScopeCount"],1)
                self.assertIsNone(project(unknown)["dependencyUnresolvedFinalSummary"])
        self.assertTrue(seal.allowed(exact))
        for invalid in (exact+".extra", "other/"+exact, "stage-reports/"+name+"-other-osv.json"):
            self.assertFalse(seal.allowed(invalid))
        with TemporaryDirectory() as temp:
            root=Path(temp);target=root/exact;target.parent.mkdir()
            target.write_bytes(b'{"synthetic":true}')
            self.assertEqual(seal.inventory(root),[{"path":exact,"bytes":target.stat().st_size,"sha256":seal.digest(target)}])
            (target.parent/(name+"-other-osv.json")).write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError,"Unexpected raw artifact path"):
                seal.inventory(root)


if __name__ == "__main__":unittest.main()
