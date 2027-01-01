import base64
import copy
import json
import unittest

from reviewed_tool_scope import (disposition, original_records, role_kind,
    policy_document, exact_parent, syft_rows, selected_replacement_paths, verify_syft_vendor_identity, GO_VENDOR_MANIFESTS, GO_TOOL_VENDOR_MODULES, SYFT_GO_BASE, SYFT_GO_BASE_REFERENCE, vendor_base_archive_proof, reviewed_syft_vendor_base)

M = "example.invalid/ordinary-module"
V = "1.2.3"
U = "2026-12-01T00:00:00Z"
GO = "GO-SYNTHETIC-1"
ALIAS = "GHSA-SYNTHETIC-2"
UNREVIEWED = "GO-SYNTHETIC-3"
HASH = "a" * 64
MOD = "b" * 64
ZIP = "c" * 64
INFO = "d" * 64


def response(ids, date=U):
    return {"vulns": [{"id": i, "modified": date} for i in ids]}


def page(queries, responses, indices=None):
    return {"queries": queries, "queryIndices": list(range(len(queries))) if indices is None else indices,
            "responseBase64": base64.b64encode(json.dumps({"results": responses}).encode()).decode()}


def report(ids, date=U):
    q = [{"package": {"ecosystem": "Go", "name": M}, "version": V}]
    a = [response(ids, date)]
    return {"queries": q, "responses": a, "complete": True, "originalPages": [page(q,a)]}


def actual(tool="trivy", post=False):
    if tool == "trivy":
        roles = dict(selected=post, downloaded=post, compiled=False, tested=False, goToolVendor=False, buildTool=False, presentBeforeExhaustiveAudit=False, auditOnlyDownload=post)
    else:
        roles = dict(selected=post, compiled=False, tests=False, linked=False, actualDownloadBeforeAudit=False, additionalVerifiedDownloadForAudit=post, actualMetadataOnly=True, isolatedAuditMetadataOnly=not post)
    return {"sourceRoles":roles,"beforeMaterialSHA256":{"mod":MOD,"zip":None,"info":None},"isolatedAuditMaterialSHA256":{"mod":MOD,"zip":ZIP if post else None,"info":INFO if post else None}}


def reviewed(row, tool="trivy", post=False):
    return {"reviewedPriorRun":1,"advisories":{
        GO: {"rawSHA256":HASH,"currentProviderModified":[U],"aliases":[ALIAS],"affected":[{"package":{"ecosystem":"Go","name":M},"affectedImportPaths":[M+"/code"]}]},
        ALIAS: {"rawSHA256":HASH,"currentProviderModified":[U],"aliases":[GO],"affected":[{"package":{"ecosystem":"Go","name":M}}]}},
        "tools":{tool:{"expectedReviewedCandidateCount":2,"reviewedCoordinateRows":[{"coordinate":[M,V],"reviewedRole":"selectedPostAuditZIPOnly" if post else "HistoricalMetadataOnly",**row,
            "findings":[{"id":GO,"method":"officialGoImportScope","reciprocalOfficialAliases":[]},{"id":ALIAS,"method":"reciprocalOfficialAliasSameCoordinate","reciprocalOfficialAliases":[GO]}]}]}}}


class ExactToolScopeTests(unittest.TestCase):
    def setUp(self):
        self.row=actual();self.policy=reviewed(self.row)
    def run_case(self, policy=None, raw=None, actual_rows=None, identity=True, tool="trivy"):
        return disposition(tool, self.policy if policy is None else policy, report([GO,ALIAS,UNREVIEWED]) if raw is None else raw, {(M,V):self.row} if actual_rows is None else actual_rows,identity)
    def test_exact_roles_keep_raw_with_narrow_reviewed_count(self):
        d=self.run_case();self.assertEqual((d["rawOriginalFindings"],d["matchedReviewedNotApplicable"],d["unresolvedFindings"]),(3,2,1));self.assertEqual(d["unresolvedOriginalRows"][0]["id"],UNREVIEWED)
        self.assertEqual({x["id"] for x in d["matchedOriginalRows"]},{GO,ALIAS})
    def test_actual_new_code_and_material_drift_block(self):
        for field in ["compiled","tested","goToolVendor","buildTool","selected","downloaded","presentBeforeExhaustiveAudit"]:
            with self.subTest(field=field):
                other=copy.deepcopy(self.row);other["sourceRoles"][field]=True
                self.assertEqual(self.run_case(actual_rows={(M,V):other})["matchedReviewedNotApplicable"],0)
        for field in ("beforeMaterialSHA256","isolatedAuditMaterialSHA256"):
            for slot in ("mod","zip","info"):
                other=copy.deepcopy(self.row);other[field][slot]="e"*64
                self.assertEqual(self.run_case(actual_rows={(M,V):other})["matchedReviewedNotApplicable"],0)
        self.assertEqual(self.run_case(actual_rows={})["matchedReviewedNotApplicable"],0)
        self.assertEqual(self.run_case(identity=False)["matchedReviewedNotApplicable"],0)
    def test_official_revision_alias_or_package_scope_changed_block(self):
        self.assertEqual(self.run_case(raw=report([GO,ALIAS],"2026-12-02T00:00:00Z"))["matchedReviewedNotApplicable"],0)
        self.assertEqual(self.run_case(raw=report([ALIAS]))["matchedReviewedNotApplicable"],0)
        for side in (GO,ALIAS):
            p=copy.deepcopy(self.policy);p["advisories"][side]["aliases"]=[]
            d=self.run_case(policy=p);self.assertEqual(d["matchedReviewedNotApplicable"],1)
        p=copy.deepcopy(self.policy);p["advisories"][GO]["affected"][0]["affectedImportPaths"]=["unrelated.invalid/code"]
        self.assertEqual(self.run_case(policy=p)["matchedReviewedNotApplicable"],0)
        p=copy.deepcopy(self.policy);p["advisories"][GO]["affected"][0]["package"]["name"]+="/child"
        self.assertEqual(self.run_case(policy=p)["matchedReviewedNotApplicable"],0)
        p=copy.deepcopy(self.policy);p["advisories"][GO]["affected"][0]["affectedImportPaths"]=[M+"/code", M+"-unrelated/code"]
        self.assertEqual(self.run_case(policy=p)["matchedReviewedNotApplicable"],0)
    def test_nested_module_ambiguous_alias_and_replacement_fail_closed(self):
        # Longest actual module owner must not be silently treated as its parent.
        self.assertEqual(self.run_case(actual_rows={(M,V):self.row,(M+"/code","1.0.0"):actual()})["matchedReviewedNotApplicable"],0)
        p=copy.deepcopy(self.policy);p["advisories"][ALIAS]["affected"].append(copy.deepcopy(p["advisories"][ALIAS]["affected"][0]))
        self.assertEqual(self.run_case(policy=p)["matchedReviewedNotApplicable"],1)
        raw=json.dumps({"Path":M,"Version":"v1.2.3","Replace":{"Path":"example.invalid/other","Version":"v1.3.0"}}).encode()
        repl=selected_replacement_paths(raw);self.assertEqual(repl,{M,"example.invalid/other"})
        d=disposition("trivy",self.policy,report([GO,ALIAS]),{(M,V):self.row},True,repl)
        self.assertEqual(d["matchedReviewedNotApplicable"],0)

    def test_verified_post_audit_only_and_actual_linked_reject_syft(self):
        for tool in ("trivy","syft"):
            row=actual(tool,True);p=reviewed(row,tool,True)
            proved=self.run_case(policy=p,actual_rows={(M,V):row},tool=tool)
            self.assertEqual((proved["matchedReviewedNotApplicable"],proved["auditOnlyNoBuildConsumptionStillUnresolved"],proved["unresolvedFindings"]),(0,2,3))
            bad=copy.deepcopy(row);bad["beforeMaterialSHA256"]["zip"]=ZIP
            self.assertEqual(self.run_case(policy=p,actual_rows={(M,V):bad},tool=tool)["auditOnlyNoBuildConsumptionStillUnresolved"],0)
            bad=copy.deepcopy(row);bad["sourceRoles"]["compiled" if tool=="trivy" else "linked"]=True
            self.assertEqual(self.run_case(policy=p,actual_rows={(M,V):bad},tool=tool)["auditOnlyNoBuildConsumptionStillUnresolved"],0)
    def test_raw_merged_mismatch_and_incomplete_continuation_fail(self):
        a=report([GO,ALIAS]);a["responses"]= [response([GO])]
        with self.assertRaises(ValueError):original_records(a)
        a=report([GO]);q=a["queries"]
        a["originalPages"]=[page(q,[response([GO])|{"next_page_token":"more"}])]
        with self.assertRaises(ValueError):original_records(a)
        second=[q[0]|{"page_token":"more"}];a["originalPages"].append(page(second,[response([ALIAS])]))
        a["responses"]=[response([GO,ALIAS])];self.assertEqual(len(original_records(a)),2)
        a["originalPages"][1]=page([q[0]|{"page_token":"unknown"}],[response([ALIAS])])
        with self.assertRaises(ValueError):original_records(a)
        # An exact repeated positive on a legal continuation must not vanish
        # into the merged dict. Retain original raw pages and reject it.
        a["originalPages"][1]=page(second,[response([GO,ALIAS])])
        with self.assertRaisesRegex(ValueError,"Duplicate original advisory wire occurrences: 1"):
            original_records(a)
    def test_exact_compiled_parent_known_only(self):
        p=policy_document();d=p["advisories"]["GHSA-fjhj-hvgg-j937"]; row=next(x for x in p["tools"]["trivy"]["reviewedCoordinateRows"] if x["reviewedRole"]=="actualCompiledOrTested")
        k=(*row["coordinate"],"GHSA-fjhj-hvgg-j937")
        self.assertTrue(exact_parent(d,k,row)); self.assertFalse(exact_parent(d,(k[0]+"/otlptracegrpc",k[1],k[2]),row));self.assertFalse(exact_parent(d,(k[0],"1.47.0",k[2]),row))
        other=copy.deepcopy(d);other["affected"]=other["affected"][:3];self.assertFalse(exact_parent(other,k,row))
        other=copy.deepcopy(d);other["rawSHA256"]="0"*64;self.assertFalse(exact_parent(other,k,row))
    def test_actual_vendor_layer_identity_and_exact_coordinates_not_borrowed(self):
        base=copy.deepcopy(SYFT_GO_BASE);layer=base["layers"][2];packed=base["packedLayerDigests"][2]
        layers=base["layers"]+["sha256:"+"a"*64];packs=base["packedLayerDigests"]+["sha256:"+"b"*64]
        stage={"configDigest":"sha256:"+"c"*64,"platformId":"sha256:"+"d"*64,"layers":layers,"platform":{"os":"linux","architecture":"amd64"}}
        official={"ref":SYFT_GO_BASE_REFERENCE,"configDigest":base["configDigest"],"layers":base["layers"],"platform":stage["platform"],"registry":{k:base[k] for k in ("rootDigest","configDigest","platformManifestDigest")} | {"compressedLayers":base["packedLayerDigests"]}}
        self.assertEqual(reviewed_syft_vendor_base(official,stage),base)
        with self.assertRaises(ValueError):reviewed_syft_vendor_base(official|{"ref":"synthetic.invalid/other"},stage)
        proof=vendor_base_archive_proof(base,layers,packs)
        image=stage|{"archiveCoverage":{"verifiedDiffIDs":layers,"packedLayerDigests":packs,"syftGoVendorBaseProof":proof,"syftGoVendorManifests":{name:{"bytes":size,"sha256":digest,"diffID":layer,"packedLayerDigest":packed,"coordinates":[list(c) for c in sorted(coords)]} for name,(size,digest,coords) in GO_VENDOR_MANIFESTS.items()}}}
        coords=verify_syft_vendor_identity(image,stage,base);self.assertEqual({n for n,v in coords},GO_TOOL_VENDOR_MODULES)
        for kind in ("sha256","packedLayerDigest","coordinates"):
            other=copy.deepcopy(image);row=next(iter(other["archiveCoverage"]["syftGoVendorManifests"].values()));row[kind]=[] if kind=="coordinates" else "0"*64
            with self.assertRaises(ValueError):verify_syft_vendor_identity(other,stage,base)
        other=copy.deepcopy(image);other["archiveCoverage"]["syftGoVendorManifests"].pop(next(iter(GO_VENDOR_MANIFESTS)))
        with self.assertRaises(ValueError):verify_syft_vendor_identity(other,stage,base)
        other=copy.deepcopy(image);row=next(iter(other["archiveCoverage"]["syftGoVendorManifests"].values()));row["diffID"]=layers[-1];row["packedLayerDigest"]=packs[-1]
        with self.assertRaises(ValueError):verify_syft_vendor_identity(other,stage,base)
        other=copy.deepcopy(image);other["archiveCoverage"]["syftGoVendorBaseProof"]["noLaterVendorTreeWritesOrWhiteoutsOrLinks"]=False
        with self.assertRaises(ValueError):verify_syft_vendor_identity(other,stage,base)
        with self.assertRaises(ValueError):verify_syft_vendor_identity(image,stage|{"configDigest":"sha256:"+"0"*64},base)
        row=actual("syft");p=reviewed(row,"syft")
        d=disposition("syft",p,report([GO,ALIAS]),{(M,V):row},True,vendor_coords={(M,V)})
        self.assertEqual(d["matchedReviewedNotApplicable"],0)

    def test_syft_actual_material_before_after_mismatch_rejected(self):
        before=(MOD+"  ./"+M+"/@v/v"+V+".mod\n").encode(); audit=before+(ZIP+"  ./"+M+"/@v/v"+V+".zip\n").encode()+(INFO+"  ./"+M+"/@v/v"+V+".info\n").encode()
        coverage={k:[[M,V]] if flag else [] for k,flag in actual("syft",True)["sourceRoles"].items()};coverage["allAdvisoryCoordinates"]=[[M,V]];coverage["actualCacheUnchangedByIndependentAudit"]=True
        self.assertEqual(role_kind("syft",syft_rows(coverage,before,before,audit)[(M,V)]),"selectedPostAuditZIPOnly")
        with self.assertRaises(ValueError):syft_rows(coverage,before,audit,audit)


if __name__ == "__main__":
    unittest.main()
