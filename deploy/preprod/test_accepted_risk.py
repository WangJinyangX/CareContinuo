import base64
import copy
import json
import unittest
from datetime import datetime, timezone
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch

import accepted_risk as ar
import gosu_scope as gs
from seal_evidence import accepted_risk_counts


def report(ecosystem, rows):
    queries=[]; responses=[]
    for n,v,i,m in rows:
        q={"package":{"ecosystem":ecosystem,"name":n},"version":v}
        if q not in queries:
            queries.append(q);responses.append({"vulns":[]})
        responses[queries.index(q)]["vulns"].append({"id":i,"modified":m})
    wire=base64.b64encode(json.dumps({"results":responses}).encode()).decode()
    return {"complete":True,"queries":queries,"responses":responses,
            "originalPages":[{"queryIndices":list(range(len(queries))),"queries":queries,"responseBase64":wire}]}


class AcceptedRiskTests(unittest.TestCase):
    def setUp(self):
        self.policy=ar.policy_document()
        self.context={"job":"verify"}

    def test_context_is_short_exact_nonpromotion(self):
        p=self.policy;rev="1"*40;head="2"*40
        e={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":p["repository"],"GITHUB_EVENT_NAME":"pull_request",
           "GITHUB_REF":"refs/pull/35/merge","GITHUB_HEAD_REF":"build/stage-evidence","GITHUB_BASE_REF":"main",
           "GITHUB_JOB":"verify","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"123456","GITHUB_SHA":rev}
        b={"revision":rev,"tree":"3"*40}
        merge=[rev,p["baseSHA"],head];source=[head,p["candidateParentSHA"]]
        at=datetime.fromisoformat(p["validFrom"])
        def check(e=e,b=b,merge=merge,source=source,at=at,preprod=False):
            return ar.bind_context(p,e,b,merge,source,preprod=preprod,at=at)
        self.assertFalse(check()["promotionAllowed"])
        self.assertTrue(check()["postRunIndependentOfficialStatusReviewRequired"])
        self.assertEqual(check()["currentOfficialMaintenancePreverificationReceiptSHA256"],p["currentOfficialMaintenancePreverificationReceiptSHA256"])
        self.assertIsNone(check(source=[head,"e68aa966842a425bb79400b83e4836c64494e422"]))
        for receipt in (None,"not-a-reviewed-sha"):
            self.assertIsNone(ar.bind_context({**p,"currentOfficialMaintenancePreverificationReceiptSHA256":receipt},e,b,merge,source,preprod=False,at=at))
        for k,v in (("GITHUB_REPOSITORY","other/repo"),("GITHUB_EVENT_NAME","workflow_dispatch"),("GITHUB_REF","refs/pull/36/merge"),
                    ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_JOB","release"),("GITHUB_HEAD_REF","other"),("GITHUB_SHA","4"*40)):
            with self.subTest(key=k):self.assertIsNone(check(e={**e,k:v}))
        self.assertIsNone(check(merge=[rev,"4"*40,head]))
        self.assertIsNone(check(source=[head,"4"*40]))
        self.assertIsNone(check(at=datetime.fromisoformat(p["expiresAt"])))
        self.assertIsNone(check(preprod=True))

    def test_formal_candidate_context_is_disabled_without_exact_independently_reviewed_v030_scope(self):
        p=copy.deepcopy(self.policy); rev="1"*40; head="2"*40; tree="3"*40; pom="4"*64
        e={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":p["repository"],"GITHUB_EVENT_NAME":"push",
           "GITHUB_REF":"refs/heads/main","GITHUB_JOB":"verify","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"123456","GITHUB_SHA":rev}
        b={"revision":rev,"tree":tree};merge=[rev,p["baseSHA"],head];source=[head,p["candidateParentSHA"]]
        formal={"sourceTree":tree,"pomSHA256":pom}; at=datetime.fromisoformat(p["validFrom"])
        def check(policy=p,env=e,build=b,mer=merge,src=source,proof=formal,now=at,preprod=False):
            return ar.bind_context(policy,env,build,mer,src,preprod=preprod,at=now,formal=proof)
        self.assertIsNone(check(policy={**p,"formalReleaseScope":None}))
        scope={"version":"v0.3.0","reviewedPreverificationHead":p["candidateParentSHA"],"reviewedPreverificationRunID":"12345",
               "independentFormalReviewReceiptSHA256":"5"*64,"pomSHA256":pom}
        allowed={**p,"formalReleaseScope":scope}
        x=check(policy=allowed);self.assertFalse(x["promotionAllowed"]);self.assertTrue(x["postRunIndependentOfficialStatusReviewRequired"])
        self.assertEqual(x["formalReleaseCandidateContext"]["version"],"v0.3.0")
        self.assertEqual(check(policy=allowed,env={**e,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_JOB":"preproduction"},preprod=True)["formalReleaseCandidateContext"]["event"],"workflow_dispatch")
        for other in (None,{}, {**scope,"version":"v0.3.1"},{**scope,"reviewedPreverificationHead":"a"*40},
                      {**scope,"independentFormalReviewReceiptSHA256":"unknown"},{**scope,"reviewedPreverificationRunID":"unknown"}):
            self.assertIsNone(check(policy={**p,"formalReleaseScope":other}))
        for key,value in (("GITHUB_REF","refs/tags/v0.3.0"),("GITHUB_REPOSITORY","other/project"),("GITHUB_HEAD_REF","other"),
                          ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_EVENT_NAME","schedule"),("GITHUB_SHA","6"*40),("GITHUB_JOB","publish")):
            self.assertIsNone(check(policy=allowed,env={**e,key:value}))
        self.assertIsNone(check(policy=allowed,mer=[rev,"6"*40,head]))
        self.assertIsNone(check(policy=allowed,mer=[rev,head]))
        self.assertIsNone(check(policy=allowed,src=[head,"6"*40]))
        self.assertIsNone(check(policy=allowed,proof={**formal,"sourceTree":"6"*40}))
        self.assertIsNone(check(policy=allowed,proof={**formal,"pomSHA256":"6"*64}))
        self.assertIsNone(check(policy=allowed,now=datetime.fromisoformat(p["expiresAt"])))

    def host_fixture(self):
        wanted=self.policy["host"]["jobs"]["verify"]
        actual={"distribution":wanted["actualDistribution"],"runtime":{"glibc":wanted["actualGlibc"]},"files":{"bin/node":wanted["actualNodeFileSHA256"]},"dynamicLibraries":[]}
        for sv in {(v["source"],v["sourceVersion"]) for v in wanted["rows"]}:
            one=next(v for v in wanted["rows"] if (v["source"],v["sourceVersion"])==sv)
            for b in one["actualMappedBinaryRoles"]:
                actual["dynamicLibraries"].append({"sha256":b["fileSHA256"],"installedPackages":[{"source":sv[0],"sourceVersion":sv[1],"binary":b["binary"],"binaryVersion":b["binaryVersion"]}]})
        rows=[(r["source"],r["sourceVersion"],r["id"],r["providerModified"]) for r in wanted["rows"]]
        return actual,rows

    def test_host_all_seven_original_and_exact_physical(self):
        actual,rows=self.host_fixture()
        def eval(a=actual,r=rows,context=self.context):
            return ar.host_risks(self.policy,context,a,report("Ubuntu:26.04:LTS",r),"a"*64,len(r))
        v=eval();self.assertEqual((v["rawOriginalFindings"],v["acceptedRiskFindings"],v["unresolvedFindings"]),(7,7,0))
        wrong=copy.deepcopy(actual);wrong["dynamicLibraries"][0]["sha256"]="0"*64
        self.assertEqual(eval(a=wrong)["unresolvedFindings"],7)
        wrong=copy.deepcopy(actual);wrong["files"]["bin/node"]["sha256"]="0"*64
        self.assertEqual(eval(a=wrong)["unresolvedFindings"],7)
        self.assertEqual(eval(r=[(*rows[0][:3],"changed"),*rows[1:]])["unresolvedFindings"],7)
        self.assertEqual(eval(r=rows+[("glibc","new","NEW","changed")])["unresolvedFindings"],8)
        self.assertEqual(eval(context=None)["unresolvedFindings"],7)

    def test_current_semantic_host_refresh_preserves_original_and_rejects_wrong_coordinate(self):
        actual,rows=self.host_fixture(); current=[(*r[:3],"2027-01-01T01:02:03.456789Z") for r in rows]
        decision=ar.host_risks(self.policy,self.context,actual,report("Ubuntu:26.04:LTS",current),"a"*64,7)
        self.assertEqual(decision["acceptedRiskFindings"],7)
        self.assertEqual({r["actualCurrentProviderModified"] for r in decision["acceptedUnremediatedRiskRows"]},{current[0][-1]})
        self.assertNotEqual(decision["acceptedUnremediatedRiskRows"][0]["providerModified"],current[0][-1])

    def test_exact_current_publisher_risks_not_native_origin_or_other_wheel_waiver(self):
        p=self.policy; s=p["pythonCurrentPublisherScope"]; j=p["jiterCurrentLockedSourceScope"]; t="2027-01-01T01:00:00Z"
        rows=[(*r["coordinate"],r["id"],t) for r in s["rows"]]
        runtime={"abi":"musl","wheels":[{"name":"pydantic-core","version":"2.50.5","wheelSha256":s["approvedWheelSHA256ByABI"]["musl"],"publisherDocuments":[{"sha256":s["actualMuslPublisherSBOMSHA256"],"cargoDeclarations":[{"name":n,"version":v,"scope":"required"} for n,v in sorted({tuple(r["coordinate"]) for r in s["rows"]})]}]}, {"name":"jiter","version":j["maintainedVersion"],"wheelSha256":j["maintainedWheelSHA256"],"publisherDocuments":[{"cargoDeclarations":[{"name":"jiter","version":"0.19.0","scope":"required"}]}]}]}
        ci={"abi":"glibc","wheels":[copy.deepcopy(runtime["wheels"][0])]}
        ci["wheels"][0]["wheelSha256"]=s["approvedWheelSHA256ByABI"]["glibc"]
        def evaluate(scopes=None,rr=rows,ctx=self.context,kind="python-native-wheel"):
            if scopes is None:scopes={"ci":ci} if kind=="python-native-wheel" else {"runtime":runtime}
            return ar.publisher_source_risks(p,ctx,kind,scopes,report("crates.io",rr),"a"*64,len(rr))
        good=evaluate();self.assertEqual((good["rawOriginalFindings"],good["acceptedRiskFindings"],good["unresolvedFindings"]),(4,4,0));self.assertFalse(good["promotionAllowed"]);self.assertEqual(evaluate({"runtime":runtime})["unresolvedFindings"],4)
        wrong=copy.deepcopy(runtime);wrong["wheels"][0]["version"]="different"
        self.assertEqual(evaluate({"runtime":wrong})["unresolvedFindings"],4)
        wrong=copy.deepcopy(runtime);wrong["wheels"][0]["publisherDocuments"][0]["cargoDeclarations"][0]["scope"]="optional"
        self.assertEqual(evaluate({"runtime":wrong})["unresolvedFindings"],4)
        self.assertEqual(evaluate(rr=rows+[("another","1.0","NEW",t)])["unresolvedFindings"],5)
        self.assertEqual(evaluate(ctx=None)["unresolvedFindings"],4)
        paste=[(*j["coordinate"],j["id"],t)]
        self.assertEqual(evaluate(rr=paste,kind="jiter-maintained-locked-source")["acceptedRiskFindings"],1)
        wrong=copy.deepcopy(runtime);wrong["wheels"][1]["publisherDocuments"][0]["cargoDeclarations"].append({"name":"paste","version":"1.0.15"})
        self.assertEqual(evaluate({"runtime":wrong},rr=paste,kind="jiter-maintained-locked-source")["unresolvedFindings"],1)

    def test_public_remaining_rows_and_native_identity_are_bounded_diagnostics(self):
        import go_vendor_scope as g
        good={"coordinate":["github.com/org/mod","1.2.3"],"id":"GO-2026-1234","reason":"no exact reviewed scope"}; other={**good,"id":"GHSA-abcd-efgh-ijkl","reason":"private /path never emitted"}
        row={"unresolvedFindings":3,"reviewedScopeDisposition":{"unresolvedOriginalRows":[good,other,{"coordinate":["C:\\secret","0"],"id":"GO-2026-1234"},{"coordinate":["private.example/not-public","1.2.3"],"id":"GO-2026-1234"}]},"acceptedRiskDisposition":{"acceptedUnremediatedRiskRows":[good]}}
        with patch.object(g,"PUBLIC_TOOL_COORDINATES",{"syft-tool":frozenset({("github.com/org/mod","1.2.3")}),"trivy-tool":frozenset()}):
            out=g.public_remaining_tool_rows({"syft-tool":row})["syft-tool"]
        self.assertEqual(out["unknownRows"],2);self.assertEqual(out["rows"],[{"package":"github.com/org/mod","version":"1.2.3","id":"GHSA-abcd-efgh-ijkl","reason":"other-or-unknown"}]);self.assertNotIn("private",json.dumps(out))
        native={"package":"pydantic-core","role":"bundled-native-source-unbound","wheelSha256":"sha256:"+"a"*64,"sha256":"b"*64,"bytes":100,"member":"sensitive/name.so"}
        out=g.public_unbound_native_rows({"runtime":{"unboundBundledNativeMembers":[native]}});self.assertEqual(out["unknownRows"],0);self.assertEqual(out["rows"][0]["nativeMemberSHA256"],"b"*64);self.assertNotIn("sensitive",json.dumps(out))

    def test_exact_separate_syft_auxiliary_scope_keeps_products_and_new_rows_unresolved(self):
        from go_vendor_scope import PUBLIC_TOOL_REASONS
        p=self.policy;spec=p["syftAuxiliaryScope"]; reasons={value:key for key,value in PUBLIC_TOOL_REASONS.items()}
        rec={"maintenanceProfile":spec["maintenanceProfile"],"binarySha256":spec["binarySHA256"],"recipeSha256":spec["recipeSHA256"],"stages":{"build":{"image":{"configDigest":"sha256:"+"1"*64,"layers":["sha256:"+"a"*64]}}},"final":{"configDigest":"sha256:"+"2"*64}}
        remaining=[{"coordinate":[v["package"],v["version"]],"id":v["id"],"modified":"2027-01-01T00:00:00Z","reason":reasons[v["reason"]]} for v in spec["dependencyRows"]]
        d={"actualIdentityMatches":True,"maintenanceCandidateProjection":{"currentReviewedIdentityMatched":True},"goVendorScopeDisposition":{"matched":True},"unresolvedOriginalRows":remaining}
        got=ar.syft_auxiliary_dependency_candidates(p,self.context,rec,d,[]);self.assertEqual(len(got),10)
        wrong=copy.deepcopy(d);wrong["unresolvedOriginalRows"][0]["reason"]="some other scope";self.assertEqual(len(ar.syft_auxiliary_dependency_candidates(p,self.context,rec,wrong,[])),9)
        self.assertEqual(ar.syft_auxiliary_dependency_candidates(p,self.context,{**rec,"binarySha256":"x"*64},d,[]),[])
        fields=("VulnerabilityID","PkgName","InstalledVersion","FixedVersion","Severity")
        rows=[dict(zip(fields,item["fields"])) for item in spec["buildAdvisoryOccurrences"] for _ in range(item["count"])]
        findings={v:sum(x["Severity"]==v for x in rows) for v in ("LOW","MEDIUM","HIGH","CRITICAL","UNKNOWN")}
        entry={"consumers":["syft:build"],"status":"measured","reportSha256":"a"*64,"findings":findings,"image":rec["stages"]["build"]["image"]}
        final={"consumers":["syft:final"],"status":"measured","findings":{"HIGH":0},"image":rec["final"]}
        def evaluate(e=entry,f=final,rr=rows,current=d,ctx=self.context):return ar.syft_auxiliary_build_risks(p,ctx,rec,current,e,f,{"Results":[{"Vulnerabilities":rr}]},"a"*64)
        ok=evaluate();self.assertEqual((ok["rawOriginalFindings"],ok["acceptedRiskFindings"],ok["unresolvedFindings"]),(227,227,0));self.assertFalse(ok["promotionAllowed"])
        self.assertEqual(evaluate(e={**entry,"consumers":["agent:build","syft:build"]})["unresolvedFindings"],227)
        self.assertEqual(evaluate(f={**final,"findings":{"HIGH":1}})["unresolvedFindings"],227)
        wrong_rows=copy.deepcopy(rows);wrong_rows[0]["VulnerabilityID"]="GO-2099-9999"
        self.assertEqual(evaluate(rr=wrong_rows)["unresolvedFindings"],1)
        self.assertEqual(evaluate(ctx=None)["unresolvedFindings"],227)

    def test_host_duplicate_wire_rejected(self):
        actual,rows=self.host_fixture()
        d=report("Ubuntu:26.04:LTS",rows)
        d["originalPages"].append(copy.deepcopy(d["originalPages"][0]))
        with self.assertRaises(ValueError):ar.host_risks(self.policy,self.context,actual,d,"a"*64,7)

    def test_tool_accepts_exact_unresolved_vendor_only_not_same_id_history(self):
        p=copy.deepcopy(self.policy)
        g=p["go5970"];n,v,i,m=g["officialPackage"],g["officialVendorVersion"],g["officialID"],g["providerModified"]
        with TemporaryDirectory() as tmp:
            d=Path(tmp);raw=d/"syft-tool";raw.mkdir()
            compile=(ar.NORM+"\n").encode();test=compile+b"some.other.package\n"
            for name,data in (("compiled-packages.txt",compile),("test-packages.txt",test)):(raw/name).write_bytes(data)
            w=g["jobs"]["verify"]["syft"];w["actualCompilationGraphSHA256"]=ar.sha(compile);w["actualTestGraphSHA256"]=ar.sha(test)
            rec={"binarySha256":w["scannerBinarySHA256"],"resolvedInputs":{"compiled-packages.txt":ar.sha(compile),"test-packages.txt":ar.sha(test)}}
            disp={"actualIdentityMatches":True,"rawOriginalFindings":3,"matchedReviewedNotApplicable":1,"unresolvedFindings":2,
                  "unresolvedOriginalRows":[{"coordinate":[n,v],"id":i,"modified":m},{"coordinate":[n,"0.31.0"],"id":i,"modified":m}]}
            rr=report("Go",[(n,v,i,m),(n,"0.31.0",i,m),("already-reviewed","1.0","OLD","old")])
            def eval(record=rec,original=rr,disposition=disp,vendor={(n,v)},context=self.context):
                return ar.tool_risk(p,context,"syft",record,d,original,"b"*64,disposition,vendor)
            result=eval()
            self.assertEqual((3,1,1,1),tuple(result[k] for k in ("rawOriginalFindings","previouslyReviewedNotApplicable","acceptedRiskFindings","unresolvedFindings")))
            self.assertEqual(result["acceptedUnremediatedRiskRows"][0]["historicalSameIDOccurrencesRetained"],1)
            for k,params in (("vendor",{"vendor":set()}),("identity",{"disposition":{**disp,"actualIdentityMatches":False}}),
                             ("binary",{"record":{**rec,"binarySha256":"f"*64}}),
                             ("modified",{"original":report("Go",[(n,v,i,"changed"),(n,"0.31.0",i,m),("already-reviewed","1.0","OLD","old")])}),
                             ("context",{"context":None})):
                with self.subTest(k=k):self.assertEqual(eval(**params)["unresolvedFindings"],2)
            (raw/"test-packages.txt").write_bytes(b"bad graph\n")
            self.assertEqual(eval()["unresolvedFindings"],2)

    def test_new_syft_go5970_requires_current_reviewed_identity_and_complete_vendor_scope(self):
        p=copy.deepcopy(self.policy);sm=ar.syft_maintenance
        p["syftMaintenanceGo5970IdentityScopeSHA256"]=sm.ACTUAL_IDENTITY_POLICY_SHA256
        p["syftMaintenanceMaterialInventoryScopeSHA256"]=sm.MATERIAL_ROLE_POLICY_SHA256
        g=p["go5970"];n,v,i,m=g["officialPackage"],g["officialVendorVersion"],g["officialID"],g["providerModified"]
        graph=(ar.NORM+"\n").encode();sha=ar.sha(graph)
        wanted={"binarySHA256":"a"*64,"stableRawEvidenceSHA256":{"compiled-packages.txt":sha,"test-packages.txt":sha},
                "actualObservedFixedRoleFacts":{"compiledExactGoVendorNorm":True,"testedExactGoVendorNorm":True}}
        rec={"maintenanceProfile":sm.PROFILE,"binarySha256":"a"*64,"resolvedInputs":{"compiled-packages.txt":sha,"test-packages.txt":sha}}
        disp={"actualIdentityMatches":True,"goVendorScopeDisposition":{"matched":True},"rawOriginalFindings":1,
              "matchedReviewedNotApplicable":0,"unresolvedFindings":1,"unresolvedOriginalRows":[{"coordinate":[n,v],"id":i,"modified":m}]}
        rr=report("Go",[(n,v,i,m)])
        with TemporaryDirectory() as td,patch.object(sm,"reviewed_identity_document",return_value=wanted):
            d=Path(td);raw=d/"syft-tool";raw.mkdir()
            for name in ("compiled-packages.txt","test-packages.txt"):(raw/name).write_bytes(graph)
            def evaluate(policy=p,record=rec,disposition=disp,original=rr,vendor={(n,v)},context=self.context):
                return ar.tool_risk(policy,context,"syft",record,d,original,"b"*64,disposition,vendor)
            self.assertEqual(evaluate()["acceptedRiskFindings"],1)
            for kwargs in ({"policy":{k:value for k,value in p.items() if k!="syftMaintenanceGo5970IdentityScopeSHA256"}},
                           {"policy":{k:value for k,value in p.items() if k!="syftMaintenanceMaterialInventoryScopeSHA256"}},
                           {"disposition":{**disp,"goVendorScopeDisposition":{"matched":False}}},
                           {"disposition":{**disp,"actualIdentityMatches":False}},
                           {"record":{**rec,"binarySha256":"0"*64}},{"vendor":set()},{"context":None},
                           {"original":report("Go",[(n,v,i,"changed")])}):
                self.assertEqual(evaluate(**kwargs)["acceptedRiskFindings"],0)
            (raw/"test-packages.txt").write_bytes(b"changed")
            self.assertEqual(evaluate()["acceptedRiskFindings"],0)

    def test_same_norm_cve_two_unfixed_original_rows_require_complete_current_alias_policy(self):
        n=ar.norm;p=copy.deepcopy(self.policy)
        p["goNormTwoOfficialRecordScopeSHA256"]=n.POLICY_SHA256
        p["syftMaintenanceGo5970IdentityScopeSHA256"]=ar.syft_maintenance.ACTUAL_IDENTITY_POLICY_SHA256
        p["syftMaintenanceMaterialInventoryScopeSHA256"]=ar.syft_maintenance.MATERIAL_ROLE_POLICY_SHA256
        mod="2026-12-30T20:14:46.122690Z";graph=(ar.NORM+"\n").encode();sha=ar.sha(graph)
        rec={"maintenanceProfile":ar.syft_maintenance.PROFILE,"binarySha256":"a"*64,"resolvedInputs":{"compiled-packages.txt":sha,"test-packages.txt":sha}}
        wanted={"binarySHA256":"a"*64,"stableRawEvidenceSHA256":{"compiled-packages.txt":sha,"test-packages.txt":sha},
                "actualObservedFixedRoleFacts":{"compiledExactGoVendorNorm":True,"testedExactGoVendorNorm":True}}
        rows=[{"coordinate":list(n.VENDOR),"id":i,"modified":mod} for i in sorted(n.IDS)]
        vs={"matched":True,"normAliasScopeSHA256":n.POLICY_SHA256,"currentNormTwoOriginalRecords":rows}
        disp={"actualIdentityMatches":True,"goVendorScopeDisposition":vs,"rawOriginalFindings":2,
              "matchedReviewedNotApplicable":0,"unresolvedFindings":2,"unresolvedOriginalRows":rows}
        rr=report("Go",[(n.VENDOR[0],n.VENDOR[1],i,mod) for i in sorted(n.IDS)])
        with TemporaryDirectory() as td,patch.object(ar.syft_maintenance,"reviewed_identity_document",return_value=wanted):
            d=Path(td);raw=d/"syft-tool";raw.mkdir()
            for name in ("compiled-packages.txt","test-packages.txt"):(raw/name).write_bytes(graph)
            def evaluate(policy=p,disposition=disp,record=rec):
                return ar.tool_risk(policy,self.context,"syft",record,d,rr,"b"*64,disposition,{n.VENDOR})
            v=evaluate();self.assertEqual((v["rawOriginalFindings"],v["acceptedRiskFindings"],v["unresolvedFindings"]),(2,2,0))
            self.assertEqual({x["id"] for x in v["acceptedUnremediatedRiskRows"]},n.IDS)
            self.assertEqual({x["sameCVE"] for x in v["acceptedUnremediatedRiskRows"]},{"CVE-2026-56852"})
            for kwargs in ({"policy":{k:v for k,v in p.items() if k!="goNormTwoOfficialRecordScopeSHA256"}},
                           {"disposition":{**disp,"goVendorScopeDisposition":{**vs,"matched":False}}},
                           {"disposition":{**disp,"goVendorScopeDisposition":{**vs,"currentNormTwoOriginalRecords":rows[:1]}}},
                           {"record":{**rec,"binarySha256":"0"*64}}):
                self.assertEqual(evaluate(**kwargs)["acceptedRiskFindings"],0)

    def test_exact_legacy_docker_audit_only_preserves_other_unknown(self):
        p=copy.deepcopy(self.policy);p["trivyLegacyDockerAuditRiskScopeSHA256"]=ar.LEGACY_DOCKER_SCOPE_SHA
        wanted=json.loads(ar.LEGACY_DOCKER_SCOPE.read_bytes()); n,v=wanted["coordinate"]
        role=wanted["actualPreviousRole"]
        source_row={"path":n,"version":"v"+v,**role["sourceRoles"],"actualPhysicalMetadataAndContentSHA256":role["beforeMaterialSHA256"],"isolatedAuditMaterialSHA256":role["isolatedAuditMaterialSHA256"]}
        raw_roles=json.dumps({"modules":[source_row]}).encode(); rows=[(n,v,x["id"],x["modified"]) for x in wanted["officialRecords"]]
        raw_records=rows+[("example.org/unknown","1.0.0","NEW","new")]
        rr=report("Go",raw_records)
        disp={"actualIdentityMatches":True,"rawOriginalFindings":13,"matchedReviewedNotApplicable":0,"unresolvedFindings":13,
              "unresolvedOriginalRows":[{"coordinate":[a,b],"id":i,"modified":m} for a,b,i,m in raw_records]}
        with TemporaryDirectory() as tmp:
            d=Path(tmp);raw=d/"trivy-tool";raw.mkdir()
            selected=json.dumps({"Path":n,"Version":"v"+v}).encode();linked=b"\tdep\texample.org/other\tv1.0.0\th1:example\n"
            (raw/"selected-modules.json").write_bytes(selected);(raw/"build-info.txt").write_bytes(linked)
            (raw/"compiled-packages.txt").write_bytes(b"example.org/other\n");(raw/"test-packages.json").write_bytes(b"{}\n")
            rec={"binarySha256":wanted["actualTrivyBinarySHA256"],"recipeSha256":wanted["actualTrivyRecipeSHA256"],
                 "toolSourceProof":{"binarySHA256":wanted["actualTrivyBinarySHA256"],"moduleRolesSHA256":ar.sha(raw_roles)},
                 "resolvedInputs":{"selected-modules.json":ar.sha(selected),"build-info.txt":ar.sha(linked)}}
            def evaluate(*,policy=p,context=self.context,record=rec,disposition=disp,report=rr,roles=raw_roles):
                return ar.tool_risk(policy,context,"trivy",record,d,report,"a"*64,disposition,None,roles)
            result=evaluate(); self.assertEqual((13,0,12,1),tuple(result[k] for k in ("rawOriginalFindings","previouslyReviewedNotApplicable","acceptedRiskFindings","unresolvedFindings")))
            self.assertEqual({(x["id"],x["modified"]) for x in result["acceptedUnremediatedRiskRows"]},{(i,m) for _,_,i,m in rows})
            self.assertEqual(ar.expire(result)["unresolvedFindings"],13)
            for params in ({"context":None},{"policy":{k:v for k,v in self.policy.items() if k!="trivyLegacyDockerAuditRiskScopeSHA256"}},{"record":{**rec,"binarySha256":"0"*64}},
                           {"record":{**rec,"recipeSha256":"1"*64}},{"roles":b"{}"},{"disposition":{**disp,"actualIdentityMatches":False}},
                           {"report":report("Go",[(*rows[0][:3],"changed"),*rows[1:],raw_records[-1]])},
                           {"report":report("Go",raw_records+[(n,v,"new-advisory","new")])}):
                with self.subTest(keys=sorted(params)):self.assertEqual(evaluate(**params)["acceptedRiskFindings"],0)
            # Even when the role receipt is honestly rebound, active or changed
            # material is not the reviewed isolated source scope.
            for field,value in (("compiled",True),("tested",True),("goToolVendor",True),("buildTool",True),
                                 ("actualPhysicalMetadataAndContentSHA256",{**role["beforeMaterialSHA256"],"zip":"0"*64}),
                                 ("isolatedAuditMaterialSHA256",{**role["isolatedAuditMaterialSHA256"],"zip":"1"*64})):
                wrong=json.dumps({"modules":[{**source_row,field:value}]}).encode()
                rebound={**rec,"toolSourceProof":{**rec["toolSourceProof"],"moduleRolesSHA256":ar.sha(wrong)}}
                with self.subTest(role=field):self.assertEqual(evaluate(record=rebound,roles=wrong)["acceptedRiskFindings"],0)
            linked_bad=linked+("\tdep\t"+n+"\tv"+v+"\th1:example\n").encode();(raw/"build-info.txt").write_bytes(linked_bad)
            rebound={**rec,"resolvedInputs":{**rec["resolvedInputs"],"build-info.txt":ar.sha(linked_bad)}}
            self.assertEqual(evaluate(record=rebound)["acceptedRiskFindings"],0)
            (raw/"build-info.txt").write_bytes(linked)
            replace=json.dumps({"Path":n,"Version":"v"+v,"Replace":{"Path":"example.org/other","Version":"v1.0.0"}}).encode();(raw/"selected-modules.json").write_bytes(replace)
            rebound={**rec,"resolvedInputs":{**rec["resolvedInputs"],"selected-modules.json":ar.sha(replace)}}
            self.assertEqual(evaluate(record=rebound)["acceptedRiskFindings"],0)

    def keycloak_fixture(self):
        p=self.policy["keycloak"];groups={}
        for i,w in enumerate(p["rpmRaw62"]+[p["javaRaw1"]]):
            java=w is p["javaRaw1"];kind="jar" if java else "redhat"
            r=groups.setdefault(kind,{"Type":kind,"Packages":[],"Vulnerabilities":[]})
            ident={"PURL":"pkg:maven/io.opentelemetry/opentelemetry-api@1.62.0" if java else w["actualPURL"],
                   "UID":ar.sha((str(i)+w["PkgName"]).encode())[:16]}
            pkg={"Identifier":ident,"Name":w["PkgName"],"Version":w["InstalledVersion"] if java else w["actualBinaryVersion"]}
            if not java:
                pkg.update({"ID":"pkg"+str(i),"Release":w["actualBinaryRelease"],"Arch":w["actualPackageArch"],
                    "SrcName":w["actualSourceName"],"SrcVersion":w["actualSourceVersion"],"SrcRelease":w["actualSourceRelease"]})
            finding={n:w[n] for n in ar.TRIVY_TUPLE};finding["PkgIdentifier"]=ident
            if not java:finding["PkgID"]=pkg["ID"]
            r["Packages"].append(pkg);r["Vulnerabilities"].append(finding)
        entry={"consumers":["preprod:idp"],"status":"measured","reportSha256":"c"*64,
               "image":p["actualOfficialImage"],"findings":p["originalSeverityCounts"]}
        live={k:True for k in ("onlyInternalIdentityNetwork","noDirectPublishedPorts","exactReadOnlyRealmMount","webLoopbackOnly")}
        return entry,{"Results":list(groups.values())},live

    def test_idp_exact_scope_and_unmodified_original_all_63(self):
        entry,raw,live=self.keycloak_fixture();ctx={"job":"preproduction"}
        hashes=self.policy["keycloak"]["publicMitigationSourceSHA256"]
        def eval(entry=entry,raw=raw,live=live,ctx=ctx,hashes=hashes):
            return ar.image_risks(self.policy,ctx,entry,raw,"c"*64,hashes,live,63)
        result=eval();self.assertEqual((result["rawOriginalFindings"],result["acceptedRiskFindings"],result["unresolvedFindings"]),(63,63,0))
        for params in ({"entry":{**entry,"consumers":["preprod:idp","api:final"]}},{"ctx":None},
                       {"live":{**live,"webLoopbackOnly":False}},{"hashes":{}},
                       {"entry":{**entry,"image":{**entry["image"],"layers":[]}}}):
            with self.subTest(keys=list(params)):self.assertEqual(eval(**params)["unresolvedFindings"],63)
        for field in ("InstalledVersion","LastModifiedDate","VulnerabilityID","FixedVersion"):
            wrong=copy.deepcopy(raw);wrong["Results"][0]["Vulnerabilities"][0][field]="changed"
            with self.subTest(field=field):self.assertEqual(eval(raw=wrong)["unresolvedFindings"],63)
        wrong=copy.deepcopy(raw);wrong["Results"][0]["Packages"][0]["SrcName"]="changed"
        self.assertEqual(eval(raw=wrong)["unresolvedFindings"],63)

    def test_public_projection_does_not_hide_unrepaired_risks(self):
        item=ar.result(10,[{"id":"public"}],self.context,reason="fixture",original_sha="d"*64,previously_reviewed=5)
        counts=accepted_risk_counts(item,10);self.assertEqual((10,5,1,4),tuple(counts[k] for k in ("rawOriginalFindings","previouslyReviewedNotApplicable","acceptedRiskFindings","unresolvedFindings")))
        with self.assertRaises(ValueError):accepted_risk_counts({**item,"unresolvedFindings":0},10)
        expired=ar.expire(item);self.assertEqual(accepted_risk_counts(expired,10)["unresolvedFindings"],5)
        self.assertEqual(expired["expiredCandidateRows"],item["acceptedUnremediatedRiskRows"])


class GosuScopeTests(unittest.TestCase):
    @staticmethod
    def nm_row(address, size, kind, name):
        addr = f"{address:8x}" if kind != "U" else " " * 8
        return f"{addr} {size:10d} {kind} {name}\n".encode()

    def fixture(self):
        sha="a"*64;locks={"go.mod":"b"*64,"go.sum":"c"*64};payload={".":["file",493,sha,True]}
        raw={"gosu-compile-locks.sha256":("b"*64+"  go.mod\n"+"c"*64+"  go.sum\n").encode(),
            "gosu-compile-binary.sha256":(sha+"  /gosu\n").encode(),"gosu-compile-env.json":json.dumps(gs.ENV).encode(),
            "gosu-compiled-packages.txt":b"runtime\ngithub.com/moby/sys/user\ngithub.com/tianon/gosu\n",
            "gosu-nm-status.txt":b"0\n","gosu-nm.txt":self.nm_row(0,0,"_","go.go")+self.nm_row(0x1234,12,"T","runtime.main")+self.nm_row(0x2345,23,"T","main.main")}
        info=b"/gosu: go1.27.5\n\tpath\tgithub.com/tianon/gosu\n\tmod\tgithub.com/tianon/gosu\tv1.20.0\t\n"
        info+=b"".join(b"\tbuild\t"+(k+"="+v+"\n").encode() for k,v in {"CGO_ENABLED":"0","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1","-trimpath":"true","-buildmode":"exe","-compiler":"gc",
            "vcs":"git","vcs.revision":"1.20","vcs.modified":"false"}.items())
        raw["gosu-build-info"]=info
        kw={"source_locks":locks,"before":payload,"after":payload,"builder":{"configDigest":"x","layers":["a"]},
            "final":{"configDigest":"y","layers":["b"]},"build_info":info}
        return raw,kw

    def test_gosu_positive_is_scope_only(self):
        raw,kw=self.fixture();p=gs.proof(raw,**kw)
        self.assertEqual(p["state"],"not-observed-in-complete-graph-and-nm")
        self.assertTrue(p["scopeCompleteForCollection"]);self.assertIn("not-assessed",p["actualVulnerabilityDisposition"])
        self.assertEqual(p["nmExactNormSymbols"],0)
        self.assertEqual(p["actualCopiedBinarySHA256"],"a"*64)

    def test_gosu_norm_and_unknown_never_become_a_pass(self):
        raw,kw=self.fixture()
        changes={"gosu-compiled-packages.txt":(gs.NORM+"\n").encode()+raw["gosu-compiled-packages.txt"]}
        self.assertEqual(gs.proof({**raw,**changes},**kw)["state"],"actual-norm-observed")
        row=self.nm_row(0x3456,10,"T",gs.NORM+".Form.method")
        self.assertEqual(gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+row},**kw)["state"],"actual-norm-observed")
        for nm,status in ((b"",b"0\n"),(b"unrecognised\n",b"0\n"),(b"",b"1\n")):
            with self.subTest(status=status):
                p=gs.proof({**raw,"gosu-nm-status.txt":status,"gosu-nm.txt":nm},**kw)
                self.assertEqual(p["state"],"unknown-nm-unavailable-or-ambiguous")
                self.assertFalse(p["scopeCompleteForCollection"]);self.assertIsNone(p["nmExactNormSymbols"])

    def test_gosu_official_undefined_nm_shape_never_proves_a_norm_reference_absent(self):
        raw,kw=self.fixture()
        official=lambda name,size=0:self.nm_row(0,size,"U",name)
        normal=gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+official("externally_undefined")},**kw)
        self.assertEqual(normal["state"],"not-observed-in-complete-graph-and-nm")
        self.assertEqual((normal["nmDefinedNonzeroSymbols"],normal["nmUndefinedSymbols"],normal["nmUndefinedNormSymbols"]),(2,1,0))
        self.assertTrue(normal["scopeCompleteForCollection"])
        norm=gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+official(gs.NORM+".Form.method")},**kw)
        self.assertEqual(norm["state"],"unknown-norm-undefined-symbol")
        self.assertEqual(norm["nmUndefinedNormSymbols"],1)
        for malformed in (official("external",1),b" 1234 0 U external\n",b" 0 U external\n"):
            with self.subTest(malformed=malformed):
                proof=gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+malformed},**kw)
                self.assertEqual(proof["state"],"unknown-nm-unavailable-or-ambiguous")
                self.assertFalse(proof["scopeCompleteForCollection"])

    def test_gosu_exact_official_elf_classes_and_linker_file_marker(self):
        raw, kw = self.fixture()
        # Go 1.27.5 published linux/amd64 ELF has T,t,R,r,D,d,B,b
        # plus the single absolute zero-size local go.go file symbol.
        legit = b"".join(self.nm_row(0x5000+i,1,kind,"legit."+kind)
                         for i,kind in enumerate("TtRrDdBb"))
        legit += self.nm_row(0,0,"u","local.undef")
        good = gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+legit},**kw)
        self.assertEqual(good["state"],"not-observed-in-complete-graph-and-nm")
        self.assertEqual((good["nmDefinedNonzeroSymbols"],good["nmUndefinedSymbols"]),(10,1))
        # Neither local undefined nor zero-size target labels can clear the target.
        target = gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+self.nm_row(0,0,"u",gs.NORM+".Form")},**kw)
        self.assertEqual(target["state"],"unknown-norm-undefined-symbol")
        for suffix in (self.nm_row(0,0,"_","go.go"),self.nm_row(0,0,"_","unreviewed"),
                       self.nm_row(1,0,"_","go.go"),self.nm_row(0,1,"_","go.go"),
                       self.nm_row(0,0,"?","unknown"),self.nm_row(0,0,"S","illegal"),
                       self.nm_row(0,1,"u","bad"),self.nm_row(1,0,"u","bad"),
                       self.nm_row(0x3456,0,"T",gs.NORM+".Form")):
            with self.subTest(suffix=suffix):
                result=gs.proof({**raw,"gosu-nm.txt":raw["gosu-nm.txt"]+suffix},**kw)
                self.assertFalse(result["scopeCompleteForCollection"])
                self.assertEqual(result["state"],"unknown-nm-unavailable-or-ambiguous")
        no_marker=raw["gosu-nm.txt"].replace(self.nm_row(0,0,"_","go.go"),b"",1)
        wrong_main=raw["gosu-nm.txt"].replace(self.nm_row(0x2345,23,"T","main.main"),self.nm_row(0x2345,23,"R","main.main"))
        for nm in (no_marker,wrong_main,raw["gosu-nm.txt"].rstrip(b"\n")):
            self.assertFalse(gs.proof({**raw,"gosu-nm.txt":nm},**kw)["scopeCompleteForCollection"])

    def test_gosu_projection_never_emits_unknown_raw_values(self):
        raw,kw=self.fixture();proof=gs.proof(raw,**kw)
        projected=gs.safe_projection(proof)
        self.assertEqual(projected["state"],"not-observed-in-complete-graph-and-nm")
        self.assertEqual(projected["nmDefinedNonzeroSymbols"],2)
        marker="ARBITRARY_PRIVATE_VALUE"
        invalid=gs.safe_projection({**proof,"state":marker})
        self.assertEqual(invalid["state"],"unavailable")
        self.assertIsNone(invalid["nmExit"])
        malformed=gs.safe_projection({**proof,"nmExit":True,"nmExactNormSymbols":marker})
        self.assertIsNone(malformed["nmExit"]);self.assertIsNone(malformed["nmExactNormSymbols"])
        self.assertNotIn(marker,json.dumps(malformed))

    def test_gosu_official_goenv_effective_empty_offline_exact(self):
        raw,kw=self.fixture()
        self.assertEqual(gs.ENV["GOENV"],"")
        self.assertEqual((gs.ENV["GOPROXY"],gs.ENV["GOSUMDB"]),("off","off"))
        gs.proof(raw,**kw)
        for field,value in (("GOENV","off"),("GOENV","/synthetic/config"),("GOENV",None),
                            ("GOPROXY","https://example.invalid"),("GOSUMDB","sum.golang.org"),
                            ("GOFLAGS","-mod=mod"),("GOWORK","/synthetic/work"),("UNKNOWN","")):
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                gs.proof({**raw,"gosu-compile-env.json":json.dumps({**gs.ENV,field:value}).encode()},**kw)
        duplicate=raw["gosu-compile-env.json"][:-1]+b', "GOENV": ""}'
        with self.assertRaises(ValueError):gs.proof({**raw,"gosu-compile-env.json":duplicate},**kw)
        recipe=(Path(__file__).resolve().parents[2]/"deploy/docker/postgres/Dockerfile").read_text()
        self.assertIn('ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS=""',recipe)
        self.assertIn('test "$GOENV" = off && test "$GOWORK" = off && test -z "$GOFLAGS"',recipe)
        self.assertIn('test "$CGO_ENABLED" = 0 && test "$GOTOOLCHAIN" = local',recipe)
        self.assertIn("GOPROXY=off GOSUMDB=off FAKEGIT_GO_REVISION=1.20 FAKEGIT_GO_SEMVER=v1.20.0 go list -mod=readonly",recipe)
        self.assertIn("GOPROXY=off GOSUMDB=off go env -json GOVERSION GOOS GOARCH CGO_ENABLED GOTOOLCHAIN GOENV GOWORK GOAMD64 GOFLAGS GOPROXY GOSUMDB",recipe)

    def test_gosu_wrong_copy_magic_lock_graph_env_reject(self):
        raw,kw=self.fixture()
        for name,data in (("gosu-compile-binary.sha256",b"wrong"),("gosu-compile-locks.sha256",b"wrong"),
                          ("gosu-compile-env.json",b"{}"),("gosu-compiled-packages.txt",b"runtime\n")):
            with self.subTest(name=name),self.assertRaises(ValueError):gs.proof({**raw,name:data},**kw)
        with self.assertRaises(ValueError):gs.proof(raw,**{**kw,"after":{".":["file",493,"a"*64,False]}})
        with self.assertRaises(ValueError):gs.proof(raw,**{**kw,"before":{".":["file",493,"a"*64,False]},"after":{".":["file",493,"a"*64,False]}})
