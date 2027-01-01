import ast
import base64
from pathlib import Path
import copy
import json
import unittest
import maven_descriptor_scope as m


def report(coords,positives):
    q=[{"package":{"ecosystem":"Maven","name":n},"version":v} for n,v in sorted(coords)]
    a=[{"vulns":[{"id":i,"modified":modified} for (n,v,i),modified in positives.items() if (n,v)==c]} for c in sorted(coords)]
    return {"complete":True,"queries":q,"responses":a,"originalPages":[{"queries":q,"queryIndices":list(range(len(q))),"responseBase64":base64.b64encode(json.dumps({"results":a}).encode()).decode()}]}


def path(n,v,ext):
    g,a=n.split(":");return g.replace(".","/")+"/"+a+"/"+v+"/"+a+"-"+v+"."+ext


class MavenDescriptorCodeScopeTests(unittest.TestCase):
    def fixture(self):
        n="org.apache.commons:commons-lang3";old="3.16.0";new="3.20.0";ident="GHSA-j288-q9x7-2f5v";policy=m.policy_document();scope=policy["scopes"]["verify:build"]
        row=next(x for x in scope["originalRows"] if x["coordinate"]==n);self.assertEqual(row["oldVersion"],old);r=copy.deepcopy(row);r["markerVersions"]=[new];r["additionalRequiredCoordinates"]=[]
        a={"sha256":"a"*64,"bytes":100,"inspection":{"metadata":[{"publicTarget":n,"version":new}],"publicNamespaceMarkers":{n:{"count":1,"identitySHA256":"b"*64}},"nested":[]},"status":"inspected"}
        archive={"physicalArchiveCoverageComplete":True,"binding":{"mode":"package"},"repositoryArchives":{path(n,new,"jar"):a},"launcherArchives":{},"application":None,"counts":{"unboundNestedArchives":0,"uninspectedArchives":0},"verifiedEmbeddedPublicOrigins":[]}
        physical={path(n,old,"pom"):"c"*64,path(n,new,"jar"):"a"*64};realm={"actualPluginRealmJars":{path(n,new,"jar"):"a"*64}};summary={"physicalRealmJars":1};scope.update({"physicalMaterialCount":2,"physicalMaterialSHA256":"d"*64,"physicalMaterialCanonicalMapSHA256":m.sha(m.canonical(physical)),"realmJarCount":1,"application":None,"archiveScopeCounts":archive["counts"],"verifiedEmbeddedPublicOrigins":[],"markers":{n:m.current_markers(archive,n)},"originalRows":[r]})
        positives={(n,old,ident):r["modified"]};coords={(n,old),(n,new)}
        return policy,n,old,new,ident,physical,archive,summary,realm,coords,positives

    def run_case(self,args,wire="d"*64):
        policy,n,old,new,ident,physical,archive,summary,realm,coords,positives=args
        raw=report(coords,positives);before=copy.deepcopy(raw);result=m.disposition("maven-build",False,raw,archive,physical,summary,realm,policy=policy,material_wire_sha=wire);self.assertEqual(raw,before);return result

    def test_fixed_policy_contains_all_nineteen_exact_rows_and_official_maven_package_rows(self):
        p=m.policy_document();self.assertEqual(sum(len(x["originalRows"]) for x in p["scopes"].values()),19)
        self.assertEqual(len(p["officialAdvisories"]),9)
        for s in p["scopes"].values():
            for r in s["originalRows"]:
                o=p["officialAdvisories"][r["id"]];match=[a for a in o["affected"] if a["package"]["ecosystem"]=="Maven" and a["package"]["name"]==r["coordinate"]]
                self.assertEqual(match,r["officialExactAffectedRows"]);self.assertTrue(match)

    def test_exact_pom_role_preserves_every_original_positive_and_unknown(self):
        a=self.fixture();a[-1][(a[1],a[2],"GHSA-unknown")]=a[-1][(a[1],a[2],a[4])]
        d=self.run_case(a);self.assertEqual((d["rawOriginalFindings"],d["matchedReviewedNotApplicable"],d["unresolvedFindings"]),(2,1,1));self.assertEqual(d["unresolvedOriginalRows"][0]["id"],"GHSA-unknown");self.assertTrue(d["actualScopeIdentityMatches"])

    def test_missing_or_changed_physical_marker_realm_range_or_queries_never_disposes(self):
        for variant in ("physical","old-jar","realm","uninspected","old-embedded","marker","official-scope","provider","required-query","current-positive","alternate-coordinate","unknown-origin"):
            with self.subTest(variant=variant):
                a=self.fixture();policy,n,old,new,ident,physical,archive,summary,realm,coords,positives=a;scope=policy["scopes"]["verify:build"];r=scope["originalRows"][0];entry=archive["repositoryArchives"][path(n,new,"jar")]
                if variant=="physical":physical[path(n,old,"pom")]="f"*64
                if variant=="old-jar":
                    physical[path(n,old,"jar")]="e"*64;scope["physicalMaterialCount"]=len(physical);scope["physicalMaterialCanonicalMapSHA256"]=m.sha(m.canonical(physical))
                if variant=="realm":realm["actualPluginRealmJars"][path(n,new,"jar")]="e"*64
                if variant=="uninspected":archive["physicalArchiveCoverageComplete"]=False
                if variant=="old-embedded":entry["inspection"]["metadata"].append({"publicTarget":n,"version":old})
                if variant=="marker":entry["inspection"]["publicNamespaceMarkers"][n]["identitySHA256"]="d"*64
                if variant=="official-scope":r["officialExactAffectedRows"]=[]
                if variant=="provider":positives[(n,old,ident)]="changed-provider"
                if variant=="required-query":coords.remove((n,new))
                if variant=="current-positive":positives[(n,new,ident)]="current-positive"
                if variant=="alternate-coordinate":coords.add((r["alternateAbsentFromPriorQueries"][0],"1"))
                if variant=="unknown-origin":entry["inspection"]["metadata"]=[];scope["markers"][n]=m.current_markers(archive,n)
                self.assertEqual(self.run_case(a)["matchedReviewedNotApplicable"],0)

    def test_fixed_public_maven_reason_counts_never_expose_row_or_missing_identity(self):
        a=self.fixture();d=self.run_case(a)
        def project(item):return m.safe_projection({"maven-build":{"reviewedDescriptorScopeDisposition":item}})["maven-build"]
        good=project(d)
        self.assertEqual((good["available"],good["raw"],good["matched"],good["unresolved"]),(True,1,1,0))
        self.assertTrue(all(good["identityChecks"].values()))
        a=self.fixture();a[5][path(a[1],a[2],"pom")]="f"*64
        mismatch=self.run_case(a);safe=project(mismatch)
        self.assertFalse(safe["identityChecks"]["physicalMaterialDigest"])
        self.assertTrue(safe["identityChecks"]["physicalMaterialCount"])
        self.assertEqual(safe["reasonCounts"]["scopeIdentityMismatch"],1)
        marker="UNTRUSTED_PRIVATE_FREE_TEXT"
        d=copy.deepcopy(mismatch);d["unresolvedOriginalRows"][0]["reason"]=marker
        d["unresolvedOriginalRows"][0]["id"]=marker
        d["unresolvedOriginalRows"][0]["path"]=marker
        safe=project(d)
        self.assertEqual(safe["unknownReasonCount"],1)
        self.assertNotIn(marker,json.dumps(safe))
        for broken in ({**d,"actualScopeIdentityChecks":{}},{**d,"unresolvedFindings":True},
                       {**d,"unresolvedOriginalRows":[]},{**d,"actualScopeIdentityMatches":True}):
            self.assertEqual(project(broken),{"available":False})

    def test_fixed_digest_diagnostic_does_not_relax_canonical_gate(self):
        policy,n,old,new,ident,physical,archive,summary,realm,coords,positives=self.fixture()
        frozen=policy["scopes"]["verify:build"];wire=m.sha(b"synthetic wire")
        # A historical match only in the wire digest must remain unresolved.
        frozen["physicalMaterialSHA256"]=wire
        frozen["physicalMaterialCanonicalMapSHA256"]="e"*64
        item=m.disposition("maven-build",False,report(coords,positives),archive,physical,summary,realm,
                           policy=policy,material_wire_sha=wire)
        self.assertEqual(item["unresolvedFindings"],1)
        def safe(d):return m.safe_projection({"maven-build":{"reviewedDescriptorScopeDisposition":d}})["maven-build"]
        got=safe(item)
        self.assertEqual(got["physicalMaterialDigestComparison"],{"expectedReviewedSHA256":wire,"expectedCanonicalMapSHA256":"e"*64,
                         "currentCanonicalMapSHA256":m.sha(m.canonical(physical)),"currentFingerprintWireSHA256":wire})
        self.assertFalse(got["identityChecks"]["physicalMaterialDigest"])
        frozen["physicalMaterialCanonicalMapSHA256"]=m.sha(m.canonical(physical))
        self.assertEqual(self.run_case((policy,n,old,new,ident,physical,archive,summary,realm,coords,positives),wire)["matchedReviewedNotApplicable"],1)
        self.assertEqual(self.run_case((policy,n,old,new,ident,physical,archive,summary,realm,coords,positives),"f"*64)["unresolvedFindings"],1)
        self.assertEqual(self.run_case((policy,n,old,new,ident,physical,archive,summary,realm,coords,positives),None)["unresolvedFindings"],1)
        for value in ("private arbitrary",True,{"path":"private"}):
            broken=copy.deepcopy(item);broken["actualPhysicalMaterialDigestComparison"]["currentFingerprintWireSHA256"]=value
            self.assertEqual(safe(broken),{"available":False})

    def test_actual_build_scope_keeps_maven_artifacts_distinct_from_python_physical(self):
        tree=ast.parse(Path(m.__file__).with_name("build_inputs.py").read_text())
        fn=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=="resolved_dependencies")
        stores=[n for n in ast.walk(fn) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store) and n.id=="maven_stage_artifacts"]
        self.assertEqual(len(stores),1)
        assignment=next(n for n in ast.walk(fn) if isinstance(n,ast.Assign) and any(t is stores[0] for t in n.targets))
        self.assertIsInstance(assignment.value,ast.Call);self.assertEqual(assignment.value.func.id,"maven_artifact_map")
        calls=[n for n in ast.walk(fn) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=="disposition" and isinstance(n.func.value,ast.Name) and n.func.value.id=="maven_descriptor_scope"]
        self.assertEqual(len(calls),2)
        self.assertEqual({(c.args[3].id,c.args[4].id) for c in calls},{("stage_scope","maven_stage_artifacts"),("ci_archive_scope","ci_artifacts")})
        self.assertTrue(any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="physical" for t in n.targets) and isinstance(n.value,ast.Subscript) and n.value.slice.value=="pythonNativePhysical" for n in ast.walk(fn)))

    def test_recursive_marker_and_distinct_plexus_xml_origin_exact(self):
        n="org.codehaus.plexus:plexus-utils";x=m.XML_MARKER
        row={"sha256":x["archiveSHA256"],"bytes":x["bytes"],"status":"inspected","inspection":{"metadata":[],"publicNamespaceMarkers":{n:{"count":25,"identitySHA256":x["namespaceIdentitySHA256"]}},"nested":[]}}
        archive={"repositoryArchives":{"xml.jar":row},"launcherArchives":{},"application":None}
        d=m.current_markers(archive,n);self.assertEqual(d["markerRows"],[x]);self.assertEqual(d["metadataVersionCounts"],{})
        row["inspection"]["publicNamespaceMarkers"][n]["identitySHA256"]="0"*64
        self.assertNotIn("separateVerifiedOrigin",m.current_markers(archive,n)["markerRows"][0])


if __name__=="__main__":unittest.main()
