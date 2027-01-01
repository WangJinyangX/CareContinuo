"""Synthetic Maven material boundaries only; no network, Docker or real service data."""
import copy
import io
import json
from pathlib import Path
import stat
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile, ZipInfo, ZIP_STORED

import maven_archive_scope as scope
from build_inputs import tar_inventory


def jar(items):
    buf=io.BytesIO()
    with ZipFile(buf,"w",compression=ZIP_STORED) as archive:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore",UserWarning)
            for name,body in items:archive.writestr(name,body)
    return buf.getvalue()


def inspect(body):
    return scope.archive_row(io.BytesIO(body),len(body),scope.sha(body))


class ActualMavenArchiveScopeTests(unittest.TestCase):
    def setUp(self):
        self.lib=jar([("org/apache/commons/io/Synthetic.class",b"synthetic class bytes"),
                      ("META-INF/maven/commons-io/commons-io/pom.properties",b"groupId=commons-io\nartifactId=commons-io\nversion=2.22.0\n"),
                      ("META-INF/maven/commons-io/commons-io/pom.xml",b"<project><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.22.0</version></project>")])
        self.row=inspect(self.lib)
        self.repo={"commons-io/commons-io/2.22.0/commons-io-2.22.0.jar":self.row}
        self.launcher={"lib/synthetic-"+str(i)+".jar":self.row for i in range(51)}
        self.expected_repo={k:v["sha256"] for k,v in self.repo.items()}
        self.expected_launcher={k:v["sha256"] for k,v in self.launcher.items()}
        self.app=inspect(jar([("BOOT-INF/classes/private/application/Synthetic.class",b"synthetic-private-class"),
                              ("BOOT-INF/classes/META-INF/maven/private/app/pom.properties",b"private synthetic metadata"),
                              ("BOOT-INF/lib/known.jar",self.lib)]))

    def report(self,app=None,mode="package",repo=None,expected=None):
        app=self.app if app is None and mode!="resolve" else app
        return scope.scope_report(self.repo if repo is None else repo,self.launcher,app,
            expected_repository=self.expected_repo if expected is None else expected,expected_launcher=self.expected_launcher,
            application_sha=app["sha256"] if app is not None else None,binding={"mode":mode})

    def test_full_nested_scope_and_private_names_not_retained(self):
        result=self.report();self.assertTrue(result["physicalArchiveCoverageComplete"]);self.assertEqual(result["counts"]["nestedArchives"],1)
        raw=json.dumps(result)
        for forbidden in ("private/application", "private/app", "synthetic-private-class", "Synthetic.class", "private synthetic metadata", "BOOT-INF/lib/known.jar"):
            self.assertNotIn(forbidden,raw)
        self.assertIn("commons-io:commons-io",raw)
        self.assertIn("2.22.0",raw)
        self.assertTrue(result["advisoryDisposition"].startswith("none;"))
        self.assertEqual(self.row["inspection"]["publicNamespaceMarkers"]["commons-io:commons-io"]["count"],1)

    def test_unknown_nested_magic_not_silently_skipped(self):
        child=jar([("other/Synthetic.class",b"unknown origin")])
        app=inspect(jar([("BOOT-INF/classes/payload.data",child)]))
        result=self.report(app);self.assertFalse(result["physicalArchiveCoverageComplete"])
        self.assertEqual(result["counts"]["unboundNestedArchives"],1)
        self.assertTrue(result["advisoryDisposition"].startswith("none;"))

    def test_corrupt_duplicate_link_and_unsafe_members_remain_unresolved(self):
        link=ZipInfo("synthetic-link");link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
        bodies=(b"not a jar",jar([("same",b"one"),("same",b"two")]),jar([("../synthetic",b"x")]),
                jar([(link,b"synthetic target")]),jar([("not-dir",b"x"),("not-dir/child",b"y")]),
                jar([("entry",b"unique CRC bytes")]).replace(b"unique CRC bytes",b"changed CRC text"))
        for body in bodies:
            with self.subTest(sha=scope.sha(body)):
                row=inspect(body);self.assertEqual(row["status"],"unresolved");self.assertEqual(row["sha256"],scope.sha(body))
                report=self.report(row);self.assertFalse(report["physicalArchiveCoverageComplete"]);self.assertEqual(report["counts"]["uninspectedArchives"],1)
                self.assertNotIn("inspection",row)

    def test_size_depth_and_ambiguous_public_metadata_rejected(self):
        with patch.object(scope,"MAX_DEPTH",0):
            self.assertEqual(inspect(jar([("nested.jar",self.lib)]))["status"],"unresolved")
        with patch.object(scope,"MAX_EXPANDED",8):
            self.assertEqual(inspect(self.lib)["status"],"unresolved")
        body=jar([("META-INF/maven/commons-io/commons-io/pom.properties",b"groupId=commons-io\nartifactId=commons-io\nversion=2.5\nversion=2.22.0\n")])
        self.assertEqual(inspect(body)["status"],"unresolved")

    def test_public_metadata_rejects_java_alternate_or_ambiguous_syntax(self):
        exact=b"# synthetic publisher metadata\r\ngroupId=commons-io\r\nartifactId=commons-io\r\nversion=2.22.0\r\n"
        self.assertEqual(scope.metadata_version(exact,"commons-io:commons-io"),"2.22.0")
        canonical=b"groupId=commons-io\nartifactId=commons-io\nversion=2.22.0\n"
        for changed in (canonical.replace(b"groupId=",b"groupId:"),canonical.replace(b"groupId=",b"groupId "),
            canonical.replace(b"groupId=",b"grou\\u0070Id="),canonical.replace(b"version=2.22.0",b"version=2.\\\n22.0"),
            canonical+b"version:2.5\n",canonical+b"version\t2.5\n",canonical+b"unknown=value\n",canonical.replace(b"version=2.22.0",b"version=2.22.0 "),
            b"# comment\rversion=2.5\n"+canonical):
            with self.subTest(identity=scope.sha(changed)),self.assertRaises(ValueError):
                scope.metadata_version(changed,"commons-io:commons-io")

    def test_recursive_public_metadata_pairs_are_additional_query_inputs_not_clearance(self):
        def component(group,artifact,version):
            root=f"META-INF/maven/{group}/{artifact}"
            return [(root+"/pom.properties",f"groupId={group}\nartifactId={artifact}\nversion={version}\n".encode()),
                    (root+"/pom.xml",f'<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version></project>'.encode())]
        child=jar(component("commons-io","commons-io","2.21.0")+[("synthetic/relocated/Runtime.class",b"synthetic bytes")])
        container=jar(component("org.apache.maven.shared","maven-shared-utils","3.3.4")+[("private/inner.data",child)])
        repo=self.repo|{"synthetic-parent.jar":inspect(container),"synthetic-child.jar":inspect(child)}
        expected={k:v["sha256"] for k,v in repo.items()}
        result=self.report(repo=repo,expected=expected)
        self.assertTrue(result["physicalArchiveCoverageComplete"])
        declared={("commons-io:commons-io","2.21.0"),("commons-io:commons-io","2.22.0"),("org.apache.maven.shared:maven-shared-utils","3.3.4")}
        self.assertEqual(set(map(tuple,result["declaredPublicMetadataCoordinates"])),declared)
        self.assertEqual(scope.embedded_coordinates(result),set())
        old={('commons-io:commons-io','2.5')}
        self.assertEqual(scope.advisory_coordinates(old,result),old|declared)
        self.assertIn("declaration only",result["publicMetadataCoordinateRole"])
        self.assertTrue(result["advisoryDisposition"].startswith("none;"))
        for change in ([],result["declaredPublicMetadataCoordinates"][:-1],result["declaredPublicMetadataCoordinates"]+[["private:component","1.0"]],list(reversed(result["declaredPublicMetadataCoordinates"]))):
            with self.assertRaises(ValueError):scope.advisory_coordinates(old,result|{"declaredPublicMetadataCoordinates":change})
        incomplete=self.report(inspect(jar([("missing-origin.jar",child)])))
        self.assertFalse(incomplete["physicalArchiveCoverageComplete"])
        self.assertIn(("commons-io:commons-io","2.21.0"),scope.advisory_coordinates(old,incomplete))

    def test_public_metadata_pair_requires_same_parent_and_exact_xml_gav(self):
        root="META-INF/maven/commons-io/commons-io"
        props=b"groupId=commons-io\nartifactId=commons-io\nversion=2.22.0\n"
        pom=b"<project><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.22.0</version></project>"
        # An inherited literal version/group is allowed, arbitrary model evaluation isn't.
        inherited=b'<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>commons-io</groupId><artifactId>public-parent</artifactId><version>2.22.0</version></parent><artifactId>commons-io</artifactId></project>'
        self.assertEqual(scope.metadata_pom_version(inherited,"commons-io:commons-io"),"2.22.0")
        for items in (
            [(root+"/pom.properties",props)],[(root+"/pom.xml",pom)],
            [(root+"/pom.properties",props),("another/"+root+"/pom.xml",pom)],
            [(root+"/pom.properties",props),(root+"/pom.xml",pom.replace(b"2.22.0",b"2.5"))],
            [(root+"/pom.properties",props),(root+"/pom.xml",pom.replace(b"<artifactId>commons-io",b"<artifactId>other"))],
            [(root+"/pom.properties",props),(root+"/pom.xml",pom.replace(b"2.22.0",b"${public.version}"))],
            [(root+"/pom.properties",props),(root+"/pom.xml",pom.replace(b"</version>",b"</version><version>2.5</version>"))],
            [(root+"/pom.properties",props),(root+"/pom.xml",b"<!DOCTYPE project>"+pom)],
            [(root+"/pom.properties",props),(root+"/pom.xml",pom),("another/"+root+"/pom.properties",props),("another/"+root+"/pom.xml",pom)],
        ):
            with self.subTest(entries=len(items)):
                row=inspect(jar(items));self.assertEqual(row["status"],"unresolved")
                self.assertFalse(self.report(row)["physicalArchiveCoverageComplete"])

    def test_actual_verify_new_application_command_end_identity_and_replacement(self):
        from maven_tool import fresh_verify_application,actual_verify_application,validate_verify_application_receipt
        with TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/"target";p=target/"carecontinuo-api.jar"
            fresh_verify_application(p);target.mkdir();fresh_verify_application(p)
            p.write_bytes(self.lib)
            with self.assertRaises(ValueError):fresh_verify_application(p)
            self.assertEqual(p.read_bytes(),self.lib)
            proof=actual_verify_application(p)
            record={"mode":"verify","commandExit":0,"actualVerifyApplication":proof}
            self.assertEqual(validate_verify_application_receipt(record,"verify"),proof)
            self.assertEqual(proof,{"path":"target/carecontinuo-api.jar","bytes":len(self.lib),"sha256":scope.sha(self.lib)})
            self.assertEqual(scope.host_archive(p,target,proof["sha256"]),self.row)
            altered=self.lib.replace(b"synthetic class bytes",b"replacement jar bytes")
            self.assertNotEqual(altered,self.lib)
            p.write_bytes(altered)
            with self.assertRaises(ValueError):scope.host_archive(p,target,proof["sha256"])
            self.assertNotEqual(actual_verify_application(p),proof)
            for bad in ({"mode":"verify","commandExit":0},record|{"commandExit":1},record|{"commandExit":False},record|{"actualVerifyApplication":proof|{"path":"target/other.jar"}},
                        record|{"actualVerifyApplication":proof|{"bytes":0}},record|{"actualVerifyApplication":proof|{"sha256":"wrong"}}):
                with self.assertRaises(ValueError):validate_verify_application_receipt(bad,"verify")
            self.assertIsNone(validate_verify_application_receipt({"mode":"resolve","commandExit":0},"resolve"))
            with self.assertRaises(ValueError):validate_verify_application_receipt(record|{"mode":"resolve"},"resolve")

    def test_legacy_zero_directory_only_exact_archive_member_and_attributes(self):
        directory="META-INF/maven/synthetic.public/group/"
        def legacy_zip(path=directory,data=b"",attr=0xffff0010):
            member=ZipInfo(path);member.create_system=3;member.external_attr=attr
            return jar([(member,data),("safe.class",b"synthetic")])
        raw=legacy_zip();digest=scope.sha(raw);path_hash=scope.sha(directory.rstrip("/").encode())
        expected={digest:{"bytes":len(raw),"pathSHA256":[path_hash]}}
        self.assertEqual(inspect(raw)["status"],"unresolved")
        with patch.dict(scope.LEGACY_EMPTY_DIRECTORY_ARCHIVES,expected,clear=True):
            row=inspect(raw);self.assertEqual(row["status"],"inspected")
            self.assertEqual(row["inspection"]["legacyEmptyDirectories"],[{"pathSHA256":path_hash,"createSystem":3,"externalAttrHex":"ffff0010","bytes":0,"compressedBytes":0,"CRC32":0,"flagBits":0,"extraBytes":0}])
            changed=legacy_zip(path=directory.replace("group","other"))
            # A caller claiming the reviewed archive SHA for different bytes
            # must not gain the literal legacy exception.
            self.assertEqual(scope.archive_row(io.BytesIO(changed),len(changed),digest)["status"],"unresolved")
            repo=self.repo|{"synthetic-legacy.jar":row};expected_repo=self.expected_repo|{"synthetic-legacy.jar":digest}
            result=self.report(repo=repo,expected=expected_repo)
            self.assertEqual(result["counts"]["reviewedLegacyEmptyDirectories"],1)
            forged=copy.deepcopy(row);forged["inspection"]["legacyEmptyDirectories"]=[]
            with self.assertRaises(ValueError):self.report(repo=self.repo|{"synthetic-legacy.jar":forged},expected=expected_repo)
        # Even an independently named synthetic archive identity may not turn
        # a non-empty, linked or differently encoded entry into a directory.
        for b in (legacy_zip(data=b"unexpected"),legacy_zip(attr=(stat.S_IFLNK|0o777)<<16),legacy_zip(attr=0xffff0000),legacy_zip(path="unreviewed/")):
            with patch.dict(scope.LEGACY_EMPTY_DIRECTORY_ARCHIVES,{scope.sha(b):{"bytes":len(b),"pathSHA256":[path_hash]}},clear=True):
                self.assertEqual(inspect(b)["status"],"unresolved")

    def test_fixed_mother_nested_public_origins_are_exact_and_add_queries(self):
        children={"META-INF/loader/synthetic.jar":jar([("public/Loader.class",b"synthetic Loader")]),
                  "META-INF/jarmode/synthetic.jar":jar([("public/Jarmode.class",b"synthetic Jarmode")])}
        mother_bytes=jar(list(children.items()));mother=inspect(mother_bytes);repo=self.repo|{"synthetic-mother.jar":mother};expected=self.expected_repo|{"synthetic-mother.jar":mother["sha256"]}
        unreviewed=self.report(repo=repo,expected=expected);self.assertEqual(unreviewed["counts"]["unboundNestedArchives"],2)
        pins={}
        for i,(path,raw) in enumerate(sorted(children.items())):
            child=inspect(raw);pins[scope.sha(path.encode())]={"coordinate":"example.org:tool-"+str(i),"version":"1.0","path":path,"bytes":len(raw),"sha256":scope.sha(raw),"memberSetSHA256":child["inspection"]["memberSetSHA256"],"standaloneSHA256":scope.sha(raw),"identityKind":"synthetic exact origin","licenseAndNoticeSHA256":{}}
        with patch.object(scope,"EMBEDDED_PUBLIC_MOTHER_SHA256",mother["sha256"]),patch.object(scope,"EMBEDDED_PUBLIC_MOTHER_BYTES",len(mother_bytes)),patch.dict(scope.EMBEDDED_PUBLIC_ORIGINS,pins,clear=True):
            valid=self.report(repo=repo,expected=expected);self.assertTrue(valid["physicalArchiveCoverageComplete"]);self.assertEqual(valid["counts"]["unboundNestedArchives"],0)
            self.assertEqual(scope.embedded_coordinates(valid),{("example.org:tool-0","1.0"),("example.org:tool-1","1.0")})
            self.assertTrue(valid["advisoryDisposition"].startswith("none;"))
            # Same child bytes may be found in another archive only after the
            # actual exact reviewed mother/children were present in this scope.
            app=inspect(jar([("BOOT-INF/lib/another.jar",next(iter(children.values())))]))
            self.assertTrue(self.report(app=app,repo=repo,expected=expected)["physicalArchiveCoverageComplete"])
            self.assertFalse(self.report(app=app)["physicalArchiveCoverageComplete"])
            for change in ("missing","hash","members","path","size"):
                bad=copy.deepcopy(mother);nested=bad["inspection"]["nested"]
                if change=="missing":nested.pop()
                elif change=="hash":nested[0]["sha256"]="f"*64
                elif change=="members":nested[0]["inspection"]["memberSetSHA256"]="f"*64
                elif change=="path":nested[0]["pathSHA256"]="f"*64
                else:nested[0]["bytes"]+=1
                with self.assertRaises(ValueError):self.report(repo=self.repo|{"synthetic-mother.jar":bad},expected=expected)

    def test_actual_expected_archive_set_and_mode_are_strict(self):
        with self.assertRaises(ValueError):self.report(expected={})
        with self.assertRaises(ValueError):self.report(repo={"other.jar":self.row})
        with self.assertRaises(ValueError):self.report(self.app,mode="resolve")
        self.assertIsNone(self.report(mode="resolve")["application"])
        mismatch=copy.deepcopy(self.row);mismatch["sha256"]="f"*64
        with self.assertRaises(ValueError):self.report(repo={next(iter(self.repo)):mismatch})
        with self.assertRaises(ValueError):scope.archive_row(io.BytesIO(self.lib),len(self.lib),scope.sha(self.lib),expected="0"*64)

    def test_same_actual_tar_member_hash_used_for_inventory(self):
        body=io.BytesIO()
        with tarfile.open(fileobj=body,mode="w") as archive:
            for name,data in (("repo/lib.jar",self.lib),("repo/metadata.txt",b"unrelated nonarchive")):
                item=tarfile.TarInfo(name);item.size=len(data);archive.addfile(item,io.BytesIO(data))
        raw=body.getvalue();captured={}
        with io.BytesIO(raw) as f:plain=tar_inventory(f)
        with io.BytesIO(raw) as f:actual=tar_inventory(f,jar_capture=captured)
        self.assertEqual(plain,actual);self.assertEqual(set(captured),{"lib.jar"});self.assertEqual(captured["lib.jar"],self.row)
        self.assertEqual(actual["lib.jar"][2],captured["lib.jar"]["sha256"])

    def test_existing_sealed_names_and_public_projection_do_not_expand(self):
        from seal_evidence import inventory, projection
        with TemporaryDirectory() as tmp:
            p=Path(tmp);(p/"stage-reports").mkdir()
            proof=self.report()
            (p/"build-inputs.json").write_text(json.dumps({"revision":"a"*40,"tree":"b"*40,"mavenArchiveScope":proof}),encoding="utf8")
            (p/"stage-reports/resolved-advisories-summary.json").write_text(json.dumps({"maven-build":{"findings":1,"physicalArchiveScope":proof}}),encoding="utf8")
            original={"queries":[{"package":{"name":"commons-io:commons-io"},"version":"2.5"}],"responses":[{"vulns":[{"id":"SYNTHETIC-ORIGINAL"}]}],"complete":True}
            (p/"stage-reports/maven-build-osv.json").write_text(json.dumps(original),encoding="utf8")
            self.assertEqual({r["path"] for r in inventory(p)},{"build-inputs.json","stage-reports/resolved-advisories-summary.json","stage-reports/maven-build-osv.json"})
            public=projection(p);self.assertNotIn("physicalArchiveScope",json.dumps(public));self.assertNotIn("repositoryArchives",json.dumps(public))
            self.assertEqual(public["resolvedDependencyReports"][0]["advisories"][0]["ids"],["SYNTHETIC-ORIGINAL"])

    def test_maven_archive_capture_requires_same_measured_stopped_image(self):
        from build_inputs import export_inventory, verify_archive_export_image
        expected={"ref":"synthetic-image","id":"sha256:"+"a"*64,"platformId":"sha256:"+"b"*64,
                  "configDigest":"sha256:"+"c"*64,"platform":"linux/amd64","layers":["sha256:"+"d"*64]}
        with patch("build_inputs.output") as command:
            with self.assertRaises(ValueError):export_inventory(expected["ref"],"/synthetic.jar",jar_capture={})
            command.assert_not_called()
        changed=expected|{"layers":["sha256:"+"e"*64]}
        with patch("build_inputs.image",return_value=changed),patch("build_inputs.output") as command:
            with self.assertRaises(ValueError):export_inventory(expected["ref"],"/synthetic.jar",jar_capture={},expected_image=expected)
            command.assert_not_called()
        with patch("build_inputs.image",return_value=expected),patch("build_inputs.output",side_effect=["1"*64,"sha256:"+"f"*64]) as command,patch("build_inputs.run") as cleanup:
            with self.assertRaises(ValueError):export_inventory(expected["ref"],"/synthetic.jar",jar_capture={},expected_image=expected)
            self.assertIn("never",command.call_args_list[0].args)
            self.assertIn("none",command.call_args_list[0].args)
            cleanup.assert_called_once()
        with patch("build_inputs.image",return_value=expected):verify_archive_export_image(expected)

    def test_host_archive_uses_same_byte_stream_and_expected_sha(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/"actual.jar";p.write_bytes(self.lib)
            self.assertEqual(scope.host_archive(p,root,scope.sha(self.lib)),self.row)
            with self.assertRaises(ValueError):scope.host_archive(p,root,"a"*64)
            with self.assertRaises(ValueError):scope.host_archive(root.parent/"other.jar",root)


if __name__=="__main__":unittest.main()
