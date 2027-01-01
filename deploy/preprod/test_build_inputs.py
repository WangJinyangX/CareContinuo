import base64
import copy
import importlib.util
import os
import io
import hashlib
import gzip
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

from build_inputs import (RECIPES, archive_identity, bind_archive, build_recipe, capture_plan, capture_images,
                          compare_payload, dependency_queries, finding_counts,
                          go_packages, maven_inventory, npm_subset, tar_inventory, verify_image_reports, verify_saved_layers, osv_query, syft_tool_coordinates, SYFT_RAW_FILES)
from npm_evidence import reconcile, permits
from base_resolution import disposition, stable_go_floor
from node_tool import parse_dpkg_owners, verify_support


module_spec=importlib.util.spec_from_file_location("install_npm_locked",Path(__file__).resolve().parents[2]/"web"/"install-npm-locked.py")
materializer=importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(materializer)

class LockedPhysicalNpmTests(unittest.TestCase):
    def archive(self,directory,*,root="estree",changes=None,extra=None):
        path=Path(directory)/"test.tgz"
        metadata={"name":"@types/estree","version":"1.0.9","license":"MIT","dependencies":{},"bin":{"example":"cli.js"}}
        if changes:metadata.update(changes)
        files={root+"/package.json":json.dumps(metadata).encode(),root+"/cli.js":b"console.log('example');",root+"/LICENSE":b"synthetic fixture"}
        with tarfile.open(path,"w:gz") as out:
            for name,data in files.items():
                row=tarfile.TarInfo(name);row.size=len(data);out.addfile(row,io.BytesIO(data))
            if extra:
                member=tarfile.TarInfo(extra);member.size=1;out.addfile(member,io.BytesIO(b"x"))
        return path

    def locked(self):return {"version":"1.0.9","license":"MIT","bin":{"example":"cli.js"}}

    def test_real_lock_tar_root_variation_and_file_integrity(self):
        with TemporaryDirectory() as tmp:
            path=self.archive(tmp);unpack=Path(tmp)/"unpack";unpack.mkdir()
            row=materializer.artifact_inventory("node_modules/@types/estree",self.locked(),path,unpack)
            self.assertEqual(row["archiveRoot"],"estree")
            self.assertEqual(len(row["files"]),3)
            for item in row["files"]:self.assertEqual(materializer.sha256(unpack/"estree"/item["path"]),item["sha256"])
            self.assertEqual(row["notices"][0]["path"],"LICENSE")
            cache=Path(tmp)/"cache";cache.mkdir();raw=hashlib.sha512(path.read_bytes()).digest()
            lockrow={**self.locked(),"integrity":"sha512-"+base64.b64encode(raw).decode(),"resolved":"https://registry.npmmirror.com/@types/estree/-/estree-1.0.9.tgz"}
            cached=cache/(raw.hex()+".tgz");cached.write_bytes(path.read_bytes())
            self.assertTrue(materializer.verified_tarball(lockrow,cache)[1]["reused"])
            cached.write_bytes(b"damaged")
            with self.assertRaises(ValueError):materializer.verified_tarball(lockrow,cache)

    def test_archive_layout_metadata_and_lifecycle_refuse_unknowns(self):
        for args in ({"root":"unexpected"},{"extra":"estree/../foreign"},{"extra":"estree/node_modules/bundled"},{"extra":"estree/binding.gyp"},
                     {"changes":{"scripts":{"postinstall":"synthetic"}}},{"changes":{"version":"2"}},
                     {"changes":{"dependencies":{"not-locked":"*"}}},{"changes":{"license":"different"}}):
            with self.subTest(args=args),TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):materializer.artifact_inventory("node_modules/@types/estree",self.locked(),self.archive(tmp,**args))

    def test_normalized_archive_alias_only_for_identical_regular_bytes_and_mode(self):
        def fixture(directory,other,mode):
            path=Path(directory)/"alias.tgz"
            with tarfile.open(path,"w:gz") as out:
                data={"name":"@types/estree","version":"1.0.9","license":"MIT","bin":{"example":"cli.js"}}
                for name,content,flags in (("package/package.json",json.dumps(data).encode(),0o644),("package/./cli.js",b"same",0o644),("package/cli.js",other,mode)):
                    m=tarfile.TarInfo(name);m.size=len(content);m.mode=flags;out.addfile(m,io.BytesIO(content))
            return path
        with TemporaryDirectory() as tmp:
            tree=Path(tmp)/"tree";tree.mkdir()
            row=materializer.artifact_inventory("node_modules/@types/estree",self.locked(),fixture(tmp,b"same",0o644),tree)
            self.assertEqual(len(row["files"]),2);self.assertEqual(len(row["normalizedMemberAliases"]),1)
            alias=row["normalizedMemberAliases"][0];self.assertEqual(alias["members"],["package/./cli.js","package/cli.js"])
            self.assertEqual(alias["sha256"],materializer.sha256(tree/"package/cli.js"))
        for other,mode in ((b"different",0o644),(b"same",0o755)):
            with TemporaryDirectory() as tmp,self.assertRaises(ValueError):
                materializer.artifact_inventory("node_modules/@types/estree",self.locked(),fixture(tmp,other,mode))

    def test_physical_graph_does_not_admit_extra_packages(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);package=root/"node_modules"/"@types"/"estree";package.mkdir(parents=True)
            actual=["node_modules/@types/estree"]
            self.assertEqual(materializer.physical_inventory(root,actual),actual)
            (root/"node_modules"/"extra").mkdir()
            with self.assertRaises(ValueError):materializer.physical_inventory(root,actual)

    @unittest.skipUnless(os.name=="posix","Actual npm bin symlink/mode is validated on Linux")
    def test_exact_declared_bin_link_and_mode(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);package=root/"node_modules"/"@types"/"estree";package.mkdir(parents=True);target=package/"cli.js";target.write_bytes(b"synthetic")
            row={"bin":{"example":"cli.js"}}
            records={"node_modules/@types/estree":row}
            lock={"packages":{"":{"dependencies":{"@types/estree":"1.0.9"}}}}
            links=materializer.bin_links(root,records,lock)
            self.assertEqual(len(links),1);self.assertEqual((root/links[0]["path"]).resolve(),target.resolve());self.assertTrue(os.access(target,os.X_OK))
            self.assertEqual(links[0]["targetSha256"],materializer.sha256(target))


class StageEvidenceTests(unittest.TestCase):
    def test_actual_recipes_are_immutable_and_four_stages_named(self):
        root=Path.cwd()
        config={"target":{service:{"context":str((root/recipe).parent),
                                    "dockerfile":Path(recipe).name,
                                    "tags":["carecontinuo-test-"+service]}
                          for service,recipe in RECIPES.items()}}
        plan,rows=capture_plan(config,root,"carecontinuo-test")
        self.assertEqual(len(plan["target"]),8)
        self.assertEqual(len({ref for row in rows.values() for ref in row["bases"]}),7)
        self.assertEqual(set(config["target"]),set(RECIPES))
        for row in rows.values():
            self.assertEqual(len(row["stages"]),1)

    def test_pinned_python_pip_alias_allows_only_exact_official_relative_target(self):
        spec=importlib.util.spec_from_file_location("remove_bundled_pip",Path(__file__).resolve().parents[2]/"agent"/"remove-bundled-pip.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        module.validate_alias("pip","pip3")
        for name,target in (("pip","../bin/pip3"),("pip","/usr/local/bin/pip3"),("pip3","pip"),("pip","other")):
            with self.subTest(name=name,target=target),self.assertRaises(ValueError):module.validate_alias(name,target)

    def test_changed_official_node_core_feed_requires_new_assessment(self):
        with TemporaryDirectory() as tmp:
            d=Path(tmp);(d/"core-feed.json").write_text("{}",encoding="utf8");(d/"release-index.json").write_text("[]",encoding="utf8")
            with self.assertRaises(ValueError):verify_support(d)

    def test_dpkg_diversion_is_not_an_installed_package_owner(self):
        rows=["diversion by libc6 from: /lib64/ld-linux-x86-64.so.2","diversion by libc6 to: /lib64/ld-linux-x86-64.so.2.usr-is-merged","libc6:amd64: /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"]
        result=parse_dpkg_owners(rows)
        self.assertEqual(result["owners"],["libc6:amd64"])
        self.assertEqual(len(result["diversions"]),2)
        self.assertEqual(parse_dpkg_owners(rows[:2])["owners"],[])
        with self.assertRaises(ValueError):parse_dpkg_owners(["unverified owner: /lib/unknown"])

    def test_same_bake_optional_maintenance_syft_tool(self):
        root=Path.cwd();config={"target":{service:{"context":str((root/recipe).parent),"dockerfile":Path(recipe).name,"tags":["carecontinuo-test-"+service]} for service,recipe in RECIPES.items()}}
        plan,rows=capture_plan(config,root,"carecontinuo-test",include_tools=True)
        self.assertEqual(len(plan["target"]),12)
        self.assertEqual(rows["syft"]["finalTags"],["carecontinuo-test-syft:local"])
        self.assertEqual(set(rows["syft"]["stages"]),{"build"})
        self.assertEqual(rows["trivy"]["finalTags"],["carecontinuo-test-trivy:local"])
        self.assertEqual(set(rows["trivy"]["stages"]),{"scanner-tools"})
        self.assertRegex(plan["target"]["trivy"]["args"]["SOURCE_REVISION"],r"^[0-9a-f]{40}$")
        self.assertEqual(set(rows),set(RECIPES)|{"syft","trivy"})

    def test_official_advisory_pages_not_silently_omitted(self):
        class Answer(io.BytesIO):
            status=200
            def geturl(self):return "https://api.osv.dev/v1/querybatch"
        queries=[{"package":{"ecosystem":"Go","name":"example"},"version":"1"}]
        first={"results":[{"vulns":[{"id":"A"}],"next_page_token":"next"}]}
        second={"results":[{"vulns":[{"id":"A"},{"id":"B"}]}]}
        with TemporaryDirectory() as tmp,patch("build_inputs.urllib.request.urlopen",side_effect=[Answer(json.dumps(x).encode()) for x in (first,second)]):
            path=Path(tmp)/"raw.json";self.assertEqual(osv_query(queries,path),2)
            raw=json.loads(path.read_bytes());self.assertTrue(raw["complete"]);self.assertEqual(len(raw["originalPages"]),2);self.assertEqual(raw["originalPages"][1]["queries"][0]["page_token"],"next")
            self.assertEqual(json.loads(base64.b64decode(raw["originalPages"][1]["responseBase64"])),second)
        with TemporaryDirectory() as tmp,patch("build_inputs.urllib.request.urlopen",side_effect=[Answer(json.dumps(first).encode()),OSError("synthetic network loss")]):
            path=Path(tmp)/"raw.json"
            with self.assertRaises(OSError):osv_query(queries,path)
            self.assertFalse(json.loads(path.read_bytes())["complete"])

    def test_syft_source_and_actual_module_scope_are_bound(self):
        with TemporaryDirectory() as tmp:
            d=Path(tmp);raw=d/"syft-tool";raw.mkdir();reports=d/"stage-reports";reports.mkdir()
            for name in SYFT_RAW_FILES:(raw/name).write_text("synthetic",encoding="utf8")
            def put(n,x):(raw/n).write_text(x,encoding="utf8")
            put("official-source.json",json.dumps({"Path":"github.com/anchore/syft","Version":"v1.58.0","Sum":"h1:5kkSfVrbJLKl0KjjgPnGNVFN7JLdXM//ACTHuzucBjk=","Origin":{"Hash":"0849d9ac0695f61ecbfa508ae7371db90d35ddea"}}))
            put("xnet-source.json",json.dumps({"Path":"golang.org/x/net","Version":"v0.64.0","Sum":"h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM="}))
            import syft_maintenance as sm
            pins=sm.read_pins()
            (raw/"go.mod").write_bytes(sm.CLOSURE_MOD.read_bytes())
            (raw/"go.sum").write_bytes(sm.CLOSURE_SUM.read_bytes())
            (raw/"original-go.sum").write_bytes(sm.CLOSURE_SUM.read_bytes().splitlines(keepends=True)[0])
            original={"Module":{"Path":"github.com/anchore/syft"},"Require":[{"Path":"golang.org/x/net","Version":"v0.63.0"},{"Path":"golang.org/x/crypto","Version":"v0.59.0"}]}
            updated={**original,"Require":[{"Path":"golang.org/x/net","Version":"v0.64.0"},{"Path":"golang.org/x/crypto","Version":"v0.60.0"}]+[{"Path":n,"Version":v["version"],"Indirect":True} for n,v in pins.items()]}
            put("original-go-mod.json",json.dumps(original));put("patched-go-mod.json",json.dumps(updated))
            selected=[{"Path":n,"Version":v,"Sum":"h1:fixture","GoModSum":"h1:fixture"} for n,v in (("golang.org/x/net","v0.64.0"),("golang.org/x/crypto","v0.60.0"))]
            selected += [{"Path":n,"Version":v["version"],"Sum":v["sum"],"GoModSum":v["goModSum"]} for n,v in pins.items()]
            put("selected-modules.json","\n".join(json.dumps(row) for row in selected));put("module-downloads.json","\n".join(json.dumps(row) for row in selected))
            put("module-graph.txt","".join("github.com/anchore/syft "+row["Path"]+"@"+row["Version"]+"\n" for row in selected))
            put("version.txt","Version: "+sm.PROFILE+"\n")
            put("compiled-packages.txt","net/http\nmain\tgithub.com/anchore/syft\t\nx/net\tgolang.org/x/net\tv0.64.0\n")
            put("test-packages.txt","example [test fixture]\tgolang.org/x/net\tv0.64.0\n")
            put("actual-module-zips.txt","./golang.org/x/net/@v/v0.64.0.zip\n./github.com/anchore/syft/@v/v1.58.0.zip\n")
            material="".join("a"*64+"  ./"+path+"\n" for path in (
                "golang.org/x/net/@v/v0.64.0.zip","golang.org/x/net/@v/v0.64.0.mod","golang.org/x/net/@v/v0.64.0.info","github.com/anchore/syft/@v/v1.58.0.zip"))
            audited=material+"".join("a"*64+"  ./golang.org/x/crypto/@v/v0.60.0."+kind+"\n" for kind in ("zip","mod","info"))
            audited+="".join(h+"  ./"+n+"/@v/"+v["version"]+"."+kind+"\n" for n,v in pins.items() for kind,h in v["materials"].items())
            for name in ("actual-module-materials.txt","actual-module-materials-after-audit.txt"):put(name,material)
            put("audit-module-materials.txt",audited)
            put("build-info.txt","binary: go1.27.5\n\tdep\tgolang.org/x/net\tv0.64.0\th1:fixture\n")
            binary="a"*64;put("binary.sha256",binary+"  /opt/syft/bin/syft\n")
            def freeze():
                sums={name:hashlib.sha256((raw/name).read_bytes()).hexdigest() for name in SYFT_RAW_FILES}
                helpers={n:hashlib.sha256((sm.RECIPE_ROOT/n).read_bytes()).hexdigest() for n in sm.SOURCE_HELPER_NAMES}
                (d/"build-inputs.json").write_text(json.dumps({"tools":{"syft":{"resolvedInputs":sums,"binarySha256":binary,"sourceHelpers":helpers,"maintenanceProfile":sm.PROFILE}}}),encoding="utf8")
            freeze();self.assertEqual(set(syft_tool_coordinates(d,reports)),{("github.com/anchore/syft","1.58.0"),("stdlib","1.27.5"),*( (row["Path"],row["Version"].removeprefix("v")) for row in selected)})
            # The actual module resolver traversed an old unselected .mod
            # descriptor. It belongs to raw advisory coverage even though
            # neither its ZIP, tests nor compiled binary uses it.
            previous=material+"f"*64+"  ./example.org/old-metadata/@v/v0.9.0.mod\n"
            for name in ("actual-module-materials.txt","actual-module-materials-after-audit.txt"):put(name,previous)
            put("audit-module-materials.txt",audited+previous[len(material):])
            freeze();self.assertIn(("example.org/old-metadata","0.9.0"),syft_tool_coordinates(d,reports))
            role=json.loads((reports/"syft-tool-coverage.json").read_bytes())
            self.assertIn(["example.org/old-metadata","0.9.0"],role["actualMetadataOnly"])
            self.assertNotIn(["example.org/old-metadata","0.9.0"],role["compiled"])
            self.assertNotIn(["example.org/old-metadata","0.9.0"],role["selected"])
            for name in ("actual-module-materials.txt","actual-module-materials-after-audit.txt"):put(name,material)
            put("audit-module-materials.txt",audited)
            put("actual-module-materials-after-audit.txt",material.replace("a"*64,"b"*64,1));freeze()
            with self.assertRaises(ValueError):syft_tool_coordinates(d,reports)
            put("actual-module-materials-after-audit.txt",material)
            put("audit-module-materials.txt",audited.replace(".info\n",".missing\n"));freeze()
            with self.assertRaises(ValueError):syft_tool_coordinates(d,reports)
            put("audit-module-materials.txt",audited)
            # Replacing an actual tool with another binary changes the gate
            # even if a mutually consistent forged raw receipt is attempted.
            put("binary.sha256","b"*64+"  /opt/syft/bin/syft\n");freeze()
            with self.assertRaises(ValueError):syft_tool_coordinates(d,reports)
            put("binary.sha256",binary+"  /opt/syft/bin/syft\n");put("actual-module-zips.txt","./github.com/anchore/syft/@v/v1.58.0.zip\n");freeze()
            with self.assertRaises(ValueError):syft_tool_coordinates(d,reports)

    def test_api_docker_context_permits_only_exact_reviewed_maven_build_helpers(self):
        # Keep the original tightly restricted API build context. Parent
        # directories are opened only to traverse to the two exact files;
        # each subtree is explicitly denied again before the file exceptions.
        lines=[line for line in Path(".dockerignore").read_text(encoding="utf8").splitlines() if line and not line.startswith("#")]
        original=["**","!mvnw","!.mvn/","!.mvn/**","!pom.xml","!src/","!src/main/","!src/main/**"]
        self.assertEqual(lines[:len(original)],original)
        self.assertEqual(lines[len(original):],["!deploy/","deploy/**","!deploy/preprod/","deploy/preprod/**",
                          "!deploy/preprod/maven_tool.py","!deploy/preprod/maven-toolchain-3.10.3.json"])
        recipe=Path("deploy/docker/api.Dockerfile").read_text(encoding="utf8")
        self.assertIn("COPY deploy/preprod/maven_tool.py deploy/preprod/maven-toolchain-3.10.3.json ./deploy/preprod/",recipe)

    def test_mutable_or_unnamed_base_rejected(self):
        with self.assertRaises(ValueError):build_recipe("FROM alpine:latest AS build")
        digest="alpine@sha256:"+"a"*64
        with self.assertRaises(ValueError):build_recipe(f"FROM {digest}\nFROM {digest}")

    def test_sensitive_build_arguments_rejected(self):
        root=Path.cwd()
        config={"target":{svc:{"context":str((root/recipe).parent),"dockerfile":Path(recipe).name,
                               "tags":["carecontinuo-test-"+svc]}
                          for svc,recipe in RECIPES.items()}}
        config["target"]["api"]["args"]={"PASSWORD":"placeholder"}
        with self.assertRaises(ValueError):capture_plan(config,root,"carecontinuo-test")

    def test_metadata_and_ordered_base_layers_bound(self):
        digest=lambda c:"sha256:"+c*64
        bases={"base":{"id":digest("a"),"platform":"linux/amd64","layers":["one"]}}
        rows={"api":{"stages":{"build":{"target":"stage","tag":"stage","parent":"base"}},
                     "finalTags":["final"],"finalParent":"base"}}
        lookup={"stage":{"id":digest("b"),"platform":"linux/amd64","layers":["one","two"]},
                "final":{"id":digest("c"),"platform":"linux/amd64","layers":["one","three"]}}
        meta={"stage":{"containerimage.config.digest":digest("b"),"containerimage.digest":digest("d")},
              "api":{"containerimage.config.digest":digest("c"),"containerimage.digest":digest("e")}}
        capture_images(copy.deepcopy(rows),bases,meta,lookup.__getitem__)
        bad=copy.deepcopy(lookup);bad["stage"]["layers"]=["two","one"]
        with self.assertRaises(ValueError):capture_images(copy.deepcopy(rows),bases,meta,bad.__getitem__)
        bad=copy.deepcopy(meta);bad["api"]["containerimage.config.digest"]="wrong"
        with self.assertRaises(ValueError):capture_images(copy.deepcopy(rows),bases,bad,lookup.__getitem__)

    def test_single_payload_bytes_and_mode(self):
        def archive(contents):
            value=io.BytesIO()
            with tarfile.open(fileobj=value,mode="w") as t:
                info=tarfile.TarInfo("result");info.size=len(contents);info.mode=0o644
                t.addfile(info,io.BytesIO(contents))
            value.seek(0)
            return tar_inventory(value)
        a=archive(b"same")
        self.assertEqual(compare_payload(a,archive(b"same"))["entries"],1)
        with self.assertRaises(ValueError):compare_payload(a,archive(b"changed"))

    def test_bounded_no_parent_paths_in_payload(self):
        value=io.BytesIO()
        with tarfile.open(fileobj=value,mode="w") as t:
            info=tarfile.TarInfo("../file");info.size=0;t.addfile(info)
        value.seek(0)
        with self.assertRaises(ValueError):tar_inventory(value)

    def test_exact_maven_coordinates(self):
        prefix="a"*64+"  /root/.m2/repository/org/example/lib/2.0.1/"
        self.assertEqual(maven_inventory([prefix+"lib-2.0.1.jar",prefix+"lib-2.0.1.pom"]),
                         [("org.example:lib","2.0.1")])
        with self.assertRaises(ValueError):maven_inventory(["not a package"])

    def test_actual_private_maven_repository_fingerprint_is_exact_not_global_cache(self):
        from build_inputs import maven_artifact_map, maven_artifact_map_digest
        root="/app/build-inputs/maven-tool/repository";a="org/example/lib/2.0.1/lib-2.0.1.jar";b="org/example/lib/2.0.1/lib-2.0.1.pom"
        expect={a:"a"*64,b:"b"*64};lines=[sha+"  "+root+"/"+rel for rel,sha in expect.items()]
        self.assertEqual(maven_artifact_map(lines,root),expect)
        self.assertEqual(maven_inventory(lines,root),[("org.example:lib","2.0.1")])
        self.assertEqual(maven_artifact_map_digest(expect),maven_artifact_map_digest(dict(reversed(list(expect.items())))))
        self.assertNotEqual(maven_artifact_map_digest(expect),maven_artifact_map_digest({b:"b"*64}))
        for bad in (lines+lines, [lines[0].replace(root,"/root/.m2/repository")], [lines[0].replace("/org/","/../org/")], []):
            with self.assertRaises(ValueError):maven_artifact_map(bad,root)

    def test_go_main_excluded_and_resolved_version_retained(self):
        items=[{"Path":"local","Main":True},{"Path":"golang.org/x/sys","Version":"v1.2.3"}]
        self.assertEqual(go_packages("\n".join(json.dumps(x) for x in items)),
                         [("golang.org/x/sys","v1.2.3")])
        with self.assertRaises(ValueError):go_packages('{"Path":"unbound"}')

    def npm_fixture(self):
        lock={"lockfileVersion":3,"packages":{
            "":{"name":"sample","version":"1.0","dependencies":{"vue":"1.0"}},
            "node_modules/vue":{"version":"1.0","dependencies":{"component":"1.0"},
                "optionalDependencies":{"native":"2.0","foreign":"3.0"},
                "peerDependencies":{"sass":"*"},"peerDependenciesMeta":{"sass":{"optional":True}}},
            "node_modules/component":{"version":"1.0"},
            "node_modules/native":{"version":"2.0","optional":True,"os":["linux"],"cpu":["x64"],"libc":["musl"]},
            "node_modules/foreign":{"version":"3.0","optional":True,"os":["!linux"],"dependencies":{"foreign-helper":"4.0"}},
            "node_modules/foreign-helper":{"version":"4.0","optional":True},
        }}
        tree={"name":"sample","version":"1.0","dependencies":{"vue":{"version":"1.0","dependencies":{
            "component":{"version":"1.0"},"native":{"version":"2.0"},"foreign":{},"sass":{}}}}}
        return tree,lock,{"os":"linux","cpu":"x64","libc":"musl"}

    def test_real_selected_and_declared_npm_scopes(self):
        tree,lock,platform=self.npm_fixture()
        result=reconcile(tree,lock,platform)
        self.assertEqual(len(result["actualPackages"]),3)
        self.assertEqual(len(result["declaredLockPackages"]),5)
        self.assertEqual(result["declaredOnlyPaths"],["node_modules/foreign","node_modules/foreign-helper"])
        self.assertEqual({r["reason"] for r in result["logicalOmissions"]},
                         {"optional-peer-not-selected","optional-platform-not-applicable"})
        self.assertFalse(permits("linux",["!linux"]))
        self.assertTrue(permits("linux",["!darwin","!win32"]))
        self.assertTrue(permits("linux",["any"]))
        self.assertEqual(len(dependency_queries("npm",[("vue","3.0"),("vue","3.0")])),1)

    def test_required_and_compatible_optional_missing_are_rejected(self):
        tree,lock,platform=self.npm_fixture()
        for package in ("component","native"):
            wrong=copy.deepcopy(tree);wrong["dependencies"]["vue"]["dependencies"][package]={}
            with self.assertRaises(ValueError):reconcile(wrong,lock,platform)
        wrong=copy.deepcopy(tree);wrong["dependencies"]["vue"]["dependencies"]["component"]["version"]="9.9"
        with self.assertRaises(ValueError):reconcile(wrong,lock,platform)
        wrong=copy.deepcopy(tree);wrong["dependencies"]["vue"]["dependencies"]["native"]["invalid"]=True
        with self.assertRaises(ValueError):reconcile(wrong,lock,platform)

    def test_optional_peer_cannot_hide_required_or_unexplained_packages(self):
        tree,lock,platform=self.npm_fixture()
        wrong=copy.deepcopy(lock);wrong["packages"]["node_modules/vue"]["peerDependenciesMeta"]={}
        with self.assertRaises(ValueError):reconcile(tree,wrong,platform)
        wrong=copy.deepcopy(lock);wrong["packages"]["node_modules/foreign-helper"].pop("optional")
        with self.assertRaises(ValueError):reconcile(tree,wrong,platform)
        wrong=copy.deepcopy(lock);wrong["packages"]["node_modules/unexplained"]={"version":"1","optional":True}
        with self.assertRaises(ValueError):reconcile(tree,wrong,platform)
        wrong=copy.deepcopy(tree);wrong["dependencies"]["vue"]["dependencies"]["foreign"]={"version":"3.0"}
        with self.assertRaises(ValueError):reconcile(wrong,lock,platform)

    def test_actual_host_libc_is_distinct(self):
        tree,lock,platform=self.npm_fixture();platform["libc"]="glibc"
        with self.assertRaises(ValueError):reconcile(tree,lock,platform)
        tree["dependencies"]["vue"]["dependencies"]["native"]={}
        actual=reconcile(tree,lock,platform)
        self.assertEqual(len(actual["actualPackages"]),2)

    def test_reused_osv_rows_exact_coordinates(self):
        q=dependency_queries("npm",[("a","1"),("b","2")])
        raw={"at":"fixed","queries":q,"responses":[{},{"vulns":[{"id":"test-advisory"}]}],"complete":True}
        with TemporaryDirectory() as tmp:
            source=Path(tmp)/"raw.json";source.write_text(json.dumps(raw),encoding="utf8")
            dest=Path(tmp)/"subset.json"
            self.assertEqual(npm_subset([q[1]],raw,source,dest),1)
            self.assertEqual(json.loads(dest.read_bytes())["sourceIndices"],[1])
            with self.assertRaises(KeyError):npm_subset(dependency_queries("npm",[("unknown","1")]),raw,source,dest)

    def test_all_severities_not_filtered_and_missing_inventory_fails(self):
        counts=finding_counts({"Results":[{"Target":"Alpine","Class":"os-pkgs","Packages":[{"Name":"base","Version":"1"}],
                         "Vulnerabilities":[{"Severity":"LOW"},{"Severity":"UNKNOWN"},{"Severity":"CRITICAL"}]}]})
        self.assertEqual(sum(counts.values()),3)
        with self.assertRaises(ValueError):finding_counts({"Results":[]})
        with self.assertRaises(ValueError):finding_counts({"Results":[{"Target":"OS","Class":"os-pkgs","Packages":[]}]})

    def test_oci_index_id_is_not_the_raw_config(self):
        sha=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()
        config=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["one"]}}).encode()
        cd=sha(config)
        manifest=json.dumps({"config":{"digest":cd},"layers":[{"digest":"sha256:"+"a"*64}]}).encode()
        md=sha(manifest);index=json.dumps({"manifests":[{"digest":md}]}).encode()
        files={"manifest.json":json.dumps([{"Config":"blobs/sha256/"+cd.split(":")[1]}]).encode(),
               "index.json":index,"blobs/sha256/"+cd.split(":")[1]:config,
               "blobs/sha256/"+md.split(":")[1]:manifest}
        with TemporaryDirectory() as temp:
            file=Path(temp)/"image.tar"
            with tarfile.open(file,"w") as ar:
                for name,data in files.items():
                    item=tarfile.TarInfo(name);item.size=len(data);ar.addfile(item,io.BytesIO(data))
            identity=archive_identity(file)
        obj={"id":sha(index),"platformId":md,"platform":"linux/amd64","layers":["one"]}
        self.assertNotEqual(obj["id"],cd)
        self.assertEqual(bind_archive(copy.deepcopy(obj),identity,cd,md)["configDigest"],cd)
        bad=copy.deepcopy(obj);bad["platformId"]="sha256:"+"0"*64
        with self.assertRaises(ValueError):bind_archive(bad,identity,cd,md)
        bad=copy.deepcopy(obj);bad["layers"]=["wrong"]
        with self.assertRaises(ValueError):bind_archive(bad,identity,cd,md)

    def test_real_exporter_shape_requires_index_to_platform_ancestry(self):
        # Reproduce the observed Buildx 0.39 metadata shape: only an OCI index.
        from unittest.mock import patch
        from build_inputs import bind_build_output
        sha=lambda data:"sha256:"+hashlib.sha256(data).hexdigest()
        cfg=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["x"]}}).encode()
        cd=sha(cfg)
        mf=json.dumps({"config":{"digest":cd},"layers":[]}).encode();md=sha(mf)
        index=json.dumps({"manifests":[{"digest":md,"size":len(mf)}]}).encode();root=sha(index)
        wrapper=json.dumps({"manifests":[{"digest":root,"size":len(index)}]}).encode()
        files={"manifest.json":json.dumps([{"Config":"blobs/sha256/"+cd.split(":")[1]}]).encode(),
               "index.json":wrapper,"blobs/sha256/"+cd.split(":")[1]:cfg,
               "blobs/sha256/"+md.split(":")[1]:mf,"blobs/sha256/"+root.split(":")[1]:index}
        def save(path,ref,select_platform=True):
            self.assertFalse(select_platform)
            with tarfile.open(path,"w") as archive:
                for name,data in files.items():
                    entry=tarfile.TarInfo(name);entry.size=len(data);archive.addfile(entry,io.BytesIO(data))
        obj={"ref":"local-stage","id":root,"platformId":md,"platform":"linux/amd64","layers":["x"]}
        meta={"containerimage.digest":root,"containerimage.descriptor":{"digest":root,"mediaType":"application/vnd.oci.image.index.v1+json"}}
        with patch("build_inputs.save_image",side_effect=save):
            result=bind_build_output(copy.deepcopy(obj),meta)
        self.assertEqual(result["configDigest"],cd)
        self.assertIn(root,result["buildkitIndexProof"]["platformManifests"][0]["ancestry"])
        # Merely matching the loaded image ID is not enough if the archive
        # lacks the original BuildKit index ancestry.
        files["index.json"]=json.dumps({"manifests":[{"digest":md,"size":len(mf)}],"annotations":{"test":"unrelated-wrapper"}}).encode()
        with patch("build_inputs.save_image",side_effect=save):
            with self.assertRaises(ValueError):bind_build_output(copy.deepcopy(obj),meta)


    def test_full_export_keeps_other_architecture_descriptors_without_blobs(self):
        sha=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()
        cfg=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["x"]}}).encode()
        cd=sha(cfg);mf=json.dumps({"config":{"digest":cd},"layers":[]}).encode();md=sha(mf)
        other="sha256:"+"f"*64
        raw=json.dumps({"manifests":[{"digest":md,"platform":{"os":"linux","architecture":"amd64"}},
                                     {"digest":other,"platform":{"os":"linux","architecture":"arm64"}}]}).encode()
        root=sha(raw)
        base={"manifest.json":json.dumps([{"Config":"blobs/sha256/"+cd.split(":")[1]}]).encode(),
              "index.json":raw,"blobs/sha256/"+cd.split(":")[1]:cfg,
              "blobs/sha256/"+md.split(":")[1]:mf}
        def write(path,files):
            with tarfile.open(path,"w") as ar:
                for name,content in files.items():
                    item=tarfile.TarInfo(name);item.size=len(content);ar.addfile(item,io.BytesIO(content))
        with TemporaryDirectory() as temp:
            p=Path(temp)/"all.tar";write(p,base)
            found=archive_identity(p,root)
            self.assertEqual(found["configDigest"],cd)
            self.assertEqual(found["unavailableUnselectedDescriptors"][0]["digest"],other)
            wrong=dict(base);wrong.pop("blobs/sha256/"+md.split(":")[1]);write(p,wrong)
            with self.assertRaises(ValueError):archive_identity(p,root)

    def test_scan_and_sbom_require_same_config_layers_and_actual_packages(self):
        obj={"configDigest":"sha256:"+"a"*64,"layers":["one","two"],"archiveCoverage":{"apkDatabase":{"packages":[["apk-tools","1-r0"]],"sha256":"a"*64}}}
        report={"Metadata":{"OS":{"Family":"alpine","Name":"3.24"},"ImageID":obj["configDigest"],"DiffIDs":obj["layers"]},
                "Results":[{"Target":"Alpine","Class":"os-pkgs","Packages":[{"Name":"apk-tools","Version":"1-r0"}]}]}
        props=[{"name":"aquasecurity:trivy:ImageID","value":obj["configDigest"]}]+[{"name":"aquasecurity:trivy:DiffID","value":v} for v in obj["layers"]]
        sbom={"metadata":{"component":{"properties":props}},"components":[{"name":"apk-tools","version":"1-r0"}]}
        self.assertEqual(verify_image_reports(report,sbom,obj)["osPackages"],1)
        incomplete=copy.deepcopy(obj);incomplete["archiveCoverage"]["apkDatabase"]["packages"].append(["omitted","2-r0"])
        with self.assertRaises(ValueError):verify_image_reports(report,sbom,incomplete)
        reordered=copy.deepcopy(sbom);reordered["metadata"]["component"]["properties"].reverse()
        self.assertEqual(verify_image_reports(report,reordered,obj)["osPackages"],1)
        wrong=copy.deepcopy(sbom);wrong["metadata"]["component"]["properties"][-1]["value"]="wrong"
        with self.assertRaises(ValueError):verify_image_reports(report,wrong,obj)
        wrong=copy.deepcopy(report);wrong["Metadata"]["DiffIDs"]=list(reversed(obj["layers"]))
        with self.assertRaises(ValueError):verify_image_reports(wrong,sbom,obj)
        wrong=copy.deepcopy(sbom);wrong["components"]=[{"name":"another","version":"1-r0"}]
        with self.assertRaises(ValueError):verify_image_reports(report,wrong,obj)
        wrong=copy.deepcopy(report);wrong["Metadata"]["ImageID"]="bad"
        with self.assertRaises(ValueError):verify_image_reports(wrong,sbom,obj)

    def test_exact_pydantic_bundled_native_descriptor_joins_root_without_erasing_risk(self):
        import build_inputs as b
        layer="sha256:"+"b"*64;packed="sha256:"+"c"*64;config="sha256:"+"a"*64
        actual=[("libc","1-r0"),("apk-tools","2-r0")]
        files={name:{"bytes":size,"sha256":sha,"diffID":layer,"packedLayerDigest":packed} for name,(size,sha) in b.pydantic_graft_expected().items()}
        subject={"configDigest":config,"layers":[layer],"archiveCoverage":{"verifiedDiffIDs":[layer],"packedLayerDigests":[packed],"apkDatabase":{"packages":[list(x) for x in actual]},"pydanticNativeGraftPhysical":{"role":"agent:build","files":files}}}
        purl="pkg:apk/alpine/libgcc@15.2.0-r5?distro=alpine-3.24.4&arch=x86_64"
        package={"Name":"libgcc","Version":"15.2.0-r5","Identifier":{"PURL":purl},"Layer":{"DiffID":layer,"Digest":packed}}
        report={"Metadata":{"ImageID":config,"DiffIDs":[layer],"OS":{"Family":"alpine","Name":"3.24.4"}},"Results":[{"Target":"root and exact wheel component","Class":"os-pkgs","Packages":[{"Name":n,"Version":v} for n,v in actual]+[package],"Vulnerabilities":[{"PkgName":"libgcc","InstalledVersion":"15.2.0-r5","Severity":"HIGH"}]}]}
        sbom={"metadata":{"component":{"properties":[{"name":"aquasecurity:trivy:ImageID","value":config},{"name":"aquasecurity:trivy:DiffID","value":layer}]}},"components":[{"name":n,"version":v} for n,v in actual]+[{"name":b.pydantic_native.BUNDLED_LIBGCC,"version":"15.2.0-r5","purl":b.PYDANTIC_GRAFT_PURL,"properties":[{"name":"aquasecurity:trivy:LayerDiffID","value":layer},{"name":"aquasecurity:trivy:LayerDigest","value":packed}]}]}
        diag={};cov=b.verify_image_reports(report,sbom,subject,diagnostic=diag)
        self.assertEqual((cov["osPackages"],cov["reportedOSPackageDescriptors"],len(cov["bundledNativeAPKDescriptors"])),(2,3,1));self.assertEqual(b.finding_counts(report)["HIGH"],1)
        self.assertEqual(diag,{"phase":"complete","rootCount":2,"reportedCount":3,"extraCount":1,"missingCount":0,"bundledMatched":True})
        # Same exact descriptor without optional scanner-layer metadata remains image/physical-bound; do not invent a missing field.
        r=copy.deepcopy(report);s=copy.deepcopy(sbom);r["Results"][0]["Packages"][-1].pop("Layer");s["components"][-1].pop("properties")
        self.assertEqual(b.verify_image_reports(r,s,subject)["bundledNativeAPKDescriptors"][0]["rawLayerReported"],False)
        r=copy.deepcopy(report);r["Results"][0]["Packages"][-1]["Identifier"]["PURL"]=purl.replace("x86_64","aarch64")
        with self.assertRaises(ValueError):b.verify_image_reports(r,sbom,subject)
        r=copy.deepcopy(report);r["Results"][0]["Packages"][-1]["Layer"]["DiffID"]="wrong"
        with self.assertRaises(ValueError):b.verify_image_reports(r,sbom,subject)
        o=copy.deepcopy(subject);o["archiveCoverage"]["pydanticNativeGraftPhysical"]["files"].pop(next(iter(files)))
        with self.assertRaises(ValueError):b.verify_image_reports(report,sbom,o)
        r=copy.deepcopy(report);r["Results"][0]["Packages"].append({"Name":"another","Version":"1-r0"});s=copy.deepcopy(sbom);s["components"].append({"name":"another","version":"1-r0"})
        with self.assertRaises(ValueError):b.verify_image_reports(r,s,subject)
        r=copy.deepcopy(report);r["Results"][0]["Packages"].pop(0)
        with self.assertRaises(ValueError):b.verify_image_reports(r,sbom,subject)
        r=copy.deepcopy(report);r["Results"][0]["Packages"].append(copy.deepcopy(package))
        with self.assertRaises(ValueError):b.verify_image_reports(r,sbom,subject)

    def test_exact_agent_graft_layer_role_and_whiteout_are_physical(self):
        import build_inputs as b
        descriptor="app/third-party/pydantic-core/sbom/native-graft.cdx.json";library="app/.venv/lib/python3.13/site-packages/pydantic_core.libs/libgcc_s-5ea51dd8.so.1"
        tiny={descriptor:b"exact public descriptor",library:b"exact native member"}
        expected={name:(len(data),hashlib.sha256(data).hexdigest()) for name,data in tiny.items()}
        def make(entries):
            raw=[]
            for items in entries:
                buf=io.BytesIO()
                with tarfile.open(fileobj=buf,mode="w:") as tar:
                    for n,data in items:
                        item=tarfile.TarInfo(n);item.size=len(data);tar.addfile(item,io.BytesIO(data))
                raw.append(buf.getvalue())
            layers=["sha256:"+hashlib.sha256(x).hexdigest() for x in raw];cfg=json.dumps({"rootfs":{"diff_ids":layers}}).encode()
            packed=[gzip.compress(x,mtime=0) for x in raw];names=["blobs/sha256/"+hashlib.sha256(x).hexdigest() for x in packed]
            return cfg,layers,{"manifest.json":json.dumps([{"Config":"config.json","Layers":names}]).encode(),"config.json":cfg,**dict(zip(names,packed))}
        with TemporaryDirectory() as tmp,patch("build_inputs.pydantic_graft_expected",return_value=expected):
            def verify(entries):
                cfg,layers,files=make(entries);path=Path(tmp)/"exact.tar"
                with tarfile.open(path,"w:") as tar:
                    for n,data in files.items():
                        item=tarfile.TarInfo(n);item.size=len(data);tar.addfile(item,io.BytesIO(data))
                return b.verify_saved_layers(path,{"configDigest":"sha256:"+hashlib.sha256(cfg).hexdigest(),"layers":layers},pydantic_graft_role="agent:final")
            actual=verify([list(tiny.items())]);self.assertEqual(set(actual["pydanticNativeGraftPhysical"]["files"]),set(tiny));self.assertEqual(actual["pydanticNativeGraftPhysical"]["role"],"agent:final")
            with self.assertRaises(ValueError):verify([list(tiny.items()),[(descriptor.rsplit("/",1)[0]+"/.wh.native-graft.cdx.json",b"")]])
            with self.assertRaises(ValueError):verify([[(descriptor,b"x"*len(tiny[descriptor])),(library,tiny[library])]])

    def test_verified_syft_foreign_sbom_descriptors_do_not_become_root_packages_or_erase_findings(self):
        from build_inputs import SYFT_APK_FIXTURE_FILES, SYFT_APK_FIXTURE_ROOTS, SYFT_APK_FIXTURE_PURLS, finding_counts, syft_catalog_expected
        config="sha256:"+"a"*64;layer="sha256:"+"b"*64;packed="sha256:"+"c"*64
        files={root+rel:{"sha256":sha,"bytes":100,"diffID":layer,"packedLayerDigest":packed}
               for root in SYFT_APK_FIXTURE_ROOTS for rel,sha in SYFT_APK_FIXTURE_FILES.items()}
        subject={"configDigest":config,"layers":[layer],"ref":"carecontinuo-ci-evidence-syft-build:local",
                 "archiveCoverage":{"apkDatabase":{"packages":[["busybox","1.37.0-r35"]]},"syftHistoricalSbomFixtureFiles":files,
                                    "verifiedDiffIDs":[layer],"packedLayerDigests":[packed],
                                    "syftHistoricalCatalogFixtureFiles":{p:{"bytes":size,"sha256":sha,"diffID":layer,"packedLayerDigest":packed}
                                                                         for p,(size,sha) in syft_catalog_expected().items()}}}
        packages=[{"Name":"busybox","Version":"1.37.0-r35"}]
        components=[{"name":"busybox","version":"1.37.0-r35"}]
        findings=[]
        for (name,version),purl in SYFT_APK_FIXTURE_PURLS.items():
            packages.append({"Name":name,"Version":version,"Identifier":{"PURL":purl},"Layer":{"DiffID":layer,"Digest":packed}})
            components.append({"name":name,"version":version,"purl":purl,"properties":[
                {"name":"aquasecurity:trivy:LayerDiffID","value":layer},{"name":"aquasecurity:trivy:LayerDigest","value":packed}]})
            findings.append({"PkgName":name,"InstalledVersion":version,"Severity":"HIGH"})
        report={"Metadata":{"ImageID":config,"DiffIDs":[layer],"OS":{"Family":"alpine","Name":"3.24.4"}},
                "Results":[{"Target":"actual root OS and historical descriptors","Class":"os-pkgs","Packages":packages,"Vulnerabilities":findings}]}
        sbom={"metadata":{"component":{"properties":[{"name":"aquasecurity:trivy:ImageID","value":config},{"name":"aquasecurity:trivy:DiffID","value":layer}]}},"components":components}
        coverage=verify_image_reports(report,sbom,subject)
        self.assertEqual(coverage["osPackages"],1);self.assertEqual(coverage["reportedOSPackageDescriptors"],5)
        self.assertEqual(len(coverage["foreignHistoricalSbomDescriptors"]),4)
        self.assertEqual(finding_counts(report)["HIGH"],4)
        for reason in ("file-missing","file-changed","wrong-foreign-distro","wrong-layer","extra-unknown","missing-root","wrong-stage"):
            with self.subTest(reason=reason):
                o=copy.deepcopy(subject);r=copy.deepcopy(report);b=copy.deepcopy(sbom)
                if reason=="file-missing":o["archiveCoverage"]["syftHistoricalSbomFixtureFiles"].pop(next(iter(files)))
                if reason=="file-changed":o["archiveCoverage"]["syftHistoricalSbomFixtureFiles"][next(iter(files))]["sha256"]="different"
                if reason=="wrong-foreign-distro":r["Results"][0]["Packages"][1]["Identifier"]["PURL"]+="wrong"
                if reason=="wrong-layer":r["Results"][0]["Packages"][1]["Layer"]["DiffID"]="unknown"
                if reason=="extra-unknown":r["Results"][0]["Packages"].append({"Name":"unknown","Version":"1"});b["components"].append({"name":"unknown","version":"1"})
                if reason=="missing-root":r["Results"][0]["Packages"].pop(0)
                if reason=="wrong-stage":o["ref"]="carecontinuo-ci-evidence-api-build:local"
                with self.assertRaises(ValueError):verify_image_reports(r,b,o)

    @staticmethod
    def fixture_compare(ecosystem,name,version,fixed,obj):
        return {"method":"synthetic-integer-test-only","atOrAboveFixed":int(version)>=int(fixed)}

    def base_disposition_fixture(self,tmp,version="2",fixed="2",status="measured",retain=True):
        b={"configDigest":"base-config","layers":["a"],"archiveCoverage":{"apkDatabase":{"packages":[["lib","1"]],"sha256":"old"}}}
        n={"configDigest":"new-config","layers":["a","b"],"archiveCoverage":{"apkDatabase":{"packages":[["lib",version]] if retain else [["new-replacement","3"]],"sha256":"new"}}}
        record={"revision":"fixed","bases":{"base@sha256:original":b},"services":{
            "app":{"stages":{"build":{"parent":"base@sha256:original","image":n}},
                   "finalParent":"base@sha256:original","final":n}}}
        results={}
        for i,obj,labels in ((1,b,["base:base@sha256:original"]),(2,n,["app:build","app:final"])):
            folder=Path(tmp)/f"image-{i:02}";folder.mkdir()
            pkgs=[{"Name":"lib","Version":"1" if i==1 else version}] if i==1 or retain else [{"Name":"new-replacement","Version":"3"}]
            findings=[{"VulnerabilityID":"fixture","PkgName":"lib","InstalledVersion":"1","FixedVersion":fixed,"Severity":"MEDIUM"}] if i==1 else []
            raw={"Metadata":{"ImageID":obj["configDigest"],"DiffIDs":obj["layers"],"OS":{"Family":"alpine","Name":"3.24"}},
                 "Results":[{"Target":"os","Class":"os-pkgs","Type":"alpine","Packages":pkgs,"Vulnerabilities":findings}]}
            p=folder/"vulnerabilities.json";p.write_text(json.dumps(raw),encoding="utf8")
            results[str(i)]={"image":obj,"consumers":labels,"status":"measured" if i==1 else status,
                            "reportSha256":hashlib.sha256(p.read_bytes()).hexdigest(),"findings":{"MEDIUM":len(findings)}}
        return record,results

    def test_base_report_retained_and_actual_successor_disposition(self):
        with TemporaryDirectory() as tmp:
            rec,reports=self.base_disposition_fixture(tmp)
            d=disposition(rec,reports,Path(tmp),self.fixture_compare)
            self.assertEqual((d["rawOriginalFindingCount"],d["resolvedByActualDescendants"],d["unresolvedOriginalFindings"]),(1,1,0))
            self.assertEqual(reports["1"]["findings"],{"MEDIUM":1})

    def test_base_never_cleared_by_unmeasured_or_retained_component(self):
        for args in ({"version":"1"},{"status":"incomplete"},{"fixed":""},{"version":"2","fixed":"3"}):
            with TemporaryDirectory() as tmp:
                rec,reports=self.base_disposition_fixture(tmp,**args)
                self.assertEqual(disposition(rec,reports,Path(tmp),self.fixture_compare)["unresolvedOriginalFindings"],1)
        with TemporaryDirectory() as tmp:
            rec,reports=self.base_disposition_fixture(tmp,fixed="",retain=False)
            d=disposition(rec,reports,Path(tmp),self.fixture_compare)
            self.assertEqual(d["resolvedByActualDescendants"],1)
            reports["1"]["status"]="incomplete";reports["1"]["findings"]={}
            d=disposition(rec,reports,Path(tmp),self.fixture_compare);self.assertEqual(d["incompleteBaseCount"],1)
            self.assertEqual(d["rawOriginalFindingCount"],0)


    def test_missing_original_analyzer_or_actual_package_db_cannot_dispose(self):
        with TemporaryDirectory() as tmp:
            rec,reports=self.base_disposition_fixture(tmp,fixed="",retain=False)
            file=Path(tmp)/"image-02/vulnerabilities.json";raw=json.loads(file.read_bytes())
            raw["Results"]=[{"Target":"unrelated","Class":"lang-pkgs","Type":"node-pkg","Packages":[{"Name":"unrelated","Version":"1"}]}]
            file.write_text(json.dumps(raw),encoding="utf8");reports["2"]["reportSha256"]=hashlib.sha256(file.read_bytes()).hexdigest()
            d=disposition(rec,reports,Path(tmp),self.fixture_compare)
            self.assertEqual(d["unresolvedOriginalFindings"],1)
            self.assertEqual(d["bases"][0]["findingDispositions"][0]["descendants"][0]["disposition"],"original-analyzer-or-target-not-measured")
        with TemporaryDirectory() as tmp:
            rec,reports=self.base_disposition_fixture(tmp,fixed="",retain=False)
            reports["2"]["image"]["archiveCoverage"]={}
            self.assertEqual(disposition(rec,reports,Path(tmp),self.fixture_compare)["unresolvedOriginalFindings"],1)

    def test_go_release_floors_do_not_accept_older_patch(self):
        self.assertFalse(stable_go_floor("stdlib","v1.27.4","1.26.12, 1.27.5"))
        self.assertTrue(stable_go_floor("stdlib","v1.27.5","1.26.12, 1.27.5"))
        self.assertTrue(stable_go_floor("stdlib","v1.27.5","1.24.13, 1.25.7, 1.26.0-rc.3"))
        self.assertFalse(stable_go_floor("golang.org/x/net","v0.63.0","0.64.0"))
        self.assertFalse(stable_go_floor("golang.org/x/net","v0.64.0-bogus","0.64.0"))
        self.assertTrue(stable_go_floor("golang.org/x/net","v0.64.0","0.64.0"))

    def test_selected_layer_content_and_whiteout_os_markers(self):
        def layer(name):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as inner:
                m=tarfile.TarInfo(name);m.size=4;inner.addfile(m,io.BytesIO(b"test"))
            return out.getvalue()
        one=layer("etc/os-release");two=layer("etc/.wh.os-release")
        raw=[one,two]
        cfg=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["sha256:"+hashlib.sha256(v).hexdigest() for v in raw]}}).encode()
        cfg_id="sha256:"+hashlib.sha256(cfg).hexdigest()
        packed=[gzip.compress(x,mtime=0) for x in raw]
        names=["blobs/sha256/"+hashlib.sha256(x).hexdigest() for x in packed]
        manifest=json.dumps([{"Config":"config.json","Layers":names}]).encode()
        obj={"configDigest":cfg_id,"layers":json.loads(cfg)["rootfs"]["diff_ids"]}
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"image.tar"
            with tarfile.open(path,"w:") as out:
                for name,data in {"manifest.json":manifest,"config.json":cfg,**dict(zip(names,packed))}.items():
                    m=tarfile.TarInfo(name);m.size=len(data);out.addfile(m,io.BytesIO(data))
            result=verify_saved_layers(path,obj)
            self.assertEqual(result["osMarkers"],[])
            self.assertEqual(result["verifiedDiffIDs"],obj["layers"])
            bad=copy.deepcopy(obj);bad["layers"]=[*reversed(obj["layers"])]
            with self.assertRaises(ValueError):verify_saved_layers(path,bad)

    def test_apk_database_and_pip_markers_follow_actual_layer_replacements(self):
        def layer(files):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as tar:
                for name,content in files:
                    m=tarfile.TarInfo(name);m.size=len(content);tar.addfile(m,io.BytesIO(content))
            return out.getvalue()
        pip="usr/local/lib/python3.13/site-packages/pip/_vendor/example.py"
        db="lib/apk/db/installed";original=b"P:old\nV:1-r0\n\n";updated=b"P:new\nV:2-r1\n\n"
        raw=[layer([(db,original),(pip,b"old"),("usr/local/lib/python3.13/ensurepip/_bundled/pip-1.whl",b"old")]),
             layer([(db,updated),("lib/apk/db/.wh..wh..opq",b""),("usr/local/lib/python3.13/site-packages/.wh.pip",b""),("usr/local/lib/python3.13/ensurepip/_bundled/.wh.pip-1.whl",b"")])]
        cfg=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"diff_ids":["sha256:"+hashlib.sha256(x).hexdigest() for x in raw]}}).encode()
        packed=[gzip.compress(x,mtime=0) for x in raw];names=["blobs/sha256/"+hashlib.sha256(x).hexdigest() for x in packed]
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"image.tar"
            with tarfile.open(path,"w:") as tar:
                content={"manifest.json":json.dumps([{"Config":"config.json","Layers":names}]).encode(),"config.json":cfg,**dict(zip(names,packed))}
                for name,data in content.items():
                    m=tarfile.TarInfo(name);m.size=len(data);tar.addfile(m,io.BytesIO(data))
            bound=verify_saved_layers(path,{"configDigest":"sha256:"+hashlib.sha256(cfg).hexdigest(),"layers":json.loads(cfg)["rootfs"]["diff_ids"]})
            self.assertEqual(bound["apkDatabase"],{"sha256":hashlib.sha256(updated).hexdigest(),"packages":[["new","2-r1"]]})
            self.assertEqual(bound["pipMarkers"],[])
            self.assertIn(db,bound["osMarkers"])

    def test_catalog_fixture_actual_layer_regular_bytes_and_whiteout(self):
        # Synthetic archives, not official fixture bytes or real candidates.
        def layer(entries):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as tar:
                for name,content in entries:
                    m=tarfile.TarInfo(name)
                    if content is None:m.type=tarfile.SYMTYPE;m.linkname="other";tar.addfile(m)
                    else:m.size=len(content);tar.addfile(m,io.BytesIO(content))
            return out.getvalue()
        def archive(tmp,raw):
            cfg=json.dumps({"rootfs":{"diff_ids":["sha256:"+hashlib.sha256(x).hexdigest() for x in raw]}}).encode()
            packed=[gzip.compress(x,mtime=0) for x in raw];names=["blobs/sha256/"+hashlib.sha256(x).hexdigest() for x in packed]
            path=Path(tmp)/"image.tar"
            with tarfile.open(path,"w:") as tar:
                content={"manifest.json":json.dumps([{"Config":"config.json","Layers":names}]).encode(),"config.json":cfg,**dict(zip(names,packed))}
                for name,data in content.items():
                    m=tarfile.TarInfo(name);m.size=len(data);tar.addfile(m,io.BytesIO(data))
            return path,{"configDigest":"sha256:"+hashlib.sha256(cfg).hexdigest(),"layers":json.loads(cfg)["rootfs"]["diff_ids"],
                         "ref":"carecontinuo-ci-evidence-syft-build:local"}
        name="work/source/synthetic/metadata.json"; data=b"exact source metadata";sha=hashlib.sha256(data).hexdigest()
        with TemporaryDirectory() as tmp,patch("build_inputs.syft_catalog_expected",return_value={name:(len(data),sha)}),patch("build_inputs.syft_vendor_expected",return_value={}):
            path,obj=archive(tmp,[layer([(name,data)])]);got=verify_saved_layers(path,obj)
            self.assertEqual(got["syftHistoricalCatalogFixtureFiles"][name],{"bytes":len(data),"sha256":sha,
                "diffID":obj["layers"][0],"packedLayerDigest":got["packedLayerDigests"][0]})
            for raw in ([layer([(name,b"x"*len(data))])],[layer([(name,None)])],
                        [layer([(name,data),(name,data)])],[layer([(name,data)]),layer([("work/source/synthetic/.wh.metadata.json",b"")])],
                        [layer([(name,data)]),layer([("work/source/synthetic",None)])]):
                with self.subTest(raw=hashlib.sha256(raw[0]).hexdigest()):
                    path,obj=archive(tmp,raw)
                    with self.assertRaises(ValueError):verify_saved_layers(path,obj)

    def test_syft_vendor_manifest_layer_physical_bytes_and_ancestor_guards(self):
        def layer(entries):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w:") as tar:
                for name,content in entries:
                    m=tarfile.TarInfo(name)
                    if content is None:m.type=tarfile.SYMTYPE;m.linkname="other";tar.addfile(m)
                    elif isinstance(content,tuple):m.type=tarfile.LNKTYPE if content[0]=="link" else tarfile.SYMTYPE;m.linkname=content[1];tar.addfile(m)
                    elif content=="directory":m.type=tarfile.DIRTYPE;tar.addfile(m)
                    else:m.size=len(content);tar.addfile(m,io.BytesIO(content))
            return out.getvalue()
        def image(tmp,raw):
            cfg=json.dumps({"rootfs":{"diff_ids":["sha256:"+hashlib.sha256(x).hexdigest() for x in raw]}}).encode()
            packed=[gzip.compress(x,mtime=0) for x in raw];names=["blobs/sha256/"+hashlib.sha256(x).hexdigest() for x in packed]
            path=Path(tmp)/"image.tar"
            with tarfile.open(path,"w:") as tar:
                content={"manifest.json":json.dumps([{"Config":"config.json","Layers":names}]).encode(),"config.json":cfg,**dict(zip(names,packed))}
                for name,data in content.items():
                    m=tarfile.TarInfo(name);m.size=len(data);tar.addfile(m,io.BytesIO(data))
            obj={"configDigest":"sha256:"+hashlib.sha256(cfg).hexdigest(),"layers":json.loads(cfg)["rootfs"]["diff_ids"],"ref":"carecontinuo-ci-evidence-syft-build:local"}
            base={"rootDigest":"synthetic-root","platformManifestDigest":"synthetic-platform","configDigest":"synthetic-config","layers":obj["layers"][:1],"packedLayerDigests":["sha256:"+hashlib.sha256(packed[0]).hexdigest()]}
            return path,obj,base
        path1="usr/local/go/src/vendor/modules.txt";path2="usr/local/go/src/cmd/vendor/modules.txt"
        data1=b"# example.invalid/synthetic v1.2.3\n";data2=b"# example.invalid/tool v2.3.4\n"
        expected={path1:(len(data1),hashlib.sha256(data1).hexdigest(),(("example.invalid/synthetic","1.2.3"),)),
                  path2:(len(data2),hashlib.sha256(data2).hexdigest(),(("example.invalid/tool","2.3.4"),))}
        with TemporaryDirectory() as tmp,patch("build_inputs.syft_catalog_expected",return_value={}),patch("build_inputs.syft_vendor_expected",return_value=expected):
            good=[(path1,data1),(path2,data2)];p,o,base=image(tmp,[layer(good),layer([("usr/local", "directory"),("usr/local/bin/unrelated",b"safe")])]);coverage=verify_saved_layers(p,o,base);proof=coverage["syftGoVendorManifests"]
            self.assertEqual(proof[path1]["coordinates"],[["example.invalid/synthetic","1.2.3"]]);self.assertEqual(proof[path2]["sha256"],expected[path2][1]);self.assertEqual(coverage["syftGoVendorBaseProof"]["checkedLaterLayerCount"],1)
            with self.assertRaises(ValueError):verify_saved_layers(p,o)
            badbase=copy.deepcopy(base);badbase["packedLayerDigests"][0]="sha256:"+"0"*64
            with self.assertRaises(ValueError):verify_saved_layers(p,o,badbase)
            for raw in ([layer([(path1,data1)])],[layer([(path1,b"x"*len(data1)),(path2,data2)])],
                        [layer(good+[(path2,data2)])],[layer(good),layer([("usr/local/go/src/vendor/.wh.modules.txt",b"")])],
                        [layer(good),layer([("usr/local/go/src/vendor/golang.org/x/foo/bar.go",b"changed")])],
                        [layer(good),layer([("usr/local/go/src/cmd/vendor/.wh.golang.org",b"")])],
                        [layer(good),layer([("usr/local/go/src/.wh..wh..opq",b"")])],
                        [layer(good),layer([("usr/local/go/src/cmd/vendor/another", "directory")])],
                        [layer(good),layer([("usr/local/go/src/vendor/sub/alias",None)])],
                        [layer(good),layer([("unrelated/alias",("link","usr/local/go/src/vendor/anything.go"))])],
                        [layer(good),layer([("unrelated/alias",("symlink","/usr/local/go/src/cmd/vendor"))])],
                        [layer(good),layer([("usr/local/go/src",None)])],[layer([(path1,None),(path2,data2)])],
                        [layer([(path1,data1)]),layer([(path2,data2)])]):
                p,o,base=image(tmp,raw)
                with self.assertRaises(ValueError):verify_saved_layers(p,o,base)

    def test_catalog_finding_layer_and_uid_never_clears_unknown(self):
        from build_inputs import syft_catalog_expected, syft_catalog_evidence, SYFT_REQUESTS_FIXTURE, SYFT_REQUESTS_PURL
        diff="sha256:"+"a"*64;packed="sha256:"+"b"*64;expected=syft_catalog_expected()
        obj={"layers":[diff],"archiveCoverage":{"verifiedDiffIDs":[diff],"packedLayerDigests":[packed],
              "syftHistoricalCatalogFixtureFiles":{p:{"bytes":size,"sha256":sha,"diffID":diff,"packedLayerDigest":packed}
                                                   for p,(size,sha) in expected.items()}}}
        path=next(p for p in expected if not p.endswith(SYFT_REQUESTS_FIXTURE))
        layer={"DiffID":diff,"Digest":packed}
        def row(name,version,purl,uid,explicit,target):
            ident={"UID":uid,"PURL":purl};pkg={"Name":name,"Version":version,"Identifier":ident,"Layer":layer}
            finding={"PkgName":name,"InstalledVersion":version,"PkgIdentifier":ident,"Layer":layer,"Severity":"HIGH","VulnerabilityID":"synthetic"}
            if explicit:pkg["FilePath"]=explicit;finding["PkgPath"]=explicit
            return {"Target":target,"Class":"lang-pkgs","Type":"synthetic","Packages":[pkg],"Vulnerabilities":[finding]}
        report={"Results":[row("demo","1","pkg:npm/demo@1","one",path,"Node.js"),
                           row("demo","1","pkg:npm/demo@1","two",None,path),
                           row("requests","2.31.0",SYFT_REQUESTS_PURL,"three",None,"Python")]}
        got=syft_catalog_evidence(report,obj)
        self.assertEqual([v["pathEvidence"] for v in got["physicallyBound"]],["package-and-finding","report-target"])
        self.assertFalse(got["completeAttribution"]);self.assertEqual(len(got["requestDescriptorsWithoutPath"][0]["possibleDescriptorPaths"]),2)
        self.assertEqual(finding_counts(report)["HIGH"],3)
        for change in ("uid","path","layer","coordinate"):
            r=copy.deepcopy(report);p=r["Results"][0]["Packages"][0];v=r["Results"][0]["Vulnerabilities"][0]
            if change=="uid":p["Identifier"]={**p["Identifier"],"UID":"wrong"}
            if change=="path":p["FilePath"]="unbound"
            if change=="layer":v["Layer"]={"Digest":"unknown","DiffID":diff}
            if change=="coordinate":p["Version"]="wrong"
            self.assertEqual(len(syft_catalog_evidence(r,obj)["unattributed"]),1)
            self.assertEqual(finding_counts(r)["HIGH"],3)
        bad=copy.deepcopy(obj);bad["archiveCoverage"]["syftHistoricalCatalogFixtureFiles"].pop(path)
        with self.assertRaises(ValueError):syft_catalog_evidence(report,bad)

    def test_os_absence_requires_actual_exact_layer_proof(self):
        obj={"configDigest":"sha256:"+"a"*64,"layers":["one","two"]}
        report={"Metadata":{"ImageID":obj["configDigest"],"DiffIDs":obj["layers"]},
                "Results":[{"Target":"binary","Class":"lang-pkgs","Packages":[{"Name":"tool","Version":"1"}]}]}
        props=[{"name":"aquasecurity:trivy:ImageID","value":obj["configDigest"]}]+[{"name":"aquasecurity:trivy:DiffID","value":v} for v in obj["layers"]]
        sbom={"metadata":{"component":{"properties":props}},"components":[{"name":"tool","version":"1"}]}
        with self.assertRaises(ValueError):verify_image_reports(report,sbom,obj)
        obj["archiveCoverage"]={"osMarkers":["etc/os-release"],"verifiedDiffIDs":obj["layers"]}
        with self.assertRaises(ValueError):verify_image_reports(report,sbom,obj)
        obj["archiveCoverage"]["osMarkers"]=[]
        self.assertEqual(verify_image_reports(report,sbom,obj)["osPackages"],0)


if __name__=="__main__":unittest.main()


class OfficialHostedAptSourcesTests(unittest.TestCase):
    def original(self):
        return """Types: deb
URIs: mirror+file:/etc/apt/apt-mirrors.txt
Suites: resolute resolute-updates resolute-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Architectures: amd64 i386

Types: deb
URIs: mirror+file:/etc/apt/apt-mirrors.txt
Suites: resolute-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Architectures: amd64 i386
"""

    def mirrors(self):
        return ("http://us-east-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n"
                "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
                "https://security.ubuntu.com/ubuntu/\tpriority:3\n")

    def test_official_runner_mirror_file_becomes_private_direct_https_sources(self):
        from host_apt_sources import prepare_sources, parse_stanzas
        original=self.original()
        selected,proof=prepare_sources(original,self.mirrors())
        old=parse_stanzas(original)
        new=parse_stanzas(selected)
        self.assertEqual(len(new),2)
        self.assertEqual([x["URIs"] for x in new],[
            "https://archive.ubuntu.com/ubuntu/",
            "https://security.ubuntu.com/ubuntu/",
        ])
        for x,y in zip(old,new):
            self.assertEqual({k:v for k,v in x.items() if k!="URIs"},
                             {k:v for k,v in y.items() if k!="URIs"})
        self.assertTrue(proof["mirrorIndirection"])
        self.assertEqual(proof["validatedMirrorCount"],3)
        direct=original.replace("mirror+file:/etc/apt/apt-mirrors.txt","http://azure.archive.ubuntu.com/ubuntu/")
        direct_result,direct_proof=prepare_sources(direct)
        self.assertEqual(selected,direct_result)
        self.assertFalse(direct_proof["mirrorIndirection"])

    def test_actual_west_2_runner_variant_uses_identical_canonical_signed_sources(self):
        from host_apt_sources import prepare_sources
        original = self.original()
        east, proof = prepare_sources(original, self.mirrors())
        west = self.mirrors().replace("us-east-2.ec2.archive.ubuntu.com", "us-west-2.ec2.archive.ubuntu.com")
        selected, west_proof = prepare_sources(original, west)
        self.assertEqual(east, selected)
        self.assertEqual(proof, west_proof)
        for host in ("us-nonregion-1.ec2.archive.ubuntu.com", "us-west-2.ec2.archive.ubuntu.com.example.invalid",
                     "us-west-2.ec2.archive.ubuntu.com@else.invalid"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                prepare_sources(original, west.replace("us-west-2.ec2.archive.ubuntu.com", host))

    def test_canonical_cloud_init_documented_regions_are_same_signed_https_selection(self):
        from host_apt_sources import AWS_REGIONS, prepare_sources, uri_role
        self.assertEqual(len(AWS_REGIONS), 34)
        original = self.original()
        expected, _ = prepare_sources(original, self.mirrors())
        old = "us-east-2.ec2.archive.ubuntu.com"
        for host, role in (("us-west-1.ec2.archive.ubuntu.com", "canonicalEc2Region"),
                           ("eu-west-1.ec2.archive.ubuntu.com", "canonicalEc2Region"),
                           ("us-east-2.clouds.archive.ubuntu.com", "canonicalCloudRegion"),
                           ("us-east-2a.clouds.archive.ubuntu.com", "canonicalCloudZone")):
            with self.subTest(role=role):
                selected, proof = prepare_sources(original, self.mirrors().replace(old, host))
                self.assertEqual(selected, expected)
                self.assertEqual(proof["validatedMirrorRoleCounts"], {"fixedOfficialHost": 2, role: 1})
                self.assertEqual(uri_role("https://" + host + "/ubuntu/"), role)

    def test_rejected_mirror_categories_never_output_or_allow_untrusted_fields(self):
        from host_apt_sources import prepare_sources
        old = self.original()
        for uri, category in (
            ("https://untrusted.example.invalid/ubuntu/", "unknownHost"),
            ("http://us-nonregion-1.ec2.archive.ubuntu.com/ubuntu/", "unknownHost"),
            ("http://us-east-2aa.clouds.archive.ubuntu.com/ubuntu/", "unknownHost"),
            ("http://us-east-2.ec2.archive.ubuntu.com.example.invalid/ubuntu/", "unknownHost"),
            ("http://untrusted-value@us-west-1.ec2.archive.ubuntu.com/ubuntu/", "noncanonicalUri"),
            ("http://us-west-1.ec2.archive.ubuntu.com:8080/ubuntu/", "noncanonicalUri"),
            ("https://us-west-1.ec2.archive.ubuntu.com/ubuntu/?private-value=1", "noncanonicalUri"),
            ("https://us-west-1.ec2.archive.ubuntu.com/ubuntu/#private-value", "noncanonicalUri"),
            ("https://us-west-1.ec2.archive.ubuntu.com/untrusted-path", "noncanonicalUri"),
            ("http://[untrusted-value/ubuntu/", "malformedUri"),
        ):
            with self.subTest(category=category), self.assertRaises(ValueError) as info:
                prepare_sources(old, self.mirrors() + uri + "\n")
            self.assertEqual(str(info.exception), "nonofficial Ubuntu source URI (mirror categories " + json.dumps({category: 1},sort_keys=True) + ")")
            self.assertNotIn(uri, str(info.exception))

    def test_complete_actual_policy_resolves_exact_same_two_candidates(self):
        from host_apt_sources import policy_candidate
        policy=("libc6:\n  Installed: 2.43-2ubuntu2.8\n  Candidate: 2.43-2ubuntu2.9\n"
                "  Version table:\n     2.43-2ubuntu2.9 500\n"
                "libc-bin:\n  Installed: 2.43-2ubuntu2.8\n  Candidate: 2.43-2ubuntu2.9\n"
                "  Version table:\n     2.43-2ubuntu2.9 500\n")
        self.assertEqual(policy_candidate(policy),"2.43-2ubuntu2.9")
        self.assertEqual(policy_candidate(policy.replace("2.43-2ubuntu2.9","1:2.43-2ubuntu2.10~1")),"1:2.43-2ubuntu2.10~1")
        for bad in (policy.split("libc-bin:")[0], policy+"libc6:\n  Candidate: 2.43-2ubuntu2.9\n",
                    policy.replace("  Candidate: 2.43-2ubuntu2.9\n", "  Candidate: 2.43-2ubuntu2.9\n  Candidate: 2.43-2ubuntu2.9\n", 1),
                    policy.replace("Candidate: 2.43-2ubuntu2.9", "Candidate: 2.43-2ubuntu2.10", 1),
                    policy.replace("Candidate: 2.43-2ubuntu2.9", "Candidate: (none)", 1),
                    policy.replace("Candidate: 2.43-2ubuntu2.9", "Candidate: 2.43-2ubuntu2.9 extra", 1),
                    policy.replace("Candidate: 2.43-2ubuntu2.9", "Candidate: 2.43-2ubuntu2.9\n  Candidate: malformed extra", 1),
                    policy.replace("libc-bin:", "openssl:"),
                    "  Candidate: 2.43-2ubuntu2.9\n"+policy):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy_candidate(bad)

    def test_refuses_untrusted_mirrors_signatures_switches_and_outside_suites(self):
        from host_apt_sources import prepare_sources
        old=self.original()
        invalid_sources=[
            old.replace("/etc/apt/apt-mirrors.txt","/tmp/other-mirrors.txt"),
            old.replace("mirror+file:/etc/apt/apt-mirrors.txt","https://example.invalid/ubuntu/"),
            old.replace("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg","Trusted: yes"),
            old.replace("Components: main","Check-Valid-Until: no\nComponents: main"),
            old.replace("resolute-updates","resolute-proposed"),
            old.replace("Architectures: amd64 i386","Architectures: arm64"),
            old.replace("Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg",
                        "Signed-By: /tmp/unverified.gpg"),
        ]
        for case in invalid_sources:
            with self.subTest(case=case),self.assertRaises(ValueError):
                prepare_sources(case,self.mirrors())
        for mirrors in (None, "", self.mirrors()+"https://example.invalid/ubuntu\n",
                        self.mirrors()+"https://archive.ubuntu.com/ubuntu/?other=1\n",
                        self.mirrors()+"https://archive.ubuntu.com/ubuntu/ trusted=yes\n"):
            with self.subTest(mirrors=mirrors), self.assertRaises(ValueError):
                prepare_sources(old,mirrors)

    def test_partial_apt_failure_originals_sealable_without_build_claim(self):
        from seal_evidence import append_host_apt_reports, projection, inventory
        with TemporaryDirectory() as tmp:
            p=Path(tmp)
            partial=p/"host";partial.mkdir()
            (partial/"ubuntu.sources").write_text(self.original(),encoding="utf8")
            (partial/"apt-mirrors.txt").write_text(self.mirrors(),encoding="utf8")
            (partial/"status.json").write_text(json.dumps({
                "source":"a"*40,"run":"1","attempt":"1","job":"verify",
                "step":"source_validation","exit":1}),encoding="utf8")
            absent=p/"build"
            append_host_apt_reports(absent,partial)
            rows=inventory(absent);self.assertEqual(len(rows),3)
            for r in rows:
                self.assertEqual(r["sha256"],hashlib.sha256((partial/Path(r["path"]).name).read_bytes()).hexdigest())
            projected=projection(absent)
            self.assertFalse(projected["buildEvidencePresent"])
            self.assertEqual(projected["hostMaintenance"]["exit"],1)
            self.assertIn("no actual build-stage",projected["scope"])
            self.assertEqual(projected["images"],[])
            append_host_apt_reports(absent,partial)  # unchanged originals can be reused
            (partial/"ubuntu.sources").write_text("different",encoding="utf8")
            with self.assertRaises(ValueError):append_host_apt_reports(absent,partial)


class ActualMavenLauncherTests(unittest.TestCase):
    def test_wrapper_fixed_archive_and_exact_cache_algorithm(self):
        from maven_tool import SPEC, PROPERTIES, wrapper_properties, url_hash, wrapper_home
        spec=json.loads(SPEC.read_bytes())
        self.assertEqual(spec["version"],"3.10.3")
        self.assertEqual(len(spec["jars"]),51)
        self.assertEqual(wrapper_properties(PROPERTIES,spec)["distributionSha256Sum"],spec["sha256"])
        self.assertEqual(url_hash(spec["source"]),"13a69af3")
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.assertEqual(wrapper_home(root,spec),root/"wrapper/dists/apache-maven-3.10.3/13a69af3")
            bad=root/"props";bad.write_text(PROPERTIES.read_text(encoding="utf8")+"distributionSha256Sum=bad\n",encoding="utf8")
            with self.assertRaises(ValueError):wrapper_properties(bad,spec)

    def test_archive_dual_digest_and_all_physical_launcher_jars(self):
        from zipfile import ZipFile
        from maven_tool import unpack, launcher_jars, archive_identity, launcher_and_notices
        with TemporaryDirectory() as tmp:
            root=Path(tmp);archive=root/"distribution.zip";rows=[];legal={}
            with ZipFile(archive,"w") as z:
                for name in ("LICENSE","NOTICE","bin/mvn","bin/m2.conf"):
                    data=("synthetic:"+name).encode();z.writestr("apache-maven-3.10.3/"+name,data)
                    legal[name]={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
                for i in range(51):
                    rel=("boot/" if i==0 else "lib/")+f"pkg-{i}.jar"
                    data=f"synthetic-{i}".encode();z.writestr("apache-maven-3.10.3/"+rel,data)
                    rows.append({"path":rel,"sha256":hashlib.sha256(data).hexdigest()})
            data=archive.read_bytes();spec={"version":"3.10.3","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"sha512":hashlib.sha512(data).hexdigest(),"source":"https://example.invalid/archive.zip","jars":rows,"launcherAndNotices":legal}
            home=root/"exact-maven";self.assertEqual(len(unpack(archive,home,spec)),51)
            self.assertEqual(launcher_jars(home,spec),{row["path"]:row["sha256"] for row in rows})
            self.assertEqual(launcher_and_notices(home,spec),legal)
            (home/"NOTICE").write_bytes(b"wrong legal input")
            with self.assertRaises(ValueError):launcher_and_notices(home,spec)
            with self.assertRaises(ValueError):archive_identity(archive,dict(spec,sha512="0"*128))
            (home/"lib"/"unknown.jar").write_bytes(b"unmeasured")
            with self.assertRaises(ValueError):launcher_jars(home,spec)
            (home/"lib"/"unknown.jar").unlink();(home/rows[0]["path"]).write_bytes(b"changed")
            with self.assertRaises(ValueError):launcher_jars(home,spec)
            with ZipFile(archive,"w") as z:z.writestr("../unowned",b"no")
            bad=archive.read_bytes();wrong=dict(spec,bytes=len(bad),sha256=hashlib.sha256(bad).hexdigest(),sha512=hashlib.sha512(bad).hexdigest())
            with self.assertRaises(ValueError):unpack(archive,root/"bad",wrong)
            self.assertFalse((root/"unowned").exists())

    def test_actual_qualified_record_requires_exact_home_mode_sources_and_libraries(self):
        from maven_tool import SPEC, PROPERTIES, WRAPPER, COMMANDS, sha, coordinate_set
        spec=json.loads(SPEC.read_bytes());jars={row["path"]:row["sha256"] for row in spec["jars"]}
        with TemporaryDirectory() as tmp:
            home=Path(tmp)/"home";repo=Path(tmp)/"repo"
            log=f"Apache Maven 3.10.3 ({'1'*40})\nMaven home: {home}\n"
            data={"status":"complete","version":spec["version"],"home":str(home),"repository":str(repo),
                  "archive":{k:spec[k] for k in ("bytes","sha256","sha512")},"wrapperUrl":spec["source"],"downloadUrl":spec["canonicalSource"],
                  "propertiesSHA256":sha(PROPERTIES),"wrapperSHA256":sha(WRAPPER),"specSHA256":sha(SPEC),
                  "mode":"verify","command":["./mvnw","-Dmaven.repo.local="+str(repo),*COMMANDS["verify"]],"commandExit":0,
                  "actualJarsBefore":jars,"actualJarsAfter":dict(jars),"launcherAndNotices":spec["launcherAndNotices"],"versionBefore":log,"versionAfter":log}
            self.assertTrue(coordinate_set(data,spec,home=home,repository=repo,mode="verify"))
            invalid=(dict(data,commandExit=1),dict(data,mode="package"),dict(data,home=str(home/"other")),
                     dict(data,versionAfter=log.replace("3.10.3","3.9.11")),dict(data,actualJarsAfter={}),
                     dict(data,propertiesSHA256="0"*64),dict(data,archive={}),dict(data,launcherAndNotices={}))
            for record in invalid:
                with self.subTest(record=list(record)),self.assertRaises(ValueError):
                    coordinate_set(record,spec,home=home,repository=repo,mode="verify")

    def test_real_plugin_realm_projection_binds_exact_physical_jars_and_ignores_other_debug(self):
        from maven_tool import classrealm_projection, maven_jars_for_realms, verify_realm_receipt, MAVEN_POM, sha
        text=("[DEBUG] Arbitrary environment value not a realm\n"
              "[DEBUG] Populating class realm plugin>org.apache.maven.plugins:maven-dependency-plugin:3.11.0\n"
              "[DEBUG]   Included: commons-io:commons-io:jar:2.22.0\n"
              "[DEBUG]   Included: commons-beanutils:commons-beanutils:jar:1.11.0\n"
              "[DEBUG]   Included: org.apache.commons:commons-lang3:jar:3.21.0\n"
              "[DEBUG]   Included: org.apache.maven.shared:maven-shared-utils:jar:3.5.0\n"
              "[DEBUG]   Included: org.codehaus.plexus:plexus-utils:jar:4.0.3\n"
              "[DEBUG]   Included: org.codehaus.plexus:plexus-archiver:jar:4.16.1\n"
              "[DEBUG]   Included: org.codehaus.plexus:plexus-io:jar:3.8.3\n"
              "[DEBUG]   Included: org.example:client:jar:tests:1.0\n"
              "[DEBUG] Populating class realm project>unrelated:private:1.0\n"
              "[DEBUG]   Included: org.example:not-plugin:jar:2.0\n")
        realms=classrealm_projection(text.splitlines(),"resolve")
        self.assertEqual(len(realms),1)
        expected={"org/apache/maven/plugins/maven-dependency-plugin/3.11.0/maven-dependency-plugin-3.11.0.jar",
                  "commons-io/commons-io/2.22.0/commons-io-2.22.0.jar","org/example/client/1.0/client-1.0-tests.jar",
                  "commons-beanutils/commons-beanutils/1.11.0/commons-beanutils-1.11.0.jar","org/apache/commons/commons-lang3/3.21.0/commons-lang3-3.21.0.jar",
                  "org/apache/maven/shared/maven-shared-utils/3.5.0/maven-shared-utils-3.5.0.jar","org/codehaus/plexus/plexus-utils/4.0.3/plexus-utils-4.0.3.jar",
                  "org/codehaus/plexus/plexus-archiver/4.16.1/plexus-archiver-4.16.1.jar","org/codehaus/plexus/plexus-io/3.8.3/plexus-io-3.8.3.jar"}
        self.assertEqual(set(maven_jars_for_realms(realms)),expected)
        material={k:hashlib.sha256(k.encode()).hexdigest() for k in expected}
        records=[h+"  /root/.m2/repository/"+p for p,h in material.items()]
        receipt={"repository":"/root/.m2/repository","pomSHA256":sha(MAVEN_POM),"actualDebugIdentity":{"bytes":len(text),"sha256":hashlib.sha256(text.encode()).hexdigest()},
                 "actualPluginRealms":realms,"actualPluginRealmJars":material}
        self.assertEqual(verify_realm_receipt(receipt,"resolve",records)["physicalRealmJars"],9)
        for failure in (dict(receipt,pomSHA256="0"*64),dict(receipt,actualPluginRealmJars={}),dict(receipt,actualPluginRealms={}),dict(receipt,actualDebugIdentity={})):
            with self.assertRaises(ValueError):verify_realm_receipt(failure,"resolve",records)
        with self.assertRaises(ValueError):verify_realm_receipt(receipt,"resolve",records[:-1])
        with self.assertRaises(ValueError):verify_realm_receipt(receipt,"resolve",records+[records[0]])
        with self.assertRaises(ValueError):classrealm_projection(text.splitlines(),"verify")
        with self.assertRaises(ValueError):classrealm_projection(text.replace("commons-io:commons-io:jar:2.22.0","malformed").splitlines(),"resolve")
        with self.assertRaises(ValueError):maven_jars_for_realms({next(iter(realms)):["org..example:bad:jar:1"]})
        for change in (("maven-dependency-plugin:3.11.0","maven-dependency-plugin:3.10.0"),("commons-io:commons-io:jar:2.22.0","commons-io:commons-io:jar:2.11.0")):
            with self.subTest(obsolete=change[1]):
                with self.assertRaises(ValueError):classrealm_projection(text.replace(*change).splitlines(),"resolve")
        # Explicitly reconstruct a previously acceptable receipt with the old
        # plugin or old dependency physically present and all hashes matching.
        owner=next(iter(realms));obsolete_owner=owner.replace("3.11.0","3.10.0")
        for obsolete in ({obsolete_owner:realms[owner]}, {owner:sorted(x.replace("commons-io:commons-io:jar:2.22.0","commons-io:commons-io:jar:2.11.0") for x in realms[owner])}):
            old_physical={k:hashlib.sha256(k.encode()).hexdigest() for k in maven_jars_for_realms(obsolete)}
            old_records=[h+"  /root/.m2/repository/"+p for p,h in old_physical.items()]
            with self.assertRaises(ValueError):verify_realm_receipt(dict(receipt,actualPluginRealms=obsolete,actualPluginRealmJars=old_physical),"resolve",old_records)


    def test_current_actual_surefire_xml_identity_counts_and_private_fields(self):
        from maven_tool import actual_surefire_summary, validate_surefire_summary, SUREFIRE_BASELINE, surefire_report_set_digest
        from seal_evidence import projection
        with TemporaryDirectory() as tmp:
            root=Path(tmp);reports=root/"surefire-reports";reports.mkdir()
            def write(name,number,body=None,**counts):
                path=reports/("TEST-"+name+".xml")
                body=body if body is not None else "".join(f'<testcase name="test{i}"/>' for i in range(number))
                data=(f'<testsuite name="{name}" tests="{number}" failures="{counts.get("failures",0)}" errors="0" skipped="{counts.get("skipped",0)}">'
                      '<properties><property name="private" value="SECRET_FIXTURE_NEVER_SHARE"/></properties>'+body+'</testsuite>')
                path.write_text(data,encoding="utf8");return path
            files={name:write(name,n) for name,n in SUREFIRE_BASELINE.items()}
            value=actual_surefire_summary(reports)
            self.assertEqual(value["totals"],{"tests":17,"failures":0,"errors":0,"skipped":0})
            self.assertEqual(len(value["reports"]),6)
            for row in value["reports"]:self.assertEqual(row["sha256"],hashlib.sha256(files[row["suite"]].read_bytes()).hexdigest())
            self.assertNotIn("SECRET_FIXTURE",json.dumps(value))
            receipt=root/"maven-ci-tool.json";receipt.write_text(json.dumps({"version":"3.10.3","mode":"verify","status":"complete","commandExit":0,"surefireEvidence":value}),encoding="utf8")
            public=projection(root)["currentMavenTests"];self.assertEqual(public["totals"]["tests"],17);self.assertEqual(public["suites"],6)
            self.assertNotIn("SECRET_FIXTURE",json.dumps(public));self.assertNotIn("app.carecontinuo",json.dumps(public))
            bad=copy.deepcopy(value);bad["reports"].pop();bad["reportSetSHA256"]=surefire_report_set_digest(bad["reports"])
            with self.assertRaises(ValueError):validate_surefire_summary(bad)
            chosen=next(iter(files));n=SUREFIRE_BASELINE[chosen]
            for body,kw in (("<testcase/>",{}),("<testcase><skipped/></testcase>"+"<testcase/>"*(n-1),{"skipped":1}),("<testcase><flakyFailure/></testcase>"+"<testcase/>"*(n-1),{})):
                write(chosen,n,body=body,**kw)
                with self.assertRaises(ValueError):actual_surefire_summary(reports)
            write(chosen,n);files[chosen].write_text('<testsuite',encoding="utf8")
            with self.assertRaises(ValueError):actual_surefire_summary(reports)
            write(chosen,n);files[chosen].unlink()
            with self.assertRaises(ValueError):actual_surefire_summary(reports)

    def test_partial_maven_tool_evidence_cannot_claim_build_pass(self):
        from seal_evidence import append_maven_ci_report, projection, inventory
        with TemporaryDirectory() as tmp:
            p=Path(tmp);src=p/"maven-tool.json";dest=p/"unbuilt"
            data={"version":"3.10.3","mode":"verify","status":"incomplete","commandExit":1,"secretFixture":"do not publish"}
            src.write_text(json.dumps(data),encoding="utf8")
            append_maven_ci_report(dest,src)
            rows=inventory(dest);self.assertEqual([x["path"] for x in rows],["maven-ci-tool.json"])
            self.assertEqual(rows[0]["sha256"],hashlib.sha256(src.read_bytes()).hexdigest())
            result=projection(dest)
            self.assertFalse(result["buildEvidencePresent"])
            self.assertEqual(result["mavenLauncher"]["status"],"incomplete")
            self.assertNotIn("secretFixture",json.dumps(result))
            append_maven_ci_report(dest,src)
            src.write_text("changed",encoding="utf8")
            with self.assertRaises(ValueError):append_maven_ci_report(dest,src)

class NativeWheelSealingTests(unittest.TestCase):
    def test_native_wheel_originals_allowed_and_public_only_counts(self):
        from seal_evidence import inventory,projection
        with TemporaryDirectory() as tmp:
            root=Path(tmp);reports=root/"stage-reports";reports.mkdir()
            coverage={"scopes":{"runtime":{"nativeELFs":4,"privateSyntheticDetail":"not public"},"ci":{"nativeELFs":2}},
                "queriedPublisherCargoCoordinates":[["a","1"]],"incompleteBundledNativeMembers":2}
            raw=reports/"python-native-wheel-coverage.json"
            raw.write_text(json.dumps(coverage),encoding="utf8")
            osv=reports/"python-native-wheel-osv.json"
            osv.write_text(json.dumps({"complete":True,"queries":[],"responses":[]}),encoding="utf8")
            self.assertEqual({x["path"] for x in inventory(root)},
                {"stage-reports/python-native-wheel-coverage.json","stage-reports/python-native-wheel-osv.json"})
            result=projection(root)
            self.assertEqual(result["nativeWheelEvidence"],{"publisherCargoCoordinates":1,
                 "incompleteBundledNativeMembers":2,"actualELFsByScope":{"runtime":4,"ci":2}})
            self.assertNotIn("privateSyntheticDetail",json.dumps(result))
            coverage["incompleteBundledNativeMembers"]="private synthetic value"
            raw.write_text(json.dumps(coverage),encoding="utf8")
            with self.assertRaises(ValueError):projection(root)

    def test_actual_export_elf_magic_independent_of_filename(self):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as archive:
            for name,data in (("venv/site/synthetic-helper",b"\x7fELFnonexecuted"),("venv/site/text.so",b"synthetic text")):
                info=tarfile.TarInfo(name);info.size=len(data);archive.addfile(info,io.BytesIO(data))
        stream.seek(0);tracked=tar_inventory(stream,track_elf=True)
        self.assertEqual(tracked["site/synthetic-helper"][3],True)
        self.assertEqual(tracked["site/text.so"][3],False)
        stream.seek(0);ordinary=tar_inventory(stream)
        self.assertEqual(ordinary["site/synthetic-helper"],tracked["site/synthetic-helper"][:3])
