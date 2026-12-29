import copy
import io
import hashlib
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import tarfile
import unittest

from build_inputs import (RECIPES, archive_identity, bind_archive, build_recipe, capture_plan, capture_images,
                          compare_payload, dependency_queries, finding_counts,
                          go_packages, maven_inventory, npm_packages, tar_inventory, verify_image_reports)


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

    def test_go_main_excluded_and_resolved_version_retained(self):
        items=[{"Path":"local","Main":True},{"Path":"golang.org/x/sys","Version":"v1.2.3"}]
        self.assertEqual(go_packages("\n".join(json.dumps(x) for x in items)),
                         [("golang.org/x/sys","v1.2.3")])
        with self.assertRaises(ValueError):go_packages('{"Path":"unbound"}')

    def test_nested_npm_and_fail_closed(self):
        tree={"dependencies":{"vue":{"version":"3.0","dependencies":{"component":{"version":"1.0"}}}}}
        self.assertEqual(len(npm_packages(tree)),2)
        with self.assertRaises(ValueError):npm_packages({"dependencies":{"missing":{"missing":True}}})
        self.assertEqual(len(dependency_queries("npm",[("vue","3.0"),("vue","3.0")])),1)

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
        obj={"configDigest":"sha256:"+"a"*64,"layers":["one","two"]}
        report={"Metadata":{"OS":{"Family":"alpine"},"ImageID":obj["configDigest"],"DiffIDs":obj["layers"]},
                "Results":[{"Target":"Alpine","Class":"os-pkgs","Packages":[{"Name":"apk-tools","Version":"1-r0"}]}]}
        props=[{"name":"aquasecurity:trivy:ImageID","value":obj["configDigest"]}]+[{"name":"aquasecurity:trivy:DiffID","value":v} for v in obj["layers"]]
        sbom={"metadata":{"component":{"properties":props}},"components":[{"name":"apk-tools","version":"1-r0"}]}
        self.assertEqual(verify_image_reports(report,sbom,obj)["osPackages"],1)
        wrong=copy.deepcopy(sbom);wrong["metadata"]["component"]["properties"].reverse()
        with self.assertRaises(ValueError):verify_image_reports(report,wrong,obj)
        wrong=copy.deepcopy(sbom);wrong["components"]=[{"name":"another","version":"1-r0"}]
        with self.assertRaises(ValueError):verify_image_reports(report,wrong,obj)
        wrong=copy.deepcopy(report);wrong["Metadata"]["ImageID"]="bad"
        with self.assertRaises(ValueError):verify_image_reports(wrong,sbom,obj)


if __name__=="__main__":unittest.main()
