import copy
import io
import json
from pathlib import Path
import tarfile
import unittest

from build_inputs import (RECIPES, build_recipe, capture_plan, capture_images,
                          compare_payload, dependency_queries, finding_counts,
                          go_packages, maven_inventory, npm_packages, tar_inventory)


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
        bases={"base":{"id":"a", "platform":"linux/amd64","layers":["one"]}}
        rows={"api":{"stages":{"build":{"target":"stage","tag":"stage","parent":"base"}},
                     "finalTags":["final"],"finalParent":"base"}}
        lookup={"stage":{"id":"s","platform":"linux/amd64","layers":["one","two"]},
                "final":{"id":"f","platform":"linux/amd64","layers":["one","three"]}}
        meta={"stage":{"containerimage.config.digest":"s"},"api":{"containerimage.config.digest":"f"}}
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
        counts=finding_counts({"Results":[{"Target":"Alpine","Class":"os-pkgs",
                         "Vulnerabilities":[{"Severity":"LOW"},{"Severity":"UNKNOWN"},{"Severity":"CRITICAL"}]}]})
        self.assertEqual(sum(counts.values()),3)
        with self.assertRaises(ValueError):finding_counts({"Results":[]})


if __name__=="__main__":unittest.main()
