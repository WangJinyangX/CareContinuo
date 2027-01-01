import json
import os
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from prepare import write
import realm_generation as rg


class RealmGenerationTests(unittest.TestCase):
    def source_hashes(self):
        source=Path(rg.__file__).parent
        return {rg.GENERATOR:rg.source_identity(source/"prepare.py"),
                rg.HELPER:rg.source_identity(source/"realm_generation.py")}

    def test_exclusive_creation_and_metadata_witness_schema(self):
        with TemporaryDirectory() as tmp:
            directory=Path(tmp)
            file=directory/rg.REALM
            write(file,"strictly synthetic unit fixture; never a real credential")
            # Pure schema/identity test works on Windows. The actual Linux
            # same-writer FD to closed path check is a separate POSIX test.
            created=rg.identity(file.lstat())
            rg.record(directory,created)
            self.assertEqual(created,rg.identity(file.lstat()))
            doc=json.loads((directory/rg.WITNESS).read_bytes())
            self.assertTrue(rg.witness_matches(doc,created,self.source_hashes()))
            self.assertNotIn("strictly synthetic",json.dumps(doc))
            with self.assertRaises(FileExistsError):write(file,"second generation",record_identity=True)
            with self.assertRaises(FileExistsError):rg.record(directory,created)
            wrong={**doc,"fileIdentity":{**created,"inode":created["inode"]+1}}
            self.assertFalse(rg.witness_matches(wrong,created,self.source_hashes()))
            self.assertFalse(rg.witness_matches({**doc,"fileIdentity":{**created,"links":True}},created,self.source_hashes()))
            self.assertFalse(rg.witness_matches({**doc,"generatorSHA256":"0"*64},created,self.source_hashes()))

    def test_changed_generated_file_cannot_reuse_witness(self):
        with TemporaryDirectory() as tmp:
            directory=Path(tmp);file=directory/rg.REALM
            write(file,"synthetic unit file")
            created=rg.identity(file.lstat())
            # Modify only synthetic test data; real fixture bytes are not read.
            file.write_text("different synthetic test contents and size",encoding="utf8")
            with self.assertRaises(ValueError):rg.record(directory,created)

    def test_exact_template_fixed_only_one_ro_bind_source_and_destination(self):
        source=Path.cwd()/".local"/"preprod-ci"/rg.REALM
        template=rg.exact_mount_template(source)
        # Exact standard Go template grammar, length and each field equality.
        self.assertEqual(template,('{{if eq (len .Mounts) 1}}{{with index .Mounts 0}}'
            '{{and (eq .Type "bind") (eq .RW false) (eq .Destination '+json.dumps(rg.DESTINATION)+') '
            '(eq .Source '+json.dumps(str(source),ensure_ascii=True)+')}}{{end}}{{else}}false{{end}}'))
        self.assertNotIn("println .Source",template)
        self.assertIsNone(rg.exact_mount_template(None))
        self.assertIsNone(rg.exact_mount_template(Path("not-absolute")))

    @unittest.skipUnless(hasattr(os,"O_DIRECTORY") and hasattr(os,"O_NOFOLLOW"),"Hosted Linux dirfd contract")
    def test_hosted_metadata_path_no_follow_and_changes_fail(self):
        with TemporaryDirectory() as tmp:
            project=Path(tmp);fixture=project/".local"/"preprod-ci"
            fixture.mkdir(mode=0o700,parents=True)
            (project/"deploy/preprod").mkdir(parents=True)
            for source in (rg.GENERATOR,rg.HELPER):
                shutil.copyfile(Path(rg.__file__).parent/Path(source).name,project/source)
            source_hashes=self.source_hashes()
            created=write(fixture/rg.REALM,"synthetic fixture",record_identity=True)
            rg.record(fixture,created)
            actual=rg.current_ci_source(project,source_hashes)
            self.assertEqual(actual[0],fixture/rg.REALM)
            self.assertEqual(actual[3],created)
            self.assertIsNone(rg.current_ci_source(project,{**source_hashes,rg.HELPER:"0"*64}))
            (fixture/rg.REALM).write_text("different synthetic fixture",encoding="utf8")
            self.assertIsNone(rg.current_ci_source(project,source_hashes))
            (fixture/rg.REALM).unlink()
            (fixture/rg.REALM).symlink_to(project/rg.GENERATOR)
            self.assertIsNone(rg.current_ci_source(project,source_hashes))
