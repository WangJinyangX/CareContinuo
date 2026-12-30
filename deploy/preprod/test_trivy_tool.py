"""Synthetic checks for the maintained scanner's evidence-only source changes."""
import json
import contextlib
import io
import shutil
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import trivy_tool as tool
from seal_evidence import allowed
import scan
import build_inputs


class TrivyEvidenceTests(unittest.TestCase):
    def test_sealed_provenance_is_explicit_not_broad(self):
        for path in tool.PROVENANCE:self.assertTrue(allowed("trivy-tool/"+path))
        self.assertFalse(allowed("trivy-tool/private.env"))
        self.assertFalse(allowed("trivy-tool/nested/official-module.json"))
        self.assertTrue(allowed("trivy-tool/collection.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-roles.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-osv.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-coverage.json"))

    def test_current_seal_pins_exact_public_certificate_and_version(self):
        import seal_evidence as evidence
        path=Path(evidence.__file__).resolve().parent
        current=path/'evidence-recipient-v0.3.0-r2.pem'
        evidence.verify_new_receipt_recipient(current,'0.3.0')
        with self.assertRaises(ValueError):evidence.verify_new_receipt_recipient(current,'0.3.1')
        with self.assertRaises(ValueError):evidence.verify_new_receipt_recipient(path/'evidence-recipient-v0.3.0.pem','0.3.0')
        with TemporaryDirectory() as target:
            other=Path(target)/current.name;other.write_bytes(current.read_bytes())
            with self.assertRaises(ValueError):evidence.verify_new_receipt_recipient(other,'0.3.0')
        with patch.object(evidence,'digest',return_value='0'*64):
            with self.assertRaises(ValueError):evidence.verify_new_receipt_recipient(current,'0.3.0')

    def test_otel_fixed_release_requires_real_selected_and_both_hashes(self):
        self.assertEqual(len(tool.OTEL_FIXED_INPUTS),14)
        selected={n:{'Path':n,'Version':v} for n,(v,h,m) in tool.OTEL_FIXED_INPUTS.items()}
        solved={(n,v):{'Path':n,'Version':v,'Sum':h,'GoModSum':m} for n,(v,h,m) in tool.OTEL_FIXED_INPUTS.items()}
        ledger=''.join(f'{n} {v} {h}\n{n} {v}/go.mod {m}\n' for n,(v,h,m) in tool.OTEL_FIXED_INPUTS.items()).encode()
        tool.validate_otel_fixed_inputs(selected,solved,ledger)
        target='go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc';v=selected[target]['Version']
        for invalid in ({**selected,target:{'Path':target,'Version':'v1.47.0'}}, {n:x for n,x in selected.items() if n!=target},
                        {**selected,target:{**selected[target],'Replace':{'Path':target,'Version':v}}}):
            with self.assertRaises(ValueError):tool.validate_otel_fixed_inputs(invalid,solved,ledger)
        for field in ('Sum','GoModSum'):
            with self.assertRaises(ValueError):tool.validate_otel_fixed_inputs(selected,{**solved,(target,v):{**solved[(target,v)],field:'h1:'+'A'*43+'='}},ledger)
        with self.assertRaises(ValueError):tool.validate_otel_fixed_inputs(selected,solved,ledger.replace(f'{target} {v}/go.mod '.encode(),b'not-the-module '))

    def test_go_cache_material_includes_metadata_only_and_tool_vendor(self):
        row=lambda name,version,ext,sha='a'*64:f"{sha}  ./{name}/@v/{version}.{ext}\n"
        selected=[{"Path":"github.com/example/module-"+str(i),"Version":"v1.0.0"} for i in range(101)]
        download=b"\n".join(json.dumps(v).encode() for v in selected)
        before=''.join(row(entry['Path'],entry['Version'],ext) for entry in selected for ext in ('mod','info','zip'))
        before+=row('github.com/!example/old','v0.1.0','mod')
        audit=before+row('github.com/example/audit-only','v0.2.0','info')
        binary='\n'.join('\tdep\t'+entry['Path']+'\t'+entry['Version'] for entry in selected)
        raw={'selected-modules.json':download,'module-downloads.json':download,'build-info.txt':binary.encode(),
             'actual-module-materials.txt':before.encode(),'actual-module-materials-after-audit.txt':before.encode(),
             'audit-module-materials.txt':audit.encode(),'go-stdlib-vendors.txt':b'# golang.org/x/net v0.64.0\n',
             'go-tool-vendors.txt':b'# golang.org/x/tools v0.1.0\n'}
        pairs,linked=tool.module_coordinates(raw)
        for pair in (('github.com/Example/old','v0.1.0'),('github.com/example/audit-only','v0.2.0'),
                     ('golang.org/x/tools','v0.1.0'),('toolchain','v1.27.5')):
            self.assertIn(pair,pairs);self.assertNotIn(pair,linked)
        with self.assertRaises(ValueError):tool.module_coordinates({**raw,'actual-module-materials-after-audit.txt':(before+row('github.com/extra/v','v1.0.0','mod')).encode()})
        with self.assertRaises(ValueError):tool.module_coordinates({**raw,'audit-module-materials.txt':audit.replace(row(selected[0]['Path'],'v1.0.0','info'),'').encode()})
        for malformed in (row('github.com/!Bad/x','v1.0.0','zip'),row('github.com/../x','v1.0.0','mod')):
            with self.assertRaises(ValueError):tool.physical_materials(malformed.encode())
        with self.assertRaises(ValueError):tool.physical_materials((before+before).encode())

    def test_actual_materials_shell_selects_three_extensions_and_rejects_empty_or_failed_find(self):
        git_shell=Path("C:/Program Files/Git/bin/bash.exe")
        shell=str(git_shell) if git_shell.is_file() else shutil.which("sh")
        if not shell:self.skipTest("POSIX shell unavailable")
        source=Path(__file__).resolve().parents[1]/"docker/trivy/module-materials.sh"
        with TemporaryDirectory() as d:
            root=Path(d);cache=root/"case";mod=cache/"cache/download/github.com/example/module/@v";mod.mkdir(parents=True)
            for name,data in (("v1.2.3.mod",b"example module"),("v1.2.3.info",b"example info"),("v1.2.3.zip",b"example zip"),("v1.2.3.lock",b"not module evidence")):
                (mod/name).write_bytes(data)
            def execute(command):
                return subprocess.run([shell,"-c",command,"fixture",source.as_posix(),cache.as_posix()],capture_output=True)
            result=execute('. "$1"; module_materials "$2"')
            self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
            rows=tool.physical_materials(result.stdout)
            self.assertEqual(set(rows),{("github.com/example/module","v1.2.3",ext) for ext in ("mod","info","zip")})
            self.assertEqual(len(set(rows.values())),3)
            for name in ("v1.2.3.mod","v1.2.3.info","v1.2.3.zip"):(mod/name).unlink()
            result=execute('. "$1"; module_materials "$2"')
            self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout,b"")
            self.assertIn(b"Empty actual public module material inventory",result.stderr)
            result=execute('. "$1"; find() { printf "%s\\n" "./github.com/example/module/@v/v1.2.3.mod"; return 2; }; module_materials "$2"')
            self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout,b"")

    def test_fixed_stopped_image_collection_preserves_all_independent_results_and_fails_closed(self):
        with TemporaryDirectory() as d:
            root=Path(d);raw=root/"raw";raw.mkdir();attempted=[];removed=[]
            empty="audit-module-materials.txt";missing="cli-sbom.txt";malformed="official-module.json"
            def fake_run(*args,**kwargs):
                if args[:2]==("docker","rm"):
                    removed.append(args[2:]);return
                self.assertEqual(args[:2],("docker","cp"));self.assertEqual(args[-1],"-")
                name=args[2].rsplit("/",1)[-1];attempted.append(name)
                if name==missing:raise subprocess.CalledProcessError(1,args)
                with tarfile.open(fileobj=kwargs["stdout"],mode="w") as tar:
                    m=tarfile.TarInfo(name)
                    if name==malformed:m.type=tarfile.DIRTYPE;tar.addfile(m)
                    else:
                        data=b"" if name==empty else b"ordinary public receipt"
                        m.size=len(data);tar.addfile(m,io.BytesIO(data))
            with patch.object(build_inputs,"output",return_value="synthetic-container") as create,patch.object(build_inputs,"run",side_effect=fake_run),contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError,"Incomplete actual Trivy provenance"):
                    build_inputs.collect_trivy_reports("carecontinuo-ci-evidence-trivy-scanner-tools:local",raw)
            self.assertEqual(attempted,list(tool.PROVENANCE));self.assertEqual(len(removed),1)
            self.assertIn("/evidence-not-executed",create.call_args.args)
            receipt=json.loads((raw/"collection.json").read_bytes());self.assertFalse(receipt["complete"])
            by_name={r["name"]:r for r in receipt["reports"]}
            self.assertEqual(by_name[empty]["status"],"empty");self.assertEqual(by_name[empty]["bytes"],0)
            self.assertEqual(by_name[malformed]["status"],"invalid-member");self.assertFalse((raw/malformed).exists())
            self.assertEqual(by_name[missing]["status"],"copy-error");self.assertFalse((raw/missing).exists())
            self.assertEqual(sum(r["status"]=="copied" for r in receipt["reports"]),len(tool.PROVENANCE)-3)

    def test_original_scan_command_kept_same_local_tool_and_findings(self):
        with TemporaryDirectory() as d:
            folder=Path(d);report=folder/'web.json'
            doc={'Results':[{'Target':'synthetic dependency records','Class':'lang-pkgs','Vulnerabilities':[{'Severity':'HIGH'}],'Secrets':[{}]}]}
            report.write_text(json.dumps(doc),encoding='utf8')
            # No Docker operation: mock verifies the original caller's argument list.
            ref='carecontinuo-ci-trivy:local'
            with patch.object(scan,'docker') as docker:
                count=scan.scan(['image','--scanners','vuln,secret','--input','/reports/web.tar'],'web',folder,'isolated-cache',ref)
            args=docker.call_args.args
            self.assertIn(ref,args);self.assertNotIn('aquasec/trivy:0.72.0',args)
            self.assertIn('vuln,secret',args);self.assertIn('--offline-scan',args)
            self.assertIn('TRIVY_CACHE_DIR=/root/.cache/trivy',args)
            self.assertEqual(count,2)


if __name__=='__main__':unittest.main()
