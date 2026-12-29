"""Synthetic checks for the maintained scanner's evidence-only source changes."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import trivy_tool as tool
from seal_evidence import allowed
import scan


class TrivyEvidenceTests(unittest.TestCase):
    def test_sealed_provenance_is_explicit_not_broad(self):
        for path in tool.PROVENANCE:self.assertTrue(allowed("trivy-tool/"+path))
        self.assertFalse(allowed("trivy-tool/private.env"))
        self.assertFalse(allowed("trivy-tool/nested/official-module.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-roles.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-osv.json"))
        self.assertTrue(allowed("stage-reports/trivy-tool-coverage.json"))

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
