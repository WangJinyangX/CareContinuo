"""Actual project-local Trivy tool identity; no advisory exclusions.

Adapted from the same-author public MIT source documented in
deploy/docker/trivy/SOURCE.md, with its license preserved beside the recipe.
"""
import hashlib
import json
import re

ORIGINAL = {
    'upstream': 'v0.77.0', 'source_commit': '4443afacf0ed5869ea54462418ba06d9aaecdc0d',
    'module_sum': 'h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=',
    'module_go_mod_sum': 'h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4=',
    'go_archive_sha256': '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91',
    'x_net_selected':'v0.64.0', 'x_net_sum':'h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=',
    'license':'Apache-2.0', 'kind':'local-maintenance-build-not-upstream-binary',
}
# Same released Trivy source; only these independently verified dependency versions are advanced.
PATCHED = {
 'github.com/docker/distribution': ('v2.8.4-0.20260923142519-db037680f2ac+incompatible','h1:MZV42QqVJ2UUb50IV3RUfzozdCevOQTxYoI3IrnBTlg='),
 'github.com/yuin/goldmark': ('v1.7.17','h1:p36OVWwRb246iHxA/U4p8OPEpOTESm4n+g+8t0EE5uA='),
 'go.etcd.io/etcd/api/v3': ('v3.7.5','h1:1Q8bv1g6UHmAWcgBvd0N7UANAry0okh6nom2Ko781ps='),
 'go.etcd.io/etcd/client/pkg/v3': ('v3.7.5','h1:7ic3cBY7yQyYoemmhXKx5IoDDCd0SvU9F3pFUrGZgco='),
 'go.etcd.io/etcd/client/v3': ('v3.7.5','h1:ihR+iurgyFfgkOTJmpPONl2eVB8k0O8DTkyyVZbYGbQ='),
 'go.etcd.io/etcd/pkg/v3': ('v3.7.5','h1:MV5J/VQ5iCLlbR9Sz2UzbMLnbIwARwKjowNNczj4RFk='),
 'go.etcd.io/etcd/server/v3': ('v3.7.5','h1:lmyMIiRN/hSz7PP89g1JvT+rDD77jh/LzZsSEbGDLHM='),
}
# Official sum.golang.org records for the seven changed OTel exporters and
# their matching core/log/metric/sdk/trace modules; original reports remain.
OTEL_FIXED_INPUTS = {
 'go.opentelemetry.io/otel': ('v1.48.0', 'h1:+B+p9J2Mt8jNFzbQddQzBt5dcwIzjYZVeRE1pPaTI6Y=', 'h1:eZOWPvdtyhR+5xJ4z53+JXD94Kb6ulSVbRYF5s3Ez9s='),
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc': ('v0.24.0', 'h1:KVZbqtAf5shQAfbcWZsxCRiUhxfLuTfGpwhrn9HoFuE=', 'h1:YmUDdPAnRg3rWqxuBAzokISBEbqzWpavtn25Cpw3OGM='),
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp': ('v0.24.0', 'h1:nU6KeHUhxNGvgMS51MRmfJRQibbE/BL60NG7TxKLeZU=', 'h1:z35lW3UxqaqpPkgc3ghOr4Ha2aminOj5bRs1xmzyapg='),
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc': ('v1.48.0', 'h1:CKd9RVqqmcLGld85lD3Din44N924BVhSqfChCRhT0N0=', 'h1:qUGkqTDVgaij20bHNImxin2i6N2lGtaJmEtFKrOSRkM='),
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp': ('v1.48.0', 'h1:00w9xOQRiXJHmWbFf1Dzff0PrEln/xzKllXGQszKkkU=', 'h1:6cidiC3kozfzjGSrqmP5e3+E98gukxseRiMD4+IZUWU='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace': ('v1.48.0', 'h1:CuXLX0J8TrokZ6C1XmBYlJgQzVl2GTtMcY5jE23t/hg=', 'h1:OyW2/YjD4TPITIypYuWhLzJ7ko8A9NBPWfxUp36FPr8='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc': ('v1.48.0', 'h1:/OfvskqWS/gpFk8Uoj9uY1eUS3Ib39LR7CXOxp1RS5E=', 'h1:Az3TuNq1sgPO6CMdWq0jyHloxQmWuou1gHr/JV8ieJU='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp': ('v1.48.0', 'h1:VU+LgQ5ZCS4JUr8xFjkSDRHVGgtbP8uKDG1XiQvwFFg=', 'h1:/XhwmD+kqbGuJZrNYKdkuP6ysLv9FBVfps7XEb4hPCc='),
 'go.opentelemetry.io/otel/log': ('v1.48.0', 'h1:End7kfHjTOT7m2aQxasIeXyk03VkGja8OLy/z11DzOw=', 'h1:J2AqJn5ckRJ/7/gAyI1tvhuy/kjMuKrbnDZ7mkkHPE8='),
 'go.opentelemetry.io/otel/metric': ('v1.48.0', 'h1:cnE2xH39/AzZLwuCs5Z8f0y92kdskuAz25cSU+tCXiA=', 'h1:sgzQ/mqhJzbrA2xUtO3Bh7bqoDwZxtuE1tXBJfS9Lhw='),
 'go.opentelemetry.io/otel/sdk': ('v1.48.0', 'h1:qlsDCB0xHG2Fp0MRlPAIoK/I7aMKKJJJCbLfY7U7uQI=', 'h1:FrKDqW0po4chr9XJ48sR8borRbMZ/ym10xrMWQETzFM='),
 'go.opentelemetry.io/otel/sdk/log': ('v1.48.0', 'h1:sZtoUKejhc8aGvNw1xpxA81XP5OP7wCMHHKnbpo7Lo4=', 'h1:sK0GNDLXMhBcYaSVBJ4wxCMcBO+bvO4OyARi9zxLPSw='),
 'go.opentelemetry.io/otel/sdk/metric': ('v1.48.0', 'h1:zu7cDV8E+M/ZMSHuG4xXp+mJerzJZ9Gvd9PVqzPPa4s=', 'h1:QuH0bjjuGpdityXBrF3+JmVRvyvKRJeCk3NxBgiQzCo='),
 'go.opentelemetry.io/otel/trace': ('v1.48.0', 'h1:iHfNaHEbGEuR+KbEI9A53POz65oqZN4Et+QcRma2iGk=', 'h1:bwi5DwkYvU0t4AhGnAkfZ4YJDQosiB0zKnba7+bxvTU='),
}
PATCHED.update({name:(version,checksum) for name,(version,checksum,_) in OTEL_FIXED_INPUTS.items()})
REMOVED_UNUSED_INDIRECT = {'golang.org/x/crypto/openpgp':'v0.1.0-deprecated'}
BUILD = 'scanner-tools'
RUNTIME = 'scanner-runtime'
PROVENANCE = ('source-identity.txt', 'source-archive.json', 'original-go.mod', 'original-go.sum', 'go.mod', 'go.sum',
              'module-downloads.json', 'selected-modules.json', 'module-graph.txt', 'actual-module-zips.txt', 'actual-module-zips-after-audit.txt', 'actual-module-materials.txt', 'actual-module-materials-after-audit.txt', 'compiled-packages.txt', 'test-packages.json', 'build-info.txt', 'LICENSE', 'official-module.json', 'compiled-packages.json', 'test-results.jsonl',
              'audit-module-materials.txt', 'go-stdlib-vendors.txt', 'go-tool-vendors.txt', 'binary.sha256',
              'version.txt', 'cli-image.txt', 'cli-fs.txt', 'cli-sbom.txt')
HEX = re.compile(r'[0-9a-f]{64}')
ORIGINAL_MOD_SHA = '530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52'
LICENSE_SHA = 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4'


def require(condition, why):
    if not condition: raise ValueError(why)


def digest(data): return hashlib.sha256(data).hexdigest()


def json_stream(raw):
    text=raw.decode('utf-8'); decoder=json.JSONDecoder(); out=[]; i=0
    while i<len(text):
        if text[i].isspace(): i+=1; continue
        item,end=decoder.raw_decode(text,i); require(isinstance(item,dict),'Go module evidence not an object')
        out.append(item); i=end
    require(out,'Go module evidence absent')
    return out


def validate_otel_fixed_inputs(by_path,downloaded,go_sum):
    lines=set(go_sum.decode('utf-8').splitlines())
    for name,(version,checksum,modsum) in OTEL_FIXED_INPUTS.items():
        chosen=by_path.get(name,{})
        actual=downloaded.get((name,version),{})
        require(chosen.get('Version')==version and not chosen.get('Replace') and
                actual.get('Sum')==checksum and actual.get('GoModSum')==modsum and
                f'{name} {version} {checksum}' in lines and f'{name} {version}/go.mod {modsum}' in lines,
                'reviewed OTel release or module checksum differs')


def validate_raw(raw, built_binary_SHA256, runtime_binary_SHA256):
    require(set(raw)==set(PROVENANCE),'scanner provenance files differ')
    require(HEX.fullmatch(built_binary_SHA256) and runtime_binary_SHA256==built_binary_SHA256,'scanner runtime binary differs')
    identity=dict(line.split('=',1) for line in raw['source-identity.txt'].decode().splitlines())
    require(identity==ORIGINAL,'scanner official source or toolchain lock differs')
    archive=json.loads(raw['source-archive.json']);require(set(archive)=={'moduleH1','zipSHA256','zipBytes','files'} and archive['moduleH1']==ORIGINAL['module_sum'] and archive['zipSHA256']=='148f642e1e09dfa74e964b4ce34ee7767a4450f0dadd969d7564fc0af87ad9e7' and archive['zipBytes']==58168100 and archive['files']==3439,'actual upstream ZIP identity differs')
    source=json.loads(raw['official-module.json']);origin=source.get('Origin',{})
    require((source.get('Path'),source.get('Version'),source.get('Sum'),source.get('GoModSum'),origin.get('Hash'),origin.get('URL'),origin.get('Ref'))==
            ('github.com/aquasecurity/trivy',ORIGINAL['upstream'],ORIGINAL['module_sum'],ORIGINAL['module_go_mod_sum'],ORIGINAL['source_commit'],'https://github.com/aquasecurity/trivy','refs/tags/v0.77.0'),
            'official module origin/checksum differs')
    require(raw['binary.sha256'].decode().split()[0]==built_binary_SHA256 and 'Version: 0.77.0' in raw['version.txt'].decode().splitlines(),'actual scanner executable receipt differs')
    for command,flags in {'image':('--input','--offline-scan','--list-all-pkgs','--download-db-only','--download-java-db-only','--skip-db-update','--skip-java-db-update','--pkg-types','--scanners'),
                          'fs':('--offline-scan','--scanners','--list-all-pkgs','--skip-db-update','--skip-java-db-update'),
                          'sbom':('--offline-scan','--scanners','--pkg-types')}.items():
        require(all(flag.encode() in raw['cli-'+command+'.txt'] for flag in flags),'original scanner capability missing')
    require(digest(raw['original-go.mod'])==ORIGINAL_MOD_SHA and digest(raw['LICENSE'])==LICENSE_SHA and raw['original-go.sum'],'original release/license identity differs')
    for path,version in REMOVED_UNUSED_INDIRECT.items():
        declaration=rb'(?m)^\s*'+re.escape(path.encode())+rb'\s+'+re.escape(version.encode())+rb'\s+// indirect\s*$'
        require(re.search(declaration,raw['original-go.mod']) and not any(path.encode() in raw[n] for n in ('go.mod','module-graph.txt','compiled-packages.txt','test-packages.json','selected-modules.json','build-info.txt')),'unused indirect removal did not match original/actual graph and package scope')
    require(re.search(rb'(?m)^\s*golang.org/x/net\s+v0\.64\.0\s*$',raw['go.mod']), 'selected patched declaration absent')
    require((b'golang.org/x/net v0.64.0 '+ORIGINAL['x_net_sum'].encode()) in raw['go.sum'],'official fixed module checksum absent')
    info=raw['build-info.txt'].decode('utf-8').splitlines()
    require(info and info[0].endswith('go1.27.5'),'actual binary toolchain version differs')
    compiled=[line.split() for line in info if line.strip().startswith('dep\t')]
    require(any(row[:4]==['dep','golang.org/x/net','v0.64.0',ORIGINAL['x_net_sum']] for row in compiled),'actual compiled security dependency differs')
    require(not any(row[1]=='golang.org/x/net' and row[2]!='v0.64.0' for row in compiled),'old compiled dependency remains')
    settings={line.split('\t')[2].partition('=')[0]:line.split('\t')[2].partition('=')[2] for line in info if line.startswith('\tbuild\t') and len(line.split('\t'))==3}
    # Actual scanner binary target and non-CGO build must match the production package discovery.
    require(all(settings.get(k)==v for k,v in {'CGO_ENABLED':'0','GOOS':'linux','GOARCH':'amd64'}.items()),'actual scanner target differs')
    selected=json_stream(raw['selected-modules.json']); downloads=json_stream(raw['module-downloads.json'])
    require(all(not item.get('Error') for item in selected+downloads),'module resolution reported an error')
    require(any(row.get('Path')=='github.com/aquasecurity/trivy' and row.get('Main') is True for row in selected),'selected project module differs')
    net=[row for row in selected if row.get('Path')=='golang.org/x/net'];require(len(net)==1 and net[0].get('Version')=='v0.64.0' and not net[0].get('Replace'),'selected x/net differs')
    require(any(row.get('Path')=='golang.org/x/net' and row.get('Version')=='v0.64.0' and row.get('Sum')==ORIGINAL['x_net_sum'] for row in downloads),'resolved x/net provenance absent')
    # Every selected versioned module must have a public checksum-database verified downloaded identity.
    # An upstream versioned replacement is permitted only by its actual selected path, version and hashes;
    # local file/path replacements, missing hashes and inconsistent build-info are never accepted.
    h1 = re.compile(r'h1:[A-Za-z0-9+/]{43}=')
    by_path = {row['Path']: row for row in selected}
    require(len(by_path)==len(selected),'duplicate selected module')
    downloaded = {(row['Path'],row['Version']):row for row in downloads}
    require(len(downloaded)==len(downloads),'duplicate resolved module')
    for path,(version,checksum) in PATCHED.items():
        selected_row=by_path.get(path,{})
        require(selected_row.get('Version')==version and not selected_row.get('Replace') and downloaded.get((path,version),{}).get('Sum')==checksum,'reviewed official dependency repair version or checksum differs')
    validate_otel_fixed_inputs(by_path,downloaded,raw['go.sum'])
    require(all(h1.fullmatch(row.get('Sum','')) and h1.fullmatch(row.get('GoModSum','')) for row in downloaded.values()),'downloaded module content or go.mod checksum absent')
    for row in selected:
        if row.get('Main'): continue
        actual = row.get('Replace') or row
        key = (actual.get('Path'), actual.get('Version'))
        require(key in downloaded and isinstance(key[1],str) and key[1].startswith('v'),'local or unverified module replacement')
        matched = downloaded[key]
        require(h1.fullmatch(matched.get('Sum','')) and h1.fullmatch(matched.get('GoModSum','')),'resolved module checksum absent')
        for field in ('Sum','GoModSum'):
            if field in actual: require(actual[field]==matched[field],'selected module checksum differs')
    # Inspect the executable's own compiled module metadata and any official versioned replacement.
    for i,line in enumerate(info):
        row=line.split()
        if not row or row[0]!='dep': continue
        require(len(row)>=3 and row[1] in by_path,'compiled module missing from resolved inputs')
        selected_row=by_path[row[1]]
        require(row[2]==selected_row.get('Version'),'compiled selected module version differs')
        if selected_row.get('Replace'):
            replacement=selected_row['Replace']; following=info[i+1].split()
            require(len(following)==4 and following[0]=='=>','compiled replacement not bound')
            module=downloaded[(replacement['Path'],replacement['Version'])]
            require(following[1:]==[replacement['Path'],replacement['Version'],module['Sum']],'compiled replacement identity differs')
        else:
            module=downloaded[(row[1],row[2])]
            require(len(row)==4 and row[3]==module['Sum'],'compiled module checksum differs')
    # Bind every actual test package's module to the verified module graph, including dependencies
    # that never appear in the production binary. Standard-library/test wrapper records remain distinct.
    test_packages=json_stream(raw['test-packages.json']); test_modules=set()
    require(any(p.get('ForTest') or p.get('ImportPath','').endswith('.test') for p in test_packages),'actual Go test package graph missing')
    require(all(p.get('ImportPath') and not p.get('Error') and not p.get('DepsErrors') and not p.get('Incomplete') for p in test_packages),'test package loading failed')
    for p in test_packages:
        module=p.get('Module')
        if module is None:
            require(p.get('Standard') or p.get('Goroot') or p.get('ImportPath','').endswith('.test'),'unidentified Go test package')
            continue
        path=module['Path']; require(path in by_path,'test dependency absent from selected modules')
        chosen=by_path[path];require(module.get('Main',False)==chosen.get('Main',False) and module.get('Version')==chosen.get('Version'),'test module selected version differs')
        if not chosen.get('Main'):
            replacement=module.get('Replace'); expected=chosen.get('Replace')
            require(bool(replacement)==bool(expected) and (not expected or (replacement.get('Path'),replacement.get('Version'))==(expected.get('Path'),expected.get('Version'))),'test module replacement differs')
            actual=expected or chosen;test_modules.add((actual['Path'],actual['Version']))
    packages=raw['compiled-packages.txt'].decode().splitlines();require('github.com/aquasecurity/trivy/cmd/trivy' in packages and len(compiled)>100,'actual scanner compilation coverage incomplete')
    production=json_stream(raw['compiled-packages.json']); production_modules=set()
    require(len({p.get('ImportPath') for p in production})==len(production) and {p.get('ImportPath') for p in production}==set(packages), 'actual compilation package listings differ')
    for p in production:
        require(p.get('ImportPath') and not p.get('Incomplete') and not p.get('Error') and not p.get('DepsErrors'),'actual compilation package incomplete')
        mod=p.get('Module')
        if mod is None:
            require(p.get('Standard') or p.get('Goroot'),'unidentified actual compiled package'); continue
        chosen=by_path.get(mod.get('Path'));require(chosen is not None and mod.get('Version')==chosen.get('Version'),'actual compiled package module differs')
        if chosen.get('Main'):continue
        actual=mod.get('Replace') or mod; expected=chosen.get('Replace') or chosen
        require((actual.get('Path'),actual.get('Version'))==(expected.get('Path'),expected.get('Version')),'actual compile module replacement differs')
        production_modules.add((actual['Path'],actual['Version']))
    pre_materials=physical_materials(raw['actual-module-materials.txt']);require(all((p,v,'zip') in pre_materials for p,v in production_modules),'actual production compile module lacked source bytes before audit')
    test_results=json_stream(raw['test-results.jsonl']);
    require(not any(e.get('Action')=='fail' for e in test_results) and any(e.get('Action')=='pass' and e.get('Test') for e in test_results) and
            any(e.get('Action')=='pass' and e.get('Package')=='github.com/aquasecurity/trivy/pkg/version' and not e.get('Test') for e in test_results), 'actual named upstream test results absent or failed')
    # Independently query the union of all actually resolved/downloaded modules, plus the root,
    # Go standard library and Go toolchain. Do not confuse selected-but-not-linked with runtime.
    coordinates, compiled_coordinates=module_coordinates(raw)
    require(test_modules <= set(coordinates) and set(compiled_coordinates)-{('stdlib','v1.27.5')}<=production_modules<=set(coordinates),'test or compile dependency omitted from advisory scope')
    return {'identity':ORIGINAL,'goVersion':'go1.27.5','binarySHA256':built_binary_SHA256,
            'files':{k:digest(v) for k,v in sorted(raw.items())},'selectedModules':len(selected),'compiledModules':len(compiled),'compiledPackages':len(packages),
            'testPackages':len(test_packages),'testModules':len(test_modules),'advisoryCoordinateCount':len(coordinates),
            'advisoryCoordinatesSHA256':coordinate_digest(coordinates),'compiledCoordinatesSHA256':coordinate_digest(compiled_coordinates),'fixedModuleInputs':{name:{'version':v,'sum':h,**({'goModSum':OTEL_FIXED_INPUTS[name][2]} if name in OTEL_FIXED_INPUTS else {})} for name,(v,h) in sorted(PATCHED.items())},'removedUnusedIndirect':REMOVED_UNUSED_INDIRECT,'moduleRolesSHA256':digest(module_roles_bytes(raw))}


def coordinate_digest(rows):
    return digest(json.dumps([list(r) for r in rows],separators=(',',':')).encode())


def physical_materials(raw_bytes):
    result={}
    for line in raw_bytes.decode('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  \./([A-Za-z0-9._!~+/-]+)/@v/(v[A-Za-z0-9._!+-]+)\.(mod|info|zip)',line)
        require(m is not None,'unknown physical scanner module material')
        def decode(v):
            value=re.sub(r'!([a-z])',lambda match:match[1].upper(),v)
            require('!' not in value and ''.join('!'+c.lower() if 'A'<=c<='Z' else c for c in value)==v,'noncanonical Go cache encoding')
            return value
        name,version=decode(m[2]),decode(m[3]); require(all(k not in ('','.','..') for k in name.split('/')),'unsafe public module path')
        key=(name,version,m[4]);require(key not in result,'duplicate module material');result[key]=m[1]
    require(bool(result),'actual module material inventory empty')
    return result


def tool_vendors(raw):
    rows=set()
    for filename in ('go-stdlib-vendors.txt','go-tool-vendors.txt'):
        found=set()
        for line in raw[filename].decode('utf8').splitlines():
            if not line.startswith('# '):continue
            match=re.fullmatch(r'# ([A-Za-z0-9._~+/-]+) (v[A-Za-z0-9.+-]+)',line)
            require(match is not None,'unreviewed Go tool vendor record');found.add(match.groups())
        require(bool(found),'Go tool vendor inventory absent'); rows.update(found)
    return rows


def module_coordinates(raw):
    selected = json_stream(raw['selected-modules.json']); downloads = json_stream(raw['module-downloads.json'])
    root=('github.com/aquasecurity/trivy','v0.77.0'); standard=('stdlib','v1.27.5'); toolchain=('toolchain','v1.27.5')
    downloaded={(r.get('Path'),r.get('Version')) for r in downloads}
    require(all(isinstance(p,str) and re.fullmatch(r'[A-Za-z0-9._~+/-]+',p) and isinstance(v,str) and re.fullmatch(r'v[A-Za-z0-9.+-]+',v) for p,v in downloaded),'invalid downloaded module coordinate')
    chosen={r['Path']:r.get('Replace') or r for r in selected if not r.get('Main')}
    resolved={(r['Path'],r['Version']) for r in chosen.values()}
    require(resolved <= downloaded,'selected module absent from downloaded inputs')
    compiled=set()
    for line in raw['build-info.txt'].decode().splitlines():
        row=line.split()
        if row and row[0]=='dep':
            r=chosen[row[1]];compiled.add((r['Path'],r['Version']))
    require(compiled <= resolved and len(compiled)>100,'compiled dependency coordinates absent')
    before=physical_materials(raw['actual-module-materials.txt']);after=physical_materials(raw['actual-module-materials-after-audit.txt']);audit=physical_materials(raw['audit-module-materials.txt'])
    require(before==after and not before.items()-audit.items(),'scanner independent audit changed compiler material')
    require(all((p,v,k) in audit for p,v in downloaded for k in ('mod','info','zip')),'exhaustive scanner audit omitted downloaded material')
    actual={key[:2] for key in before};audit_coords={key[:2] for key in audit}
    return sorted(downloaded | resolved | actual | audit_coords | tool_vendors(raw) | {root,standard,toolchain}), sorted(compiled | {standard})


def module_roles_bytes(raw):
    # A public upstream-module-only ledger that separates selected graph, explicit download,
    # actual compiled binary dependencies, and actual tests. Keep requested (possibly superseded)
    # graph edges as evidence; do not count an advisory-only download as a compiled dependency.
    rows,compiled=module_coordinates(raw); test=set(); selected=json_stream(raw['selected-modules.json']); downloaded=json_stream(raw['module-downloads.json']); by_path={r['Path']:r for r in selected}
    for p in json_stream(raw['test-packages.json']):
        item=p.get('Module')
        if item and not item.get('Main'):
            actual=by_path[item['Path']].get('Replace') or by_path[item['Path']];test.add((actual['Path'],actual['Version']))
    sources={(r['Path'],r['Version']) for r in downloaded}; selected_coords={(r.get('Replace',r)['Path'],r.get('Replace',r)['Version']) for r in selected if not r.get('Main')}
    graph={}
    for edge in raw['module-graph.txt'].decode().splitlines():
        parts=edge.split();require(len(parts)==2 and all(re.fullmatch(r'[A-Za-z0-9._~+/@:-]+',p) for p in parts),'invalid public Go module graph edge')
        parent,dependency=parts;name,sep,version=dependency.rpartition('@');require(sep and name and version,'unidentified graph requirement')
        graph.setdefault(name,[]).append((parent,version))
    require(bool(graph),'actual module graph absent')
    # Module cache escape convention of the official Go tooling: uppercase is !lowercase.
    def cache_zip(name,version):
        escape=lambda s: ''.join('!'+c.lower() if 'A'<=c<='Z' else c for c in s)
        return './'+escape(name)+'/@v/'+escape(version)+'.zip'
    require(raw['actual-module-zips-after-audit.txt']==raw['actual-module-zips.txt'],'exhaustive audit changed actual build-cache physical ZIP inputs')
    actual_zips=raw['actual-module-zips.txt'].decode().splitlines()
    require(actual_zips==sorted(set(actual_zips)) and bool(actual_zips) and all(re.fullmatch(r'\./[A-Za-z0-9._!~+/-]+/@v/v[A-Za-z0-9._!+-]+\.zip',p) for p in actual_zips),'actual pre-audit module material inventory absent or malformed')
    require(raw['actual-module-materials-after-audit.txt']==raw['actual-module-materials.txt'],'exhaustive audit changed actual resolver metadata or content')
    materials={}
    for line in raw['actual-module-materials.txt'].decode('ascii').splitlines():
        match=re.fullmatch(r'([a-f0-9]{64})  (\./[A-Za-z0-9._!~+/-]+/@v/v[A-Za-z0-9._!+-]+\.(?:mod|info|zip))',line)
        require(match is not None and match[2] not in materials,'invalid actual physical module metadata/content identity')
        materials[match[2]]=match[1]
    require(list(materials)==sorted(materials) and {x for x in materials if x.endswith('.zip')}==set(actual_zips),'actual metadata/content ZIP ownership differs')
    root=('github.com/aquasecurity/trivy','v0.77.0'); stdlib=('stdlib','v1.27.5')
    require(cache_zip(*root) in actual_zips and all(cache_zip(*row) in actual_zips for row in set(compiled)|test if row!=stdlib),'actual compiled/test source ZIP missing before audit')
    audit=physical_materials(raw['audit-module-materials.txt']);vendors=tool_vendors(raw)
    entries=[]
    for n,v in rows:
        actual=(n,v); zip_path=cache_zip(n,v); material=zip_path in actual_zips
        physical={ext:materials.get(zip_path[:-3]+ext) for ext in ('mod','info','zip')}
        entries.append({'path':n,'version':v,'selected':actual in selected_coords or actual==root,'downloaded':actual in sources or actual==root,'presentBeforeExhaustiveAudit':material,'actualPhysicalMetadataAndContentSHA256':physical,'auditOnlyDownload':(n,v,'zip') in audit and not material,'isolatedAuditMaterialSHA256':{kind:audit.get((n,v,kind)) for kind in ('mod','info','zip')},'goToolVendor':actual in vendors,'compiled':actual in compiled or actual==root,'tested':actual in test or actual in {root,stdlib},'buildTool':actual==('toolchain','v1.27.5'),'incomingRequirements':[list(i) for i in sorted(set(graph.get(n,[])))]})
    return json.dumps({'coordinates':len(entries),'modules':entries,'preAuditZipCount':len(actual_zips)},sort_keys=True,separators=(',',':')).encode()+b'\n'
