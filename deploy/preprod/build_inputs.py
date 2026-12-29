"""Collect immutable build-stage, component and known-advisory evidence.

Only named stages of this project's public Dockerfiles and the actual scoped
Compose deployment are inspected. No production configuration or service data
is part of the reports. Artifacts are not release assets.
"""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import urllib.request

RECIPES = {"api": "deploy/docker/api.Dockerfile", "agent": "agent/Dockerfile",
           "postgres": "deploy/docker/postgres/Dockerfile", "web": "web/Dockerfile"}
PAYLOADS = {"api": ("build", "/app/target/carecontinuo-api.jar", "/app/carecontinuo.jar"),
            "agent": ("build", "/app/.venv", "/app/.venv"),
            "postgres": ("gosu", "/gosu", "/usr/local/bin/gosu"),
            "web": ("build", "/app/dist", "/usr/share/nginx/html")}
REPORTS = {"api": ("build", "/app/build-inputs/maven-artifacts.sha256"),
           "agent": ("build", "/app/python-installed.json"),
           "postgres": ("gosu", "/tmp/gosu-module-graph.json"),
           "web": ("build", "/app/npm-resolved.json")}
FROM = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+([\w.-]+))?\s*$", re.I)
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")

def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, **kwargs)

def output(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()

def dump(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def now():
    return datetime.now(timezone.utc).isoformat()

def build_recipe(contents):
    stages, bases = [], []
    for line in contents.splitlines():
        if not line.lstrip().upper().startswith("FROM "):
            continue
        match = FROM.fullmatch(line.strip())
        if not match:
            raise ValueError("Unsupported FROM")
        src, stage = match.groups()
        if src not in {name for name, _ in stages}:
            if not re.search(r"@sha256:[0-9a-f]{64}$", src):
                raise ValueError("An external build base is not immutable")
            if src not in bases:
                bases.append(src)
        if stage and stage in {name for name, _ in stages}:
            raise ValueError("Duplicate named build stage")
        stages.append((stage, src))
    if not stages or any(name is None for name, _ in stages[:-1]):
        raise ValueError("Every intermediate must be named")
    return stages, bases

def capture_plan(compose_bake, root, project):
    if not re.fullmatch(r"carecontinuo-[a-z0-9-]+", project):
        raise ValueError("A scoped CareContinuo project is required")
    if set(compose_bake.get("target", {})) != set(RECIPES):
        raise ValueError("Expected four Compose build targets")
    plan = deepcopy(compose_bake)
    rows = {}
    for service, relative in RECIPES.items():
        target = plan["target"][service]
        if target.get("secrets") or any(re.search("token|pass|secret|key", k, re.I) for k in target.get("args", {})):
            raise ValueError("Unexpected sensitive build input")
        recipe = (Path(target["context"]) / target.get("dockerfile", "Dockerfile")).resolve()
        if recipe != (root / relative).resolve():
            raise ValueError("Unexpected recipe")
        stages, bases = build_recipe(recipe.read_text(encoding="utf-8"))
        rows[service] = {"recipe": relative, "recipeSha256": digest(recipe), "bases": bases,
                         "finalTags": target["tags"], "finalParent": stages[-1][1], "stages": {}}
        target["platforms"] = ["linux/amd64"]
        for stage, parent in stages[:-1]:
            key = f"evidence-{service}-{stage}"
            tag = f"{project}-evidence-{service}-{stage}:local"
            plan["target"][key] = {**deepcopy(target), "target": stage, "tags": [tag]}
            rows[service]["stages"][stage] = {"target": key, "tag": tag, "parent": parent}
    plan["group"] = {"candidate-and-inputs": {"targets": list(plan["target"])}}
    return plan, rows

def image(ref):
    obj = json.loads(output("docker", "image", "inspect", ref))[0]
    result = {"id": obj["Id"], "ref": ref, "platform": obj["Os"] + "/" + obj["Architecture"],
              "layers": obj["RootFS"]["Layers"], "repoDigests": obj.get("RepoDigests") or []}
    if result["platform"] != "linux/amd64" or not result["layers"]:
        raise ValueError("Unexpected image architecture or missing layers")
    return result

def extends(base, child):
    return (base["platform"] == child["platform"] and bool(base["layers"])
            and child["layers"][:len(base["layers"])] == base["layers"])

def capture_images(rows, bases, metadata, lookup=image):
    for svc, row in rows.items():
        parents = dict(bases)
        for stage, item in row["stages"].items():
            obj = lookup(item["tag"])
            if metadata[item["target"]].get("containerimage.config.digest") != obj["id"]:
                raise ValueError("Stage digest differs from BuildKit output")
            if not extends(parents[item["parent"]], obj):
                raise ValueError("Stage base layer identity differs")
            item["image"] = parents[stage] = obj
        finals = [lookup(ref) for ref in row["finalTags"]]
        if len({obj["id"] for obj in finals}) != 1:
            raise ValueError("Final aliases are inconsistent")
        row["final"] = final = finals[0]
        if metadata[svc].get("containerimage.config.digest") != final["id"] or not extends(parents[row["finalParent"]], final):
            raise ValueError("Final identity differs from BuildKit or base")
    return rows

def tar_inventory(stream):
    entries = {}
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        root = None
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if not parts or member.name.startswith("/") or ".." in parts:
                raise ValueError("Unexpected payload archive path")
            root = root or parts[0]
            if parts[0] != root:
                raise ValueError("Expected one selected payload")
            key = "/".join(parts[1:]) or "."
            if key in entries:
                raise ValueError("Duplicate payload path")
            if member.isfile():
                data = archive.extractfile(member)
                h = hashlib.sha256()
                for block in iter(lambda: data.read(1024 * 1024), b""): h.update(block)
                entries[key] = ["file", member.mode, h.hexdigest()]
            elif member.isdir(): entries[key] = ["directory", member.mode]
            elif member.issym(): entries[key] = ["symlink", member.mode, member.linkname]
            elif member.islnk(): entries[key] = ["hardlink", member.mode, member.linkname.removeprefix(root+"/")]
            else: raise ValueError("Unexpected payload entry type")
    if not entries:
        raise ValueError("Empty payload")
    return entries

def export_inventory(image_id, location):
    cid = output("docker", "create", "--entrypoint", "/evidence-not-executed", image_id)
    try:
        with subprocess.Popen(["docker", "cp", f"{cid}:{location}", "-"], stdout=subprocess.PIPE) as proc:
            entries = tar_inventory(proc.stdout)
            if proc.wait(): raise RuntimeError("Payload extraction failed")
        return entries
    finally:
        run("docker", "rm", "-v", cid, stdout=subprocess.DEVNULL)

def compare_payload(before, after):
    if any(after.get(key) != value for key, value in before.items() if key != "." or len(before)==1):
        raise ValueError("Final payload differs from the selected build stage")
    if not before.keys() <= after.keys(): raise ValueError("Copied payload incomplete")
    return {"entries": len(before), "additionalFinalEntries": len(after.keys()-before.keys()),
            "sha256": hashlib.sha256(json.dumps(before, sort_keys=True, separators=(",",":")).encode()).hexdigest()}

def extract_report(image_id, location, file):
    cid=output("docker", "create", "--entrypoint", "/evidence-not-executed",image_id)
    try:
        run("docker", "cp", f"{cid}:{location}", str(file))
        if not file.is_file() or not file.stat().st_size: raise ValueError("Empty build input report")
    finally:
        run("docker", "rm", "-v", cid, stdout=subprocess.DEVNULL)

def build(directory, compose, project):
    directory.mkdir(parents=True, exist_ok=False)
    revision = output("git", "rev-parse", "HEAD")
    plan, rows = capture_plan(json.loads(output(*compose, "build", "--print")), Path.cwd(), project)
    dump(directory/"targets.json", plan)
    evidence = {"revision": revision, "tree": output("git","rev-parse","HEAD^{tree}"), "builtAt": now(),
                "docker": output("docker","version","--format","{{.Server.Version}}"),
                "buildx": output("docker","buildx","version"), "services": rows, "bases": {}}
    if os.environ.get("GITHUB_ACTIONS")=="true":
        tools={"java":["java","-version"],"node":["node","--version"],"npm":["npm","--version"],
               "python":["python3","--version"],"maven":["./mvnw","--version"]}
        if not project.endswith("preprod-ci"):
            tools["uv"]=["uv","--version"]
        evidence["ciToolVersions"]={name:run(*command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True).stdout.strip()
                                    for name,command in tools.items()}
        evidence["runnerImage"]={name:os.environ.get(name) for name in ("ImageOS","ImageVersion","RUNNER_OS","RUNNER_ARCH")}
    dump(directory/"build-inputs.json", evidence)
    for ref in sorted({ref for row in rows.values() for ref in row["bases"]}):
        run("docker", "pull", "--platform", "linux/amd64", ref)
        obj = image(ref)
        if not any(value.rsplit("@",1)[-1] == ref.rsplit("@",1)[-1] for value in obj["repoDigests"]):
            raise ValueError("Missing exact registry base digest")
        evidence["bases"][ref] = obj
    dump(directory/"build-inputs.json", evidence)
    run("docker", "buildx", "bake", "--file",str(directory/"targets.json"),"--load",
        "--metadata-file",str(directory/"build-metadata.json"),"candidate-and-inputs")
    capture_images(rows, evidence["bases"], json.loads((directory/"build-metadata.json").read_bytes()))
    for service, row in rows.items():
        stage_name, src, dst = PAYLOADS[service]
        stage = row["stages"][stage_name]["image"]
        row["copiedPayload"] = compare_payload(export_inventory(stage["id"],src),
                                                export_inventory(row["final"]["id"],dst))
        stage_name, path = REPORTS[service]
        name = service + "-resolved-inputs" + Path(path).suffix
        extract_report(row["stages"][stage_name]["image"]["id"],path,directory/name)
        row["resolvedInputs"] = {"name":name, "sha256":digest(directory/name)}
        if service=="postgres":
            extra=directory/"gosu-build-info.txt"
            extract_report(row["stages"][stage_name]["image"]["id"],"/tmp/gosu-build-info",extra)
            row["linkedGoBuildInfoSha256"]=digest(extra)
            row["copiedGosuLicense"]=compare_payload(
                export_inventory(row["stages"][stage_name]["image"]["id"],"/src/LICENSE"),
                export_inventory(row["final"]["id"],"/usr/share/licenses/gosu/LICENSE"))
        dump(directory/"build-inputs.json", evidence)
    print("Build inputs and copied payloads bound to",revision,flush=True)

def finding_counts(data):
    rows=data.get("Results")
    if not isinstance(rows,list) or not any(r.get("Target") and r.get("Class") in ("os-pkgs","lang-pkgs") for r in rows):
        raise ValueError("Missing actual package scan")
    counts=dict.fromkeys(SEVERITIES,0)
    for row in rows:
        for finding in row.get("Vulnerabilities") or []:
            counts[finding["Severity"].upper()]+=1
    return counts

def scan_image(folder, obj, scanner, cache):
    folder.mkdir()
    result={"image":obj,"scanner":scanner,"at":now(),"status":"incomplete"}
    try:
        with TemporaryDirectory(dir=folder) as temp:
            archive=Path(temp)/"image.tar"
            run("docker","image","save","-o",str(archive),obj["id"])
            result["archiveSha256"]=digest(archive)
            cmd=["docker","run","--rm","--network","none","-v",cache+":/root/.cache/trivy",
                 "--mount",f"type=bind,source={Path(temp).resolve()},target=/input,readonly",
                 "--mount",f"type=bind,source={folder.resolve()},target=/reports",scanner["id"]]
            common=["image","--input","/input/image.tar","--offline-scan","--skip-db-update","--skip-java-db-update"]
            run(*cmd,*common,"--scanners","vuln","--list-all-pkgs","--format","json","--output","/reports/vulnerabilities.json")
            result["findings"]=finding_counts(json.loads((folder/"vulnerabilities.json").read_bytes()))
            run(*cmd,*common,"--format","cyclonedx","--output","/reports/sbom.json")
            sbom=json.loads((folder/"sbom.json").read_bytes())
            if not sbom.get("components"):raise ValueError("Empty package inventory")
            result["reportSha256"]=digest(folder/"vulnerabilities.json")
            result["sbomSha256"]=digest(folder/"sbom.json")
            result["status"]="measured"
    except (subprocess.CalledProcessError,OSError,ValueError,KeyError) as error:
        result["errorCategory"]=type(error).__name__
    finally:
        dump(folder/"identity.json",result)
    return result

def maven_inventory(lines):
    coords=set()
    pattern=re.compile(r"^[0-9a-f]{64}  /root/\.m2/repository/(.+)/([^/]+)/([^/]+)/[^/]+\.(jar|pom)$")
    for line in lines:
        match=pattern.fullmatch(line)
        if not match:raise ValueError("Malformed Maven build artifact inventory")
        group,artifact,version,_=match.groups()
        group=group.replace("/",".")
        if not all(re.fullmatch(r"[\w.\-+]+",x) for x in (group,artifact,version)):
            raise ValueError("Unexpected Maven coordinate")
        coords.add((group+":"+artifact,version))
    if not coords:raise ValueError("Empty Maven inventory")
    return sorted(coords)

def osv_query(queries, file):
    rows=[]
    for start in range(0,len(queries),80):
        part=queries[start:start+80]
        req=urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                    data=json.dumps({"queries":part}).encode(),
                                    headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=90) as response: outcomes=json.load(response)["results"]
        if len(outcomes)!=len(part):raise ValueError("Incomplete OSV response")
        rows.extend(outcomes)
        dump(file,{"at":now(),"queries":queries,"responses":rows,"complete":len(rows)==len(queries)})
    if not queries:raise ValueError("No dependency coverage")
    return sum(len(row.get("vulns",[])) for row in rows)

def dependency_queries(ecosystem, pairs):
    result=[]
    for name,version in sorted(set(pairs)):
        if not isinstance(name,str) or not isinstance(version,str) or not name or not version:
            raise ValueError("Incomplete package identity")
        result.append({"package":{"ecosystem":ecosystem,"name":name},"version":version})
    return result

def npm_packages(tree):
    result=[]
    def walk(node):
        for name,child in node.get("dependencies",{}).items():
            if child.get("missing") or child.get("invalid") or not child.get("version"):
                raise ValueError("Incomplete npm installed tree")
            result.append((name,child["version"]))
            walk(child)
    walk(tree)
    return result

def go_packages(value):
    decoder=json.JSONDecoder()
    packages=[]
    while value.strip():
        data,index=decoder.raw_decode(value.lstrip())
        value=value.lstrip()[index:]
        if not data.get("Main"):
            dep=data.get("Replace",data)
            if not dep.get("Version") or not dep.get("Path"):
                raise ValueError("Unbound Go module")
            packages.append((dep["Path"],dep["Version"]))
    return packages

def python_packages(data):
    return [(x["name"],x["version"]) for x in data]

def host_maven_inventory(repo,file):
    rows=[]
    for extension in ("jar","pom"):
        for path in repo.rglob("*."+extension):
            if path.is_symlink() or not path.is_file():raise ValueError("Unexpected resolved Maven artifact")
            rel=path.relative_to(repo).as_posix()
            rows.append(digest(path)+"  /root/.m2/repository/"+rel)
    file.write_text("\n".join(sorted(rows))+"\n",encoding="utf8")
    return maven_inventory(rows)

def resolved_dependencies(directory, reports, preprod):
    queries={}
    queries["maven-build"]=dependency_queries("Maven",maven_inventory(
        (directory/"api-resolved-inputs.sha256").read_text(encoding="utf-8").splitlines()))
    queries["npm-build"]=dependency_queries("npm",npm_packages(
        json.loads((directory/"web-resolved-inputs.json").read_bytes())))
    queries["python-runtime"]=dependency_queries("PyPI",python_packages(
        json.loads((directory/"agent-resolved-inputs.json").read_bytes())))
    queries["go-build"]=dependency_queries("Go",go_packages(
        (directory/"postgres-resolved-inputs.json").read_text(encoding="utf-8")))
    # Only the single-purpose CI runner's dependency repository is in scope;
    # never enumerate a user's global Maven cache in a local acceptance run.
    if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
        queries["maven-ci"]=dependency_queries("Maven",host_maven_inventory(
            Path.home()/".m2"/"repository",reports/"maven-ci-artifacts.sha256"))
        if not preprod:
            py=Path("agent/.venv/bin/python")
            if not py.is_file():raise ValueError("Missing test environment")
            names=output(str(py),"-c",
                         "import importlib.metadata as m,json;print(json.dumps([{'name':x.metadata['Name'],'version':x.version} for x in m.distributions()]))")
            (reports/"python-ci-installed.json").write_text(names+"\n",encoding="utf-8")
            queries["python-ci"]=dependency_queries("PyPI",python_packages(json.loads(names)))
    result={}
    for scope,query in queries.items():
        result[scope]={"coordinates":len(query),"findings":osv_query(query,reports/(scope+"-osv.json"))}
        dump(reports/"resolved-advisories-summary.json",result)
    return sum(item["findings"] for item in result.values())

def scan_source(directory,reports,scanner,cache):
    # The retained source report is vulnerability-only: never upload secret
    # matches or private configuration. Existing secret guard remains separate.
    with TemporaryDirectory(dir=directory) as tmp:
        source=Path(tmp)/"source"; source.mkdir()
        with subprocess.Popen(["git","archive","--format=tar","HEAD"],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode="r|") as archive:
                archive.extractall(source,filter="data")
            if proc.wait():raise RuntimeError("Tracked source archive failed")
        args=["docker","run","--rm","--network","none","-v",cache+":/root/.cache/trivy",
              "--mount",f"type=bind,source={source.resolve()},target=/source,readonly",
              "--mount",f"type=bind,source={reports.resolve()},target=/reports"]
        if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
            args+=["--mount",f"type=bind,source={Path.home()/'.m2/repository'},target=/root/.m2/repository,readonly"]
        run(*args,scanner["id"],"fs","/source","--scanners","vuln","--offline-scan","--skip-db-update","--skip-java-db-update",
            "--list-all-pkgs","--format","json","--output","/reports/source-vulnerabilities.json")
    raw=json.loads((reports/"source-vulnerabilities.json").read_bytes())
    required={"pom.xml","package-lock.json","uv.lock"}
    found={PurePosixPath(r.get("Target","")).name for r in raw.get("Results",[])}
    if not required <= found:raise ValueError("Tracked dependency lock coverage incomplete")
    return sum(finding_counts(raw).values())

def scan(directory, compose, preprod):
    record=json.loads((directory/"build-inputs.json").read_bytes())
    if record["revision"]!=output("git","rev-parse","HEAD"):raise ValueError("Build evidence is stale")
    reports=directory/"stage-reports"; reports.mkdir()
    unique={}
    def add(obj, consumer):
        current=image(obj["id"])
        if current["layers"]!=obj["layers"]:raise ValueError("Image changed since build")
        unique.setdefault(obj["id"],{"object":obj,"consumers":[]})["consumers"].append(consumer)
    for ref,obj in record["bases"].items():add(obj,"base:"+ref)
    for service,row in record["services"].items():
        for name,item in row["stages"].items():add(item["image"],service+":"+name)
        ids=output(*compose,"ps","-q",service).splitlines()
        if not ids or any(output("docker","inspect","--format","{{.Image}}",cid)!=row["final"]["id"] for cid in ids):
            raise ValueError("The running service is not the captured final build")
        add(row["final"],service+":final")
    if preprod:
        ids=output(*compose,"ps","-q","idp").splitlines()
        if len(ids)!=1:raise ValueError("Missing preproduction identity service")
        add(image(output("docker","inspect","--format","{{.Image}}",ids[0])),"preprod:idp")
    run("docker","pull","aquasec/trivy:0.72.0")
    run("docker","pull","anchore/syft:v1.57.2")
    scanner=image("aquasec/trivy:0.72.0")
    add(scanner,"vulnerability-scanner")
    add(image("anchore/syft:v1.57.2"),"SBOM-tool")
    cache=output("docker","volume","create","--label","app.carecontinuo.scan=stage-raw")
    try:
        cmd=["docker","run","--rm","-v",cache+":/root/.cache/trivy",scanner["id"]]
        run(*cmd,"image","--download-db-only")
        run(*cmd,"image","--download-java-db-only")
        dump(reports/"scanner.json",{"image":scanner,"version":output(*cmd,"version")})
        all_results={}
        for index,item in enumerate(unique.values()):
            entry=scan_image(reports/f"image-{index+1:02}",item["object"],scanner,cache)
            entry["consumers"]=item["consumers"]
            all_results[str(index+1)]=entry
            dump(reports/"index.json",all_results)
        dependency_findings=resolved_dependencies(directory,reports,preprod)
        source_findings=scan_source(directory,reports,scanner,cache)
        dump(reports/"source-summary.json",{"revision":record["revision"],"findings":source_findings,
                                           "sha256":digest(reports/"source-vulnerabilities.json")})
        if source_findings or dependency_findings or any(r["status"]!="measured" or sum(r["findings"].values()) for r in all_results.values()):
            raise SystemExit("Known findings or incomplete stage reports require triage")
    finally:
        run("docker","volume","rm",cache)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=["build","scan"])
    parser.add_argument("directory",type=Path)
    parser.add_argument("--project",required=True)
    parser.add_argument("--preprod",action="store_true")
    parser.add_argument("--env-file")
    args=parser.parse_args()
    compose=["docker","compose","--project-directory",".","-p",args.project]
    if args.preprod:
        if not args.env_file:parser.error("preprod requires its synthetic env file")
        compose+=["-f","deploy/compose/preprod.yaml","--env-file",args.env_file]
    directory=args.directory.resolve()
    if args.phase=="build":build(directory,compose,args.project)
    else:scan(directory,compose,args.preprod)

if __name__=="__main__":main()
