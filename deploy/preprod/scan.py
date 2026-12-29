"""Scan the tracked source snapshot and the locally built application and database images."""
import argparse
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from control import docker, verify
from build_inputs import archive_identity, digest, dump, save_image, image


def scan(command, name, directory, cache, trivy_image):
    report = directory / (name + ".json")
    repository = Path.home() / ".m2" / "repository"
    if os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="WangJinyangX/CareContinuo":
        repository=(Path(os.environ["RUNNER_TEMP"])/"care-maven-tool/repository").resolve()
        if Path(os.environ.get("CARE_MAVEN_REPOSITORY", "")).resolve()!=repository:
            raise ValueError("Actual controlled Maven repository scan mapping differs")
    mounts = ["--mount", f"type=bind,source={directory},target=/reports"]
    if command[0] == "fs":
        if not repository.is_dir():
            raise RuntimeError("Run Maven verify before scanning repository dependencies")
        mounts += ["--mount", f"type=bind,source={repository},target=/root/.m2/repository,readonly"]
    docker("run", "--rm", "--user", "0:0", "-e", "TRIVY_CACHE_DIR=/root/.cache/trivy", "-v", f"{cache}:/root/.cache/trivy", *mounts,
           trivy_image, *command, "--offline-scan",
           "--format", "json", "--output", "/reports/" + report.name)
    data = json.loads(report.read_text(encoding="utf-8"))
    counts = {"unknown": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    match_count = 0
    results = data["Results"]
    if not any(result.get("Target") and result.get("Class") in {"os-pkgs", "lang-pkgs"} for result in results):
        raise RuntimeError(f"{name}: no package analysis in the scan report")
    if name == "repository":
        targets = {Path(result["Target"]).name for result in results}
        missing = {"pom.xml", "package-lock.json", "uv.lock"} - targets
        if missing:
            raise RuntimeError(f"Missing dependency reports: {sorted(missing)}")
    for result in results:
        for vulnerability in result.get("Vulnerabilities") or []:
            counts[vulnerability["Severity"].lower()] += 1
        match_count += len(result.get("Secrets") or [])
    print(name, counts, "secret findings:", match_count, flush=True)
    return sum(counts.values()) + match_count


def scan_api(archive, directory, cache, syft_image, syft_proof, trivy_image, trivy_proof):
    report_path = directory / "api.cdx.json"
    docker("run", "--rm", "--mount", f"type=bind,source={directory},target=/reports",
           syft_image, "scan", "docker-archive:/reports/" + archive.name,
           "-o", "cyclonedx-json=/reports/" + report_path.name)
    inventory = json.loads(report_path.read_text(encoding="utf-8"))
    libraries = [item for item in inventory.get("components", []) if item.get("purl", "").startswith("pkg:maven/")]
    if not any(item["name"] == "spring-webmvc" for item in libraries):
        raise RuntimeError("The image inventory must include the packaged Java libraries")
    print(f"Packaged Java components: {len(libraries)}", flush=True)
    findings = scan(["image", "--scanners", "vuln,secret", "--pkg-types", "os",
                     "--input", "/reports/" + archive.name], "api-platform", directory, cache, trivy_image)
    library_findings=scan(["sbom", "--scanners", "vuln", "--pkg-types", "library",
                            "/reports/" + report_path.name], "api-libraries", directory, cache, trivy_image)
    dump(directory/"api-library-proof.json",{"archiveSha256":digest(archive),"archiveIdentity":archive_identity(archive),
         "libraryComponents":len(libraries),"libraryFindings":library_findings,"syftTool":syft_proof,"trivyTool":trivy_proof,
         "sbomSha256":digest(report_path),"advisoryReportSha256":digest(directory/"api-libraries.json")})
    return findings+library_findings


def scan_inputs(directory, images, output, keep_images, cache, syft_image, syft_proof, trivy_image, trivy_proof):
    source = directory / "source"
    source.mkdir()
    with subprocess.Popen(["git", "archive", "--format=tar", "HEAD"], stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode="r|") as staged:
            staged.extractall(source, filter="data")
        if git.wait():
            raise RuntimeError("Git archive failed")
    findings = scan(["fs", "--scanners", "vuln,secret", "/reports/source"], "repository", directory, cache, trivy_image)
    for service, image in images.items():
        archive = directory / (service + ".tar")
        save_image(archive,image)
        if service == "api":
            findings += scan_api(archive, directory, cache, syft_image, syft_proof, trivy_image, trivy_proof)
        else:
            findings += scan(["image", "--scanners", "vuln,secret", "--input", "/reports/" + archive.name],
                             service, directory, cache, trivy_image)
    for report in directory.glob("*.json"):
        report.replace(output / report.name)
    if findings:
        raise SystemExit(f"{findings} findings require triage")
    if keep_images:
        for archive in directory.glob("*.tar"):
            archive.rename(output / archive.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--project", default="carecontinuo-preprod")
    parser.add_argument("--env-file", type=Path, default=Path(".local/preprod/compose.env"))
    parser.add_argument("--stage-release", action="store_true", help="Scan and keep tagged CI candidates for publishing")
    parser.add_argument("--syft-image",help="The exact same-Bake project-owned Syft maintenance tool")
    parser.add_argument("--stage-evidence",required=True,type=Path,help="The actual stage build evidence directory from build_inputs.py")
    args = parser.parse_args()
    syft_image=args.syft_image or args.project+"-syft:local"
    if not re.fullmatch(r"carecontinuo-[a-z0-9-]+-syft:local",syft_image):parser.error("Require the scoped same-Bake Syft tool")
    inputs=json.loads((args.stage_evidence/"build-inputs.json").read_bytes());row=inputs["tools"]["syft"]
    obj=image(syft_image);expected=row["final"]
    if (inputs["revision"]!=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip() or obj["platformId"]!=expected["platformId"] or obj["layers"]!=expected["layers"] or syft_image!=expected["ref"]):
        raise ValueError("Independent Syft Java scanner is not the captured same-Bake tool")
    syft_proof={"configDigest":expected["configDigest"],"layers":expected["layers"],"binarySha256":row["binarySha256"]}
    trivy_row=inputs["tools"]["trivy"];trivy_expected=trivy_row["final"];trivy_image=trivy_expected["ref"]
    if not re.fullmatch(r"carecontinuo-[a-z0-9-]+-trivy:local",trivy_image) or trivy_image!=syft_image.removesuffix("-syft:local")+"-trivy:local":
        raise ValueError("Require the matching scoped same-Bake Trivy tool")
    trivy_actual=image(trivy_image)
    if trivy_actual["platformId"]!=trivy_expected["platformId"] or trivy_actual["layers"]!=trivy_expected["layers"]:
        raise ValueError("Original release scanner is not the captured same-Bake Trivy tool")
    trivy_proof={"configDigest":trivy_expected["configDigest"],"layers":trivy_expected["layers"],"binarySha256":trivy_row["binarySha256"],
                 "scope":"local-maintenance-build-not-upstream-binary"}
    output = args.directory.resolve()
    output.mkdir(parents=True, exist_ok=True)
    services = ("api", "web", "agent", "postgres")
    if args.stage_release:
        images = {service: f"carecontinuo-preprod-{service}:local" for service in services}
        if any((output / f"{service}.tar").exists() for service in services):
            parser.error("Choose an empty staging directory")
    else:
        compose, _ = verify(args.env_file, args.project)
        images = {}
        config = json.loads(docker(*compose, "config", "--format", "json", capture_output=True, text=True).stdout)
        for service in (*services, "worker"):
            ids = docker(*compose, "ps", "-q", service, capture_output=True, text=True).stdout.split()
            if len(ids) != config["services"][service].get("scale", 1):
                raise RuntimeError(f"Incomplete {service} deployment")
            states = json.loads(docker("inspect", *ids, capture_output=True, text=True).stdout)
            if not all(state["State"]["Running"] for state in states) or len({s["Image"] for s in states}) != 1:
                raise RuntimeError(f"Inconsistent {service} replicas")
            images[service] = states[0]["Image"]
        if images.pop("worker") != images["api"]:
            raise RuntimeError("The worker and API must use the same image")
    with TemporaryDirectory(dir=output) as temporary:
        cache = docker("volume", "create", "--label", "app.carecontinuo.scan=trivy",
                       capture_output=True, text=True).stdout.strip()
        try:
            scan_inputs(Path(temporary), images, output, args.stage_release, cache, syft_image, syft_proof, trivy_image, trivy_proof)
        finally:
            docker("volume", "rm", cache)


if __name__ == "__main__":
    main()
