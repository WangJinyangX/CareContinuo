"""Scan the tracked source snapshot and the locally built application and database images."""
import argparse
import json
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from control import docker, verify
from build_inputs import archive_identity, digest, dump, save_image


def scan(command, name, directory, cache):
    report = directory / (name + ".json")
    repository = Path.home() / ".m2" / "repository"
    mounts = ["--mount", f"type=bind,source={directory},target=/reports"]
    if command[0] == "fs":
        if not repository.is_dir():
            raise RuntimeError("Run Maven verify before scanning repository dependencies")
        mounts += ["--mount", f"type=bind,source={repository},target=/root/.m2/repository,readonly"]
    docker("run", "--rm", "-v", f"{cache}:/root/.cache/trivy", *mounts,
           "aquasec/trivy:0.72.0", *command, "--offline-scan",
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


def scan_api(archive, directory, cache):
    report_path = directory / "api.cdx.json"
    docker("run", "--rm", "--mount", f"type=bind,source={directory},target=/reports",
           "anchore/syft:v1.57.2", "scan", "docker-archive:/reports/" + archive.name,
           "-o", "cyclonedx-json=/reports/" + report_path.name)
    inventory = json.loads(report_path.read_text(encoding="utf-8"))
    libraries = [item for item in inventory.get("components", []) if item.get("purl", "").startswith("pkg:maven/")]
    if not any(item["name"] == "spring-webmvc" for item in libraries):
        raise RuntimeError("The image inventory must include the packaged Java libraries")
    print(f"Packaged Java components: {len(libraries)}", flush=True)
    findings = scan(["image", "--scanners", "vuln,secret", "--pkg-types", "os",
                     "--input", "/reports/" + archive.name], "api-platform", directory, cache)
    library_findings=scan(["sbom", "--scanners", "vuln", "--pkg-types", "library",
                            "/reports/" + report_path.name], "api-libraries", directory, cache)
    dump(directory/"api-library-proof.json",{"archiveSha256":digest(archive),"archiveIdentity":archive_identity(archive),
         "libraryComponents":len(libraries),"libraryFindings":library_findings,
         "sbomSha256":digest(report_path),"advisoryReportSha256":digest(directory/"api-libraries.json")})
    return findings+library_findings


def scan_inputs(directory, images, output, keep_images, cache):
    source = directory / "source"
    source.mkdir()
    with subprocess.Popen(["git", "archive", "--format=tar", "HEAD"], stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode="r|") as staged:
            staged.extractall(source, filter="data")
        if git.wait():
            raise RuntimeError("Git archive failed")
    findings = scan(["fs", "--scanners", "vuln,secret", "/reports/source"], "repository", directory, cache)
    for service, image in images.items():
        archive = directory / (service + ".tar")
        save_image(archive,image)
        if service == "api":
            findings += scan_api(archive, directory, cache)
        else:
            findings += scan(["image", "--scanners", "vuln,secret", "--input", "/reports/" + archive.name],
                             service, directory, cache)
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
    args = parser.parse_args()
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
            scan_inputs(Path(temporary), images, output, args.stage_release, cache)
        finally:
            docker("volume", "rm", cache)


if __name__ == "__main__":
    main()
