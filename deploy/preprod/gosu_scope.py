"""Narrow evidence of the actual copied Gosu ELF; no applicability waiver."""
import hashlib
import json
import re

FILES = ("gosu-compile-locks.sha256", "gosu-compile-binary.sha256", "gosu-compile-env.json",
         "gosu-compiled-packages.txt", "gosu-nm-status.txt", "gosu-nm.txt", "gosu-build-info")
# Go1.27.5 cfg.EnvFile() returns an empty filename when the configured
# GOENV is explicitly "off" (cfg.go L344-347, blob 78cbbb949e7c...).
# MkEnv reports that effective filename, not the raw variable (env.go
# L80/89, blob 3d72c368b088...). The actual Docker RUN independently
# requires GOENV=off before the build/list; never accept a config path.
ENV = {"CGO_ENABLED": "0", "GOAMD64": "v1", "GOARCH": "amd64", "GOOS": "linux",
       "GOTOOLCHAIN": "local", "GOENV": "", "GOWORK": "off", "GOFLAGS": "", "GOVERSION": "go1.27.5",
       "GOPROXY": "off", "GOSUMDB": "off"}
NORM = "vendor/golang.org/x/text/unicode/norm"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def proof(raw, *, source_locks, before, after, builder, final, build_info):
    if set(raw) != set(FILES) or any(not isinstance(v, bytes) or len(v) > 16 * 1024 * 1024 for v in raw.values()):
        raise ValueError("Missing or oversized actual Gosu evidence")
    if set(before) != {"."} or before != after or before["."][0] != "file" or len(before["."]) != 4 or before["."][3] is not True or before["."][1] <= 0:
        raise ValueError("Unbound copied Gosu ELF")
    binary_sha = before["."][2]
    if not re.fullmatch(r"[0-9a-f]{64}", binary_sha):
        raise ValueError("Invalid actual Gosu ELF fingerprint")
    if raw["gosu-compile-binary.sha256"] != (binary_sha + "  /gosu\n").encode():
        raise ValueError("Gosu compilation evidence does not match the actual copied executable")
    expected_locks = "".join(source_locks[k] + "  " + k + "\n" for k in ("go.mod", "go.sum")).encode()
    if raw["gosu-compile-locks.sha256"] != expected_locks:
        raise ValueError("Gosu actual build lock differs")
    def unique_fields(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError("Unexpected duplicate Gosu environment field")
            result[key]=value
        return result
    if json.loads(raw["gosu-compile-env.json"],object_pairs_hook=unique_fields) != ENV:
        raise ValueError("Unexpected actual offline Gosu compile environment")
    lines = raw["gosu-compiled-packages.txt"].decode("ascii").splitlines()
    if (len(lines) < 3 or len(set(lines)) != len(lines) or lines[-1] != "github.com/tianon/gosu" or
            not {"github.com/tianon/gosu", "runtime", "github.com/moby/sys/user"} <= set(lines) or
            any(not re.fullmatch(r"[A-Za-z0-9._~+/-]+", v) for v in lines)):
        raise ValueError("Incomplete or ambiguous actual Gosu package graph")
    if raw["gosu-build-info"] != build_info:
        raise ValueError("Actual same-stage Gosu build-info differs")
    info = build_info.decode("utf-8").splitlines()
    if (not info or info[0] != "/gosu: go1.27.5" or
            not {"path\tgithub.com/tianon/gosu", "mod\tgithub.com/tianon/gosu\tv1.20.0"} <= {
                "\t".join(ln.split("\t")[1:4]) if ln.startswith("\tmod\t") else ln.strip() for ln in info[1:]}):
        raise ValueError("Actual Gosu build info differs from selected Go/product identity")
    expected_build = {"CGO_ENABLED": "0", "GOARCH": "amd64", "GOOS": "linux", "GOAMD64": "v1", "-trimpath": "true", "-buildmode": "exe", "-compiler": "gc",
                      "vcs": "git", "vcs.revision": "1.20", "vcs.modified": "false"}
    actual_build = {}
    for ln in info:
        if ln.startswith("\tbuild\t"):
            k,sep,v = ln.strip().removeprefix("build\t").partition("=")
            if not sep or k in actual_build:
                raise ValueError("Malformed actual Go build setting")
            actual_build[k] = v
    if any(actual_build.get(k) != v for k,v in expected_build.items()):
        raise ValueError("Actual Gosu build flags differ from recorded compilation")
    status = raw["gosu-nm-status.txt"].decode("ascii")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})\n", status) or int(status) > 255:
        raise ValueError("Unexpected Go nm status")
    norm_packages = [v for v in lines if v == NORM or v.startswith(NORM + "/")]
    # nm -size may fail for a stripped binary. Never infer absence from failed
    # or empty/structurally ambiguous output. Unrecognised rows are a gap.
    names = []
    undefined_names = []
    verified_nm = int(status) == 0
    if verified_nm:
        for line in raw["gosu-nm.txt"].decode("utf-8", errors="strict").splitlines():
            # Go 1.27.5 cmd/nm/nm.go L150-158 prints an empty %8s
            # address for U, then one space and %10d size. Only its exact
            # zero-size undefined shape is a non-definition; anything else
            # must not prove absence. Never ignore an undefined norm reference.
            undefined = re.fullmatch(r" {18}0 U (\S(?:.*\S)?)", line)
            if undefined:
                undefined_names.append(undefined[1])
                continue
            m = re.fullmatch(r"\s*([0-9a-fA-F]+)\s+([0-9]+)\s+([A-Za-z?])\s+(\S(?:.*\S)?)\s*", line)
            if not m or m[3].upper() == "U":
                verified_nm = False
                break
            if int(m[2]) > 0:
                names.append(m[4])
        verified_nm = verified_nm and "main.main" in names and "runtime.main" in names
    def norm_name(n):
        return NORM + "." in n or NORM + "/" in n or n == NORM
    norm_symbols = [n for n in names if norm_name(n)] if verified_nm else []
    undefined_norm = [n for n in undefined_names if norm_name(n)] if verified_nm else []
    observed = bool(norm_packages or norm_symbols)
    state = ("actual-norm-observed" if observed else
             "unknown-norm-undefined-symbol" if undefined_norm else
             "not-observed-in-complete-graph-and-nm" if verified_nm else
             "unknown-nm-unavailable-or-ambiguous")
    return {"schema": 1, "goToolchain": ENV["GOVERSION"], "builderConfigDigest": builder["configDigest"],
            "builderOrderedDiffIDs": builder["layers"], "finalConfigDigest": final["configDigest"],
            "finalOrderedDiffIDs": final["layers"], "actualCopiedBinarySHA256": binary_sha,
            "sourceLockSHA256": source_locks, "buildInfoSHA256": sha(build_info),
            "captureSHA256": {k: sha(v) for k,v in raw.items()}, "actualCompileGraphPackages": len(lines),
            "actualNormPackageRows": len(norm_packages), "nmExit": int(status),
            "nmDefinedNonzeroSymbols": len(names) if verified_nm else None,
            "nmExactNormSymbols": len(norm_symbols) if verified_nm else None,
            "nmUndefinedSymbols": len(undefined_names) if verified_nm else None,
            "nmUndefinedNormSymbols": len(undefined_norm) if verified_nm else None, "state": state,
            "actualVulnerabilityDisposition": "not-assessed; independent formal-runtime scope review required",
            "scopeCompleteForCollection": verified_nm,
            "rawSymbolAndGraphBytes": "not exported; fixed digest/count only"}


def safe_projection(receipt):
    """Only the existing Gosu collector's bounded fixed state/counts."""
    states = {"actual-norm-observed", "unknown-norm-undefined-symbol",
              "not-observed-in-complete-graph-and-nm", "unknown-nm-unavailable-or-ambiguous"}
    fields = {"nmExit": 255, "actualCompileGraphPackages": 16 * 1024 * 1024,
              "actualNormPackageRows": 16 * 1024 * 1024, "nmDefinedNonzeroSymbols": 16 * 1024 * 1024,
              "nmExactNormSymbols": 16 * 1024 * 1024, "nmUndefinedSymbols": 16 * 1024 * 1024,
              "nmUndefinedNormSymbols": 16 * 1024 * 1024}
    if type(receipt) is not dict or type(receipt.get("state")) is not str or receipt["state"] not in states:
        return {"state": "unavailable", **dict.fromkeys(fields)}
    def safe_number(key, maximum):
        v = receipt.get(key)
        return v if type(v) is int and 0 <= v <= maximum else None
    return {"state": receipt["state"], **{k: safe_number(k, m) for k, m in fields.items()}}
