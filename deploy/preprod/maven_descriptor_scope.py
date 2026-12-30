"""Exact old Maven descriptor findings; never an arbitrary shading waiver."""
from collections import Counter
import hashlib,json,re
from pathlib import Path
from reviewed_tool_scope import original_records

POLICY_SHA256="1a139e31c4cc55ac659e3b69c8b607e43681825c0c1f058a5a04c9239badaef6"
POLICY=Path(__file__).with_name("reviewed-maven-descriptor-code-scope-v1.json")
HEX=re.compile(r"[0-9a-f]{64}")
IMPLEMENTATION_ROLES={"plexus-utils-implementation","beanutils-deserialization-implementation","commons-io-stream-reader-implementation","snappy-decoder-implementation","commons-io-path-implementation","commons-lang-recursion-implementation","beanutils-implementation","maven-shared-utils-implementation","beanutils-access-implementation"}
XML_MARKER={"archiveSHA256":"c1a510a87a62bd2d74ac1472dd31c3f9e9b0b8b8568f37d77c0f135415bebd05","bytes":94331,"metadataVersions":[],"namespaceClassCount":25,"namespaceIdentitySHA256":"92ec80fc7cc18c71c6ec6e4e142454ab286c31c7a501e43bdc2268cd068fea28","role":"repository","separateVerifiedOrigin":["org.codehaus.plexus:plexus-xml","3.0.1"]}


def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()


def sha(data):return hashlib.sha256(data).hexdigest()


def policy_document():
    raw=POLICY.read_bytes()
    if sha(raw)!=POLICY_SHA256:raise ValueError("Changed reviewed Maven descriptor scope")
    d=json.loads(raw)
    if (d.get("schema")!="carecontinuo-exact-maven-descriptor-code-scope-v1" or len(d["officialAdvisories"])!=9 or
            set(d["scopes"])!={"verify:build","verify:host","preproduction:build","preproduction:host"} or sum(len(x["originalRows"]) for x in d["scopes"].values())!=19
            or d.get("physicalMaterialDigestConventionActualObservationSHA256")!="405e58cd8241dc33c3540f367e3944c8ebd214fb374844826644928c38df23f9"
            or any(not HEX.fullmatch(x["physicalMaterialSHA256"]) or not HEX.fullmatch(x["physicalMaterialCanonicalMapSHA256"]) for x in d["scopes"].values())):
        raise ValueError("Incomplete reviewed Maven descriptor scope")
    return d


def current_markers(archive,target):
    counts=Counter();markers=[]
    def visit(row,role):
        if row.get("status","inspected")!="inspected":raise ValueError("Uninspected archive cannot establish Maven descriptor applicability")
        x=row["inspection"];versions=sorted({v["version"] for v in x["metadata"] if v.get("publicTarget")==target})
        counts.update(versions)
        mark=x["publicNamespaceMarkers"][target]
        if mark["count"]:
            item={"archiveSHA256":row["sha256"],"bytes":row["bytes"],"metadataVersions":versions,"namespaceClassCount":mark["count"],"namespaceIdentitySHA256":mark["identitySHA256"],"role":role}
            if target=="org.codehaus.plexus:plexus-utils" and item=={k:v for k,v in XML_MARKER.items() if k!="separateVerifiedOrigin"}:
                item["separateVerifiedOrigin"]=XML_MARKER["separateVerifiedOrigin"]
            markers.append(item)
        for child in x["nested"]:visit(child,"nested")
    for role,key in (("repository","repositoryArchives"),("launcher","launcherArchives")):
        for row in archive[key].values():visit(row,role)
    if archive["application"] is not None:visit(archive["application"],"application")
    return {"metadataVersionCounts":dict(counts),"markerRows":sorted(markers,key=lambda x:json.dumps(x,sort_keys=True))}


def exact_pom_only(physical, coordinate,version,realm_jars):
    group,artifact=coordinate.split(":",1);prefix=group.replace(".","/")+"/"+artifact+"/"+version+"/"
    pom=prefix+artifact+"-"+version+".pom"
    return (pom in physical and bool(HEX.fullmatch(physical[pom])) and
            not any(k.startswith(prefix) and k.endswith(".jar") for k in physical) and
            not any(k.startswith(prefix) for k in realm_jars))


def disposition(scope, preprod, original, archive, physical, realms, realm_receipt, *, policy=None, material_wire_sha=None):
    """All original complete Maven wire positives remain; only exact POM roles matched."""
    if scope not in ("maven-build","maven-ci"):raise ValueError("Unknown Maven descriptor scope")
    policy=policy_document() if policy is None else policy
    frozen=policy["scopes"][("preproduction" if preprod else "verify")+":"+("build" if scope=="maven-build" else "host")]
    records=original_records(original,ecosystem="Maven");queried={(q["package"]["name"],q["version"]) for q in original["queries"]}
    expected={(r["coordinate"],r["oldVersion"],r["id"]):r for r in frozen["originalRows"]}
    mode="package" if scope=="maven-build" else "resolve" if preprod else "verify"
    app=archive.get("application");app_identity={"bytes":app["bytes"],"sha256":app["sha256"]} if app is not None else None
    realm_jars=realm_receipt.get("actualPluginRealmJars",{})
    material_digest=sha(canonical(physical))
    if material_wire_sha is not None and (not isinstance(material_wire_sha,str) or not HEX.fullmatch(material_wire_sha)):
        raise ValueError("Malformed fixed Maven fingerprint identity")
    identity_checks={
        "completeArchiveCoverage":archive.get("physicalArchiveCoverageComplete") is True,
        "executionMode":archive.get("binding",{}).get("mode")==mode,
        "archiveCounts":archive.get("counts")==frozen["archiveScopeCounts"],
        "embeddedOrigins":archive.get("verifiedEmbeddedPublicOrigins")==frozen["verifiedEmbeddedPublicOrigins"],
        "applicationIdentity":app_identity==frozen["application"],
        "physicalMaterialCount":len(physical)==frozen["physicalMaterialCount"],
        # Original reviews recorded the complete fingerprint wire (not its
        # relative canonical map). Actual 528259 independently measures both
        # for all four scopes; require BOTH, never an either-or match.
        "physicalMaterialDigest":material_wire_sha==frozen["physicalMaterialSHA256"] and material_digest==frozen["physicalMaterialCanonicalMapSHA256"],
        "realmJarCount":len(realm_jars)==frozen["realmJarCount"]==realms.get("physicalRealmJars"),
        "realmJarIdentity":all(physical.get(k)==v for k,v in realm_jars.items()),
    }
    identity=all(identity_checks.values())
    marker_cache={};resolved=[];unresolved=[]
    for key,modified in sorted(records.items()):
        n,v,ident=key;common={"coordinate":[n,v],"id":ident,"modified":modified};r=expected.get(key);reason="unreviewed original Maven finding"
        if not identity:reason="actual complete archive, application, physical material or realm identity differs"
        elif r:
            o=policy["officialAdvisories"].get(ident,{})
            matching=[a for a in o.get("affected",[]) if a.get("package",{}).get("ecosystem")=="Maven" and a["package"].get("name")==n]
            official_source=(o.get("sourceRecordKind")=="official-osv-record" and isinstance(o.get("summarySHA256"),str) and HEX.fullmatch(o["summarySHA256"])) or (ident=="GHSA-6fmv-xxpf-w3cw" and o.get("sourceRecordKind")=="previously-independently-reviewed-exact-plexus-official-record" and o.get("rawSHA256")=="cb9f838f7f0d1ec2e24c269d16a6c58d842de495fbceeb8b4abe51e861ce7fe7")
            if (modified!=r["modified"] or not HEX.fullmatch(o.get("rawSHA256","")) or not official_source or o.get("implementationRole") not in IMPLEMENTATION_ROLES or
                    not matching or matching!=r.get("officialExactAffectedRows")):
                reason="official fixed runtime implementation scope or original provider revision differs"
            elif not exact_pom_only(physical,n,v,realm_jars):reason="original descriptor not exact POM-only or old implementation in actual realm"
            elif any(name in r["alternateAbsentFromPriorQueries"] for name,_ in queried):reason="additional officially affected artifact now in actual scope"
            else:
                if n not in marker_cache:marker_cache[n]=current_markers(archive,n)
                observed=marker_cache[n];wanted=frozen["markers"][n]
                required={(n,version) for version in r["markerVersions"]}|{tuple(c) for c in r["additionalRequiredCoordinates"]}
                required|={tuple(m["separateVerifiedOrigin"]) for m in observed["markerRows"] if "separateVerifiedOrigin" in m}
                if (observed!=wanted or v in observed["metadataVersionCounts"] or
                        any(not m["metadataVersions"] and "separateVerifiedOrigin" not in m for m in observed["markerRows"])):
                    reason="current exact archive markers, old embedded metadata or known origin differs"
                elif (any("separateVerifiedOrigin" in m for m in observed["markerRows"]) and
                      physical.get("org/codehaus/plexus/plexus-xml/3.0.1/plexus-xml-3.0.1.jar")!=XML_MARKER["archiveSHA256"]):
                    reason="exact separately verified Plexus XML origin not in current physical repository"
                elif not required<=queried or any((k[0],k[1]) in required for k in records):
                    reason="required current marker or independently proven origin not queried without current positive"
                else:
                    resolved.append({**common,"method":"exact-old-POM-descriptor-not-runtime-implementation","officialRawSHA256":o["rawSHA256"],
                                     "implementationRole":o["implementationRole"],"physicalMaterialSHA256":frozen["physicalMaterialSHA256"],"physicalMaterialCanonicalMapSHA256":frozen["physicalMaterialCanonicalMapSHA256"],"policySHA256":POLICY_SHA256});continue
        unresolved.append({**common,"reason":reason})
    return {"scope":"Exact old Maven POM-only records; no arbitrary class relocation or blanket Java clearance.","rawOriginalFindings":len(records),"matchedReviewedNotApplicable":len(resolved),"unresolvedFindings":len(unresolved),"actualScopeIdentityMatches":identity,"actualScopeIdentityChecks":identity_checks,
            "actualPhysicalMaterialDigestComparison":{"expectedReviewedSHA256":frozen["physicalMaterialSHA256"],
                "expectedCanonicalMapSHA256":frozen["physicalMaterialCanonicalMapSHA256"],"currentCanonicalMapSHA256":material_digest,"currentFingerprintWireSHA256":material_wire_sha},
            "matchedOriginalRows":resolved,"unresolvedOriginalRows":unresolved,"policySHA256":POLICY_SHA256}

# Only fixed booleans, numeric reason buckets and four validated whole-list
# digest strings; never export material paths, rows or arbitrary messages.
IDENTITY_CHECKS = frozenset(("completeArchiveCoverage","executionMode","archiveCounts","embeddedOrigins","applicationIdentity",
                             "physicalMaterialCount","physicalMaterialDigest","realmJarCount","realmJarIdentity"))
REASON_KEYS = {
    "unreviewed original Maven finding":"unreviewedOriginal",
    "actual complete archive, application, physical material or realm identity differs":"scopeIdentityMismatch",
    "official fixed runtime implementation scope or original provider revision differs":"officialScopeOrRevisionMismatch",
    "original descriptor not exact POM-only or old implementation in actual realm":"descriptorRoleMismatch",
    "additional officially affected artifact now in actual scope":"alternateActualCoordinate",
    "current exact archive markers, old embedded metadata or known origin differs":"markerOrOriginMismatch",
    "exact separately verified Plexus XML origin not in current physical repository":"plexusOriginMismatch",
    "required current marker or independently proven origin not queried without current positive":"requiredCoordinateOrPositive",
}


def safe_projection(summary):
    """Maven-specific missing evidence stays unavailable, not numeric zero."""
    result={}
    for scope in ("maven-build","maven-ci"):
        item=summary.get(scope,{});d=item.get("reviewedDescriptorScopeDisposition") if type(item) is dict else None
        if type(d) is not dict:
            result[scope]={"available":False};continue
        checks=d.get("actualScopeIdentityChecks")
        rows=d.get("unresolvedOriginalRows")
        comparison=d.get("actualPhysicalMaterialDigestComparison")
        names={"expectedReviewedSHA256","expectedCanonicalMapSHA256","currentCanonicalMapSHA256","currentFingerprintWireSHA256"}
        if (type(comparison) is not dict or set(comparison)!=names or
                any(not isinstance(comparison[k],str) or not HEX.fullmatch(comparison[k]) for k in names-{"currentFingerprintWireSHA256"}) or
                (comparison["currentFingerprintWireSHA256"] is not None and
                 (not isinstance(comparison["currentFingerprintWireSHA256"],str) or not HEX.fullmatch(comparison["currentFingerprintWireSHA256"])))):
            result[scope]={"available":False};continue
        numbers=[d.get(k) for k in ("rawOriginalFindings","matchedReviewedNotApplicable","unresolvedFindings")]
        if (type(checks) is not dict or set(checks)!=IDENTITY_CHECKS or any(type(v) is not bool for v in checks.values()) or
                type(d.get("actualScopeIdentityMatches")) is not bool or d["actualScopeIdentityMatches"]!=all(checks.values()) or
                checks["physicalMaterialDigest"]!=(comparison["expectedReviewedSHA256"]==comparison["currentFingerprintWireSHA256"] and comparison["expectedCanonicalMapSHA256"]==comparison["currentCanonicalMapSHA256"]) or
                any(type(v) is not int or v<0 or v>=2**31 for v in numbers) or numbers[0]!=numbers[1]+numbers[2] or
                type(rows) is not list or len(rows)!=numbers[2] or any(type(r) is not dict for r in rows)):
            result[scope]={"available":False};continue
        counters=dict.fromkeys(REASON_KEYS.values(),0);unknown=0
        for r in rows:
            reason=r.get("reason")
            key=REASON_KEYS.get(reason) if type(reason) is str else None
            if key is None:unknown+=1
            else:counters[key]+=1
        result[scope]={"available":True,"raw":numbers[0],"matched":numbers[1],"unresolved":numbers[2],
                       "identityChecks":{k:checks[k] for k in sorted(IDENTITY_CHECKS)},
                       "reasonCounts":counters,"unknownReasonCount":unknown,"physicalMaterialDigestComparison":comparison}
    return result
