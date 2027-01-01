"""Exact two official records for one independently reviewed Go norm issue.

The provider query index can refresh while the official detail is unchanged.
Only these two public IDs and fixed actual coordinates may use the bounded
same-content proof. Original provider strings and both original rows survive.
"""
import hashlib,json,re,urllib.request
from datetime import datetime
from pathlib import Path
from functools import lru_cache

POLICY_SHA256="3e1b1d474b4bf2b67e40eed127ad7fec8d3f9ffa13105778b90edbdddf957a53"
POLICY=Path(__file__).with_name("reviewed-go-norm-two-official-records-v2.json")
GO_ID="GO-2026-5970"
GHSA_ID="GHSA-jpjm-c3r5-q96r"
IDS=frozenset((GO_ID,GHSA_ID))
VENDOR=("golang.org/x/text","0.37.0")
HEX=re.compile(r"[0-9a-f]{64}")
TIMESTAMP=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(data):return hashlib.sha256(data).hexdigest()

def policy_document():
    raw=POLICY.read_bytes()
    if sha(raw)!=POLICY_SHA256:raise ValueError("Unreviewed precise Go norm records")
    doc=json.loads(raw)
    if (doc["schema"]!="carecontinuo-exact-go-norm-two-official-records-v2" or tuple(doc["vendorCoordinate"])!=VENDOR
            or doc["sameCVE"]!="CVE-2026-56852" or set(doc["officialRecords"])!=IDS
            or doc["actualUnfixedVendorRowsRetainBothOriginalIDs"] is not True
            or doc["officialImportScope"]!="golang.org/x/text/unicode/norm"
            or set(doc["historicalCoordinates"])!={"trivy","syft"}
            or any(len(doc["historicalCoordinates"][t])!=n for t,n in (("trivy",5),("syft",15)))):
        raise ValueError("Unexpected exact Go norm alias scope")
    return doc

def historical_rows(tool,doc=None):
    doc=policy_document() if doc is None else doc
    rows={tuple(x["coordinate"]):x for x in doc["historicalCoordinates"][tool]}
    if len(rows)!=len(doc["historicalCoordinates"][tool]) or VENDOR in rows or any(k[0]!=VENDOR[0] for k in rows) or any(
            v["reviewedRole"]!="HistoricalMetadataOnly" or v["beforeMaterialSHA256"]!=v["isolatedAuditMaterialSHA256"]
            or v["beforeMaterialSHA256"]["zip"] is not None for v in rows.values()):raise ValueError("Unexpected Go norm historical role")
    return rows

def provider_time(value):
    if not isinstance(value,str) or not TIMESTAMP.fullmatch(value):return None
    try:return datetime.fromisoformat(value.replace("Z","+00:00"))
    except ValueError:return None

def fixed_detail_semantics(raw,ident,doc=None):
    doc=policy_document() if doc is None else doc
    if ident not in IDS or not isinstance(raw,bytes) or not 0<len(raw)<=500000:return None
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError("Duplicate official detail key")
            d[k]=v
        return d
    try:
        current=json.loads(raw,object_pairs_hook=pairs)
        wanted=doc["officialRecords"][ident]
        semantic=sha(canonical({k:v for k,v in current.items() if k!="modified"}))
        if (current["id"]!=ident or current.get("withdrawn") or semantic!=wanted["detailCanonicalExceptModifiedSHA256"]
                or not isinstance(current.get("modified"),str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",current["modified"])):return None
        return {"rawSHA256":sha(raw),"detailModified":current["modified"],"semanticSHA256":semantic}
    except (ValueError,KeyError,TypeError,AttributeError):return None

@lru_cache(maxsize=2)
def current_public_detail(ident):
    # Only if this same two-ID public query index has a new timestamp. Never
    # follow redirects, submit credentials, fetch arbitrary IDs or accept a
    # changed whole detail. One bounded request per official ID per process.
    if ident not in IDS:return None
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):raise ValueError("Unexpected official redirect")
    try:
        url="https://api.osv.dev/v1/vulns/"+ident
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(url,timeout=20) as response:
            if response.status!=200 or response.geturl()!=url:return None
            raw=response.read(500001)
        return fixed_detail_semantics(raw,ident)
    except (ValueError,OSError):return None

def provider_proof(records,tool,*,allow_live=False):
    doc=policy_document();prior=historical_rows(tool,doc)
    eligible=set(prior)|{VENDOR};valid={};detail={}
    relevant={k:v for k,v in records.items() if k[:2] in eligible and k[2] in IDS}
    known={i:{provider_time(v) for v in doc["officialRecords"][i]["approvedProviderModified"]} for i in IDS}
    if allow_live and any(provider_time(v) is not None and provider_time(v) not in known[k[2]] for k,v in relevant.items()):
        # A fresh index revision for either member requires BOTH current
        # official details to retain the precise reviewed whole semantics.
        detail={i:current_public_detail(i) for i in sorted(IDS)}
        if any(v is None for v in detail.values()):return {"validated":{},"liveDetailEvidence":{i:v for i,v in detail.items() if v is not None}}
    for k,v in relevant.items():
        if k[:2] not in eligible or k[2] not in IDS:continue
        t=provider_time(v)
        if t is None:continue
        if t not in known[k[2]] and (not allow_live or set(detail)!=IDS):continue
        valid[k]=v
    return {"validated":valid,"liveDetailEvidence":{i:v for i,v in detail.items() if v is not None}}

def exact_pair(records,proof,coordinate):
    return all((key:=(*coordinate,i)) in records and key in proof["validated"] and proof["validated"][key]==records[key] for i in IDS)

def historical_disposition(tool,key,records,proof,actual,reviewed_role,absent):
    if key[2] not in IDS or key[:2] not in absent or reviewed_role!="HistoricalMetadataOnly" or not exact_pair(records,proof,key[:2]):return None
    doc=policy_document();prior=historical_rows(tool,doc).get(key[:2])
    if prior is None:return None
    if actual!={k:prior[k] for k in ("sourceRoles","beforeMaterialSHA256","isolatedAuditMaterialSHA256")}:return None
    return {"reviewedRole":"HistoricalMetadataOnly","method":"exact-two-official-norm-records-implementation-source-absent",
            "supportingOfficialIDs":sorted(IDS),"ownOfficialRecordSHA256":doc["officialRecords"][key[2]]["rawSHA256"],
            "sameCVE":doc["sameCVE"],"normAliasScopeSHA256":POLICY_SHA256}
