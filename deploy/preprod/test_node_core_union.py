import copy
import json
import unittest
import node_tool as n


def doc(patched="^24.2.0"):
    return {"vulnerable":"24.x","patched":patched,"cve":[]}


def synthetic():
    old={"1":doc(),"2":doc(),"3":doc()};current={"2":doc("^24.3.0"),"3":doc(),"4":doc()}
    oldraw,currentraw=n.canonical(old),n.canonical(current)
    union=n.core_union(old,current)
    floor={"version":"v24.24.0","date":"2026-12-07","security":True,"lts":"Krypton"}
    review={"version":n.VERSION,"complete":True,"affected":[],"invalidRecords":[],"records":union["distinctRevisionRows"],
            "coreFeed":n.CORE_FEED_URL,"releaseIndex":n.RELEASE_INDEX_URL,"coreFeedSha256":n.raw_digest(currentraw),
            "historicalCoreFeed":{"url":n.HISTORICAL_CORE_FEED_URL,"sha256":n.raw_digest(oldraw),"bytes":len(oldraw),"gitBlobSHA1":n.git_blob_identity(oldraw)},
            "currentCoreFeed":{"sha256":n.raw_digest(currentraw),"bytes":len(currentraw),"gitBlobSHA1":n.git_blob_identity(currentraw)},
            "priorCoreReview":{"records":len(old),"coreFeedSha256":n.raw_digest(oldraw),"version":n.VERSION,"complete":True,"affected":[],"invalidRecords":[]},"expectedUnion":union,
            "officialRangeReview":{"unresolvedRecords":0,"invalidRecords":0,"officialPatchedRecords":2,"officialVersionExcludedRecords":3,
            "actualPublishedFixFloorCounts":{"v24.24.0":2},"publishedFixFloorMetadata":{"v24.24.0":floor}}}
    return old,current,oldraw,currentraw,review,floor


class NodeCoreUnionTests(unittest.TestCase):
    def test_old_only_and_changed_revisions_retained(self):
        old,current,ob,cb,review,_=synthetic()
        actual=n.verify_core_feeds(review,ob,cb)
        self.assertEqual((3,3,4,5,1,1,1,1),tuple(actual[k] for k in ("historicalRecords","currentRecords","distinctAdvisoryKeys","distinctRevisionRows","unchangedRecordCount","historicalOnlyKeyCount","currentOnlyKeyCount","changedKeyCount")))
        self.assertNotEqual(n.core_union(current,current)["rosterSHA256"],actual["rosterSHA256"])

    def test_old_or_current_wire_mutation_missing_or_union_mismatch_rejected(self):
        _,_,ob,cb,r,_=synthetic()
        for a,b in ((ob+b" ",cb),(ob,cb+b" "),(b"{}",cb),(ob,b"{}")):
            with self.subTest(a=len(a),b=len(b)),self.assertRaises(ValueError):n.verify_core_feeds(r,a,b)
        changed=copy.deepcopy(r);changed["expectedUnion"]["distinctRevisionRows"]-=1
        with self.assertRaises(ValueError):n.verify_core_feeds(changed,ob,cb)
        changed=copy.deepcopy(r);changed["officialRangeReview"]["unresolvedRecords"]=1
        with self.assertRaises(ValueError):n.verify_core_feeds(changed,ob,cb)

    def test_duplicate_or_unknown_record_rejected(self):
        for blob in (b'{"1":{},"1":{}}',b'{"1":{"patched":"x","patched":"y"}}'):
            with self.assertRaises(ValueError):n.strict_public_json(blob)
        for records in ({}, {"x":doc()}, {"1":{"vulnerable":"24.x"}}, {"1":{"vulnerable":"24.x","patched":"^24.2.0","cve":"bad"}}):
            with self.assertRaises(ValueError):n.core_union(records,{"1":doc()})

    def test_published_fixed_release_and_latest_security_remain_required(self):
        _,_,_,_,r,floor=synthetic()
        self.assertEqual(n.verify_release_support([floor],r)[1],"v24.24.0")
        for rows in ([],[dict(floor,security=False)],[dict(floor,date="2026-12-08")],[dict(floor,version="v24.25.0"),floor],[floor,floor]):
            with self.subTest(rows=len(rows)),self.assertRaises(ValueError):n.verify_release_support(rows,r)


if __name__=="__main__":unittest.main()
