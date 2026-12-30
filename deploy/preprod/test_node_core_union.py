import copy
import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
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
            "currentCoreFeed":{"commit":n.REVIEWED_CURRENT_CORE_COMMIT,"sha256":n.raw_digest(currentraw),"bytes":len(currentraw),"gitBlobSHA1":n.git_blob_identity(currentraw)},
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
        changed=copy.deepcopy(r);changed["currentCoreFeed"]["commit"]="0"*40
        with self.assertRaises(ValueError):n.verify_core_feeds(changed,ob,cb)

    def test_live_known_revisions_roll_back_or_reorder_without_losing_reviewed_union(self):
        old,current,ob,cb,r,_=synthetic()
        union=n.verify_core_feeds(r,ob,cb)
        for live in (ob,cb,json.dumps({"4":current["4"],"2":old["2"]},indent=2).encode(),b" "+ob+b"\n"):
            with self.subTest(live=live[:10]):
                actual=n.verify_live_core_feed(ob,cb,live)
                self.assertTrue(actual["knownRevisionSubset"]);self.assertEqual(actual["unreviewedRevisionCount"],0)
                self.assertEqual(actual["rawSHA256"],n.raw_digest(live))
                self.assertEqual(n.verify_core_feeds(r,ob,cb),union)
        self.assertEqual(union["distinctRevisionRows"],5)

    def test_live_new_key_changed_revision_or_incomplete_metadata_rejected(self):
        old,current,ob,cb,_,_=synthetic()
        for live in (n.canonical({"999":doc()}),n.canonical({"2":doc("^24.25.0")}),
                     n.canonical({"2":{**current["2"],"description":"unreviewed change"}}),
                     b"{}",b'{"1":{},"1":{}}',n.canonical({"1":{"vulnerable":"24.x"}}),b"[]",b" "*(2*1024*1024+1)):
            with self.subTest(length=len(live)),self.assertRaises(ValueError):n.verify_live_core_feed(ob,cb,live)

    def test_fetch_pins_both_reviewed_commits_and_keeps_live_as_separate_input(self):
        expected={n.REVIEWED_CURRENT_CORE_URL:b"current fixed",n.HISTORICAL_CORE_FEED_URL:b"historical fixed",
                  n.CORE_FEED_URL:b"rolling live",n.RELEASE_INDEX_URL:b"release index"}
        class Answer(io.BytesIO):
            status=200
            def __init__(self,url):super().__init__(expected[url]);self.url=url
            def geturl(self):return self.url
        class Opener:
            def __init__(self):self.calls=[]
            def open(self,url,timeout):self.calls.append(url);return Answer(url)
        with TemporaryDirectory() as tmp:
            d=Path(tmp);o=Opener();
            with patch.object(n,"verify_support",return_value={"synthetic":True}) as check:
                self.assertEqual(n.fetch_support(d,o),{"synthetic":True});check.assert_called_once_with(d)
            self.assertEqual(o.calls,[n.REVIEWED_CURRENT_CORE_URL,n.HISTORICAL_CORE_FEED_URL,n.CORE_FEED_URL,n.RELEASE_INDEX_URL])
            for filename,url in (("core-feed.json",n.REVIEWED_CURRENT_CORE_URL),("historical-core-feed.json",n.HISTORICAL_CORE_FEED_URL),
                                 ("live-core-feed.json",n.CORE_FEED_URL),("release-index.json",n.RELEASE_INDEX_URL)):
                self.assertEqual((d/filename).read_bytes(),expected[url])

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
