import json,copy,unittest
from unittest.mock import patch
import go_norm_alias_scope as n

class ExactNormProviderTests(unittest.TestCase):
    def test_known_provider_two_representations_and_bounded_live_semantic_fallback(self):
        k=(*n.VENDOR,n.GO_ID);g=(*n.VENDOR,n.GHSA_ID)
        actual={k:"2026-12-30T20:14:46.122690Z",g:"2026-12-30T20:14:46.12269Z"}
        with patch.object(n,"current_public_detail") as live:
            self.assertTrue(n.exact_pair(actual,n.provider_proof(actual,"trivy",allow_live=True),n.VENDOR))
            live.assert_not_called()
        new={**actual,k:"2026-12-30T20:20:01Z"}
        self.assertFalse(n.exact_pair(new,n.provider_proof(new,"trivy"),n.VENDOR))
        with patch.object(n,"current_public_detail",side_effect=[{"rawSHA256":"a"*64},{"rawSHA256":"b"*64}]) as live:
            self.assertTrue(n.exact_pair(new,n.provider_proof(new,"trivy",allow_live=True),n.VENDOR))
            self.assertEqual(live.call_count,2)
        with patch.object(n,"current_public_detail",side_effect=[{"rawSHA256":"a"*64},None]) as live:
            self.assertFalse(n.exact_pair(new,n.provider_proof(new,"trivy",allow_live=True),n.VENDOR))
            self.assertEqual(live.call_count,2)
        with patch.object(n,"current_public_detail") as live:
            self.assertFalse(n.exact_pair({**actual,k:"arbitrary"},n.provider_proof({**actual,k:"arbitrary"},"trivy",allow_live=True),n.VENDOR))
            live.assert_not_called()

    def test_full_official_detail_semantics_only_modified_excluded(self):
        x={"id":n.GO_ID,"modified":"2026-12-19T13:12:48.073289301Z","affected":[{"package":{"name":"golang.org/x/text","ecosystem":"Go"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.39.0"}],"type":"SEMVER"}]}],"aliases":["CVE-2026-56852"]}
        d={"officialRecords":{n.GO_ID:{"detailCanonicalExceptModifiedSHA256":n.sha(n.canonical({k:v for k,v in x.items() if k!="modified"}))}}}
        def check(y):return n.fixed_detail_semantics(n.canonical(y),n.GO_ID,d)
        self.assertTrue(check(x))
        self.assertTrue(check({**x,"modified":"2026-12-30T20:14:46.122690Z"}))
        for bad in ({**x,"id":n.GHSA_ID},{**x,"aliases":[]},{**x,"withdrawn":"2026-12-30T00:00:00Z"},
                    {**x,"affected":[]},{**x,"modified":"unknown"},{**x,"new":"unknown"}):
            self.assertIsNone(check(bad))
        self.assertIsNone(n.fixed_detail_semantics(b'{"id":"GO-2026-5970","id":"GO-2026-5970"}',n.GO_ID,d))

if __name__=="__main__":unittest.main()
