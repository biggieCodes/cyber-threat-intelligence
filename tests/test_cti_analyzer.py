import unittest

from cti_analyzer import analyze, detect_type, parse_tags


class CtiAnalyzerTests(unittest.TestCase):
    def test_detect_type(self):
        self.assertEqual(detect_type("192.0.2.10"), "ipv4")
        self.assertEqual(detect_type("2001:db8::1"), "ipv6")
        self.assertEqual(detect_type("example.com"), "domain")
        self.assertEqual(detect_type("https://example.com"), "url")
        self.assertEqual(detect_type("44" * 16), "md5")

    def test_parse_tags(self):
        self.assertEqual(parse_tags(" malware, c2,malware "), ["c2", "malware"])
        self.assertEqual(parse_tags(["Malware", "C2"]), ["c2", "malware"])

    def test_analyze_deduplicates_and_preserves_sources(self):
        records = [
            {"value": "185.220.101.42", "source": "Feed A", "confidence": "80", "tags": "tor"},
            {"value": "185.220.101.42", "source": "Feed B", "confidence": "90", "tags": "c2"},
        ]
        result = analyze(records)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["confidence"], 90)
        self.assertEqual(result[0]["sources"], ["Feed A", "Feed B"])
        self.assertEqual(result[0]["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()
