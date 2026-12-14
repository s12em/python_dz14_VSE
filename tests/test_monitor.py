import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests

import monitor
from threat_risk import SourceError, api_json, assess_risk, enrich_dns, is_public_ip, notify, respond


class AnalysisTests(unittest.TestCase):
    def test_dns_formats_and_utc_windows(self):
        def event(timestamp, typ):
            return json.dumps({"timestamp": timestamp, "event_type": "dns",
                               "src_ip": "192.0.2.14", "dns": {"type": typ}})

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            content = "\n".join([event("2026-01-01T10:00:02+03:00", "query"),
                                 event("2026-01-01T07:00:05+00:00", "request"),
                                 event("2026-01-01T07:00:10+00:00", "response"),
                                 event("2026-01-01T07:01:00+00:00", "request")])
            path.write_bytes(content.encode() + b"\n\xff\n{bad")
            peaks, queries, skipped = monitor.dns_peaks(path)
        self.assertEqual((queries, skipped), (3, 2))
        self.assertEqual(int(peaks.iloc[0].queries), 2)
        self.assertEqual(peaks.iloc[0].minute_utc.isoformat(), "2026-01-01T07:00:00+00:00")

    def test_vulners_cvss_and_exploitation(self):
        ids = ["CVE-2024-3400", "CVE-0000-0000"]
        fixture = monitor.read_json(monitor.ROOT / "examples" / "vulners_response.json")
        findings, unresolved = monitor.analyze_vulnerabilities(fixture, ids, 7)
        self.assertEqual(findings[0]["cvss"], 10)
        self.assertIs(findings[0]["known_exploitation"], True)
        self.assertEqual(unresolved[0]["reason"], "document_unavailable")

    def test_correlates_by_exact_ip_and_scores_two_factors(self):
        findings = [{"type": "dns_burst", "ip": ip, "queries": 20}
                    for ip in ("192.0.2.14", "192.0.2.32", "192.0.2.99")]
        fixture = monitor.read_json(monitor.ROOT / "examples" / "virustotal_response.json")
        result = enrich_dns(findings, "fixture", fixture, None, 4)
        for finding in findings:
            assess_risk(finding, 10)
        self.assertEqual(result["matched"], 2)
        self.assertEqual([x["risk_score"] for x in findings], [100.0, 60.0, 60.0])
        self.assertEqual([x["risk_level"] for x in findings], ["critical", "high", "high"])
        self.assertEqual(findings[2]["risk_factors"]["reputation_status"], "not_in_fixture")

    def test_all_levels_and_different_responses(self):
        comments = [{"type": "dns_burst", "ip": "192.0.2.14", "queries": n,
                     "correlation": {"virustotal": {"status": "matched", "malicious": hits}}}
                    for n, hits in ((10, 0), (15, 0), (20, 0), (20, 5))]
        for finding in comments:
            assess_risk(finding, 10)
        with patch("builtins.print"):
            targets = respond(comments)
        self.assertEqual([f["risk_level"] for f in comments], ["low", "medium", "high", "critical"])
        self.assertEqual([f["response"] for f in comments],
                         ["log_only", "console_review", "console_notification", "simulated_ip_block"])
        self.assertEqual(targets, comments[2:])


class ReliabilityTests(unittest.TestCase):
    @patch("threat_risk.requests.request")
    def test_api_timeout_is_reported_without_request_details(self, request):
        request.side_effect = requests.Timeout("private debug URL")
        with self.assertRaises(SourceError) as raised:
            api_json("Vulners", "POST", "https://example.test", "secret")
        self.assertEqual(raised.exception.reason, "timeout")
        self.assertNotIn("private debug URL", str(raised.exception))

    @patch("threat_risk.requests.request")
    def test_rate_limit_stops_other_vt_requests_and_skips_private_ips(self, request):
        request.return_value = Mock(status_code=429)
        findings = [{"ip": ip} for ip in ("10.0.0.1", "8.8.8.8", "1.1.1.1")]
        status = enrich_dns(findings, "api", {}, "test-key", 4)
        self.assertFalse(is_public_ip("224.0.0.1"))
        self.assertFalse(is_public_ip("::ffff:192.168.1.2"))
        self.assertEqual(status["attempted"], 1)
        self.assertEqual(status["unresolved"][1]["reason"], "rate_limited")
        self.assertEqual(findings[0]["correlation"]["virustotal"]["status"], "non_public_ip")
        self.assertEqual(request.call_count, 1)
        self.assertEqual(request.call_args.args[1], "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")

    @patch("threat_risk.requests.request")
    def test_vt_live_parses_successful_response_without_probing_the_ip(self, request):
        request.return_value = Mock(status_code=200)
        request.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 1}}}}
        findings = [{"ip": "8.8.8.8"}]
        result = enrich_dns(findings, "api", {}, "test-key", 4)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(findings[0]["correlation"]["virustotal"]["malicious"], 2)
        self.assertEqual(request.call_args.kwargs["headers"], {"x-apikey": "test-key"})

    def test_missing_log_preserves_vulners_sample_and_report(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            code = monitor.main(["--logs", str(p / "absent.json"), "--output", str(p)])
            report = monitor.read_json(p / "report.json")
            self.assertEqual(code, 1)
            self.assertEqual(report["sources"]["suricata"]["status"], "error")
            self.assertEqual(report["sources"]["vulners"]["status"], "ok")
            self.assertEqual(report["summary"]["high_cvss_vulnerabilities"], 2)
            for artifact in ("dns_top5.png", "risk_distribution.png", "monitor.log"):
                self.assertGreater((p / artifact).stat().st_size, 0)

    @patch("monitor.lookup_vulnerabilities")
    def test_failed_vulners_keeps_suricata_findings(self, lookup):
        lookup.side_effect = SourceError("Vulners: HTTP 429.", "rate_limited")
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(monitor.main(["--output", directory]), 1)
            report = monitor.read_json(Path(directory) / "report.json")
            self.assertEqual(report["sources"]["vulners"]["reason"], "rate_limited")
            self.assertEqual(report["summary"]["dns_bursts"], 2)

    def test_config_paths_relative_to_config_and_cli_takes_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            path.write_text(json.dumps({"logs": "eve-test.json", "dns_threshold": 15, "output": "custom"}),
                            encoding="utf-8")
            _, settings, _ = monitor.parse_arguments(["--config", str(path), "--dns-threshold", "11"])
            self.assertEqual(settings["dns_threshold"], 11)
            self.assertEqual(settings["logs"], path.parent / "eve-test.json")
            self.assertEqual(settings["output"], path.parent / "custom")

    @patch("threat_risk.smtplib.SMTP")
    def test_email_uses_tls_and_only_sends_summary(self, smtp):
        result = notify("email", [{"risk_level": "critical", "ip": "192.0.2.14"}],
                        {"host": "smtp.example.test", "port": 587,
                         "sender": "sender@example.test", "recipient": "recipient@example.test"},
                        {"SMTP_USERNAME": "test", "SMTP_PASSWORD": "fake-secret"})
        self.assertEqual(result, "sent")
        connection = smtp.return_value.__enter__.return_value
        self.assertTrue(connection.starttls.called)
        self.assertTrue(connection.login.called)
        email = connection.send_message.call_args.args[0]
        self.assertNotIn("192.0.2.14", email.get_content())


if __name__ == "__main__":
    unittest.main()
