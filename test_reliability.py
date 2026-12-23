"""Fast offline checks. No display, API, TShark or CTU captures required."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import analyzer
import case_storage
import gui
import regression_test


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.source = self.directory / "example.pcap"
        self.source.write_bytes(b"original")
        self.case = self.directory / "example.pcapcase.json"
        self.identity = case_storage.fingerprint(self.source)
        app = self.app = gui.PCAPAnalyzerGUI.__new__(gui.PCAPAnalyzerGUI)
        # Use real state transitions and replace only display dependencies.
        for attr in (
            "root file_label analyze_button save_case_button case_status_label "
            "status_label notebook ai_notebook ai_group ai_summary_tab "
            "generate_case_ai_summary_button open_folder_button open_txt_button "
            "open_json_button open_csv_button progress_bar refresh_investigation_queue "
            "refresh_case_timeline persist_current_queue_note display_results "
            "display_saved_case_ai_summary refresh_case_comparison assessment_card "
            "score_card packet_card categories_label set_text host_detail_text "
            "overview_tab portscan_tab dns_tab outbound_tab full_tab "
            "clear_finding_analyst_review_controls select_button ai_checkbox "
            "ai_provider_combo save_checkbox load_case_button on_ai_provider_changed"
        ).split():
            setattr(app, attr, Mock())
        app.selected_file = self.source
        app.comparison_report_data = None
        app.ai_requests = {}
        app.analysis_running = False
        for name in ("messagebox", "filedialog"):
            mocker = patch.object(gui, name)
            mocker.start()
            self.addCleanup(mocker.stop)
        gui.filedialog.asksaveasfilename.return_value = str(self.case)
        gui.filedialog.askopenfilename.return_value = str(self.case)
        app.analysis_finished({"source_capture": self.identity, "summary": {}})
        app.investigation_queue_records = [
            {"type": "Host", "identifier": "10.0.0.1", "note": "Follow up"}
        ]

    def save(self):
        self.app.save_investigation_case()
        gui.messagebox.showerror.assert_not_called()
        return json.loads(self.case.read_text(encoding="utf-8"))

    def test_change_before_first_save(self):
        self.source.write_bytes(b"replacement")
        saved = self.save()
        self.assertEqual(saved["capture"]["sha256"], self.identity["sha256"])
        self.assertEqual(saved["source_verification"]["status"], "mismatch")

    def test_changed_missing_and_restored_after_repeated_saves(self):
        initial = self.save()
        for data, status in ((b"different", "mismatch"), (None, "missing"),
                             (b"original", "verified")):
            with self.subTest(status=status):
                if data is None:
                    self.source.unlink()
                else:
                    self.source.write_bytes(data)
                self.app.load_investigation_case()
                self.assertEqual(self.app.check_case_source()["status"], status)
                saved = self.save()
                self.assertEqual(saved["source_verification"]["status"], status)
                self.assertEqual(saved["capture"]["sha256"], self.identity["sha256"])
                self.assertEqual(saved["investigation_queue"][0]["note"], "Follow up")
                self.assertEqual(saved["case_metadata"]["case_id"],
                                 initial["case_metadata"]["case_id"])

    def test_legacy_cases_never_acquire_a_new_hash_on_save(self):
        case = self.save()
        case["analysis_report"].pop("source_capture")
        case["capture"].pop("sha256")
        for version in (1, 2):
            case["case_format_version"] = version
            case_storage.write_case(self.case, case)
            self.app.load_investigation_case()
            saved = self.save()
            self.assertFalse(saved["capture"].get("sha256"))
            self.assertEqual(saved["source_verification"]["status"], "unverified")

    def test_old_hash_survives_without_embedded_identity(self):
        case = self.save()
        case["analysis_report"].pop("source_capture")
        case_storage.write_case(self.case, case)
        self.source.write_bytes(b"new")
        self.app.load_investigation_case()
        self.assertEqual(self.save()["capture"]["sha256"], self.identity["sha256"])

    def test_failed_replace_preserves_previous_case(self):
        self.save()
        original = self.case.read_bytes()
        with patch("case_storage.os.replace", side_effect=OSError("locked")):
            self.app.save_investigation_case()
        gui.messagebox.showerror.assert_called_once()
        self.assertEqual(self.case.read_bytes(), original)
        self.assertFalse(list(self.directory.glob(".pcapcase-*.tmp")))

    def test_html_rechecks_source_instead_of_copying_status_label(self):
        self.save()
        self.source.write_bytes(b"changed")
        html = self.app.build_case_html_report()
        self.assertIn("SHA-256 mismatch", html)
        self.assertIn(self.identity["sha256"], html)

    def test_saved_paths(self):
        for name in ("relative.pcap", "other.txt", r"\\server\dir\file.pcap",
                     str(self.directory / "example.txt")):
            self.assertIsNone(case_storage.saved_source_path(name))
        self.assertEqual(case_storage.saved_source_path(str(self.source)), self.source)
        good = self.directory / "example_security_report.txt"
        other = self.directory / "different.json"
        good.touch()
        other.touch()
        self.app.restore_case_report_paths({"report_export": {
            "txt_path": str(good), "json_path": str(other), "csv_path": str(good)
        }})
        self.assertEqual(self.app.txt_report_path, str(good))
        self.assertIsNone(self.app.json_report_path)
        self.assertIsNone(self.app.csv_report_path)

    def queued_completion(self, kind, identifier, reply, callback):
        app = self.app
        app.call_ollama_chat = Mock(return_value=reply)
        with patch("gui.threading.Thread") as thread:
            app.request_case_ai(kind, identifier, "mock", "frozen prompt", callback)
            thread.call_args.kwargs["target"]()
        _, finish, success, detail = app.root.after.call_args.args
        return lambda: finish(success, detail)

    def test_late_results_after_reloading_same_case(self):
        app = self.app
        self.save()
        pending = [
            self.queued_completion("summary", None, "A", app.case_ai_summary_finished),
            self.queued_completion("host", "10.0.0.1", "A", app.current_host_ai_finished),
            self.queued_completion("finding", "F1", "A", app.current_finding_ai_finished),
        ]
        app.load_investigation_case()
        for finish in pending:
            finish()
        self.assertNotIn("ai_investigation", app.report_data)

    def test_newest_summary_wins(self):
        done = self.app.case_ai_summary_finished
        old = self.queued_completion("summary", None, "old", done)
        new = self.queued_completion("summary", None, "new", done)
        new()
        old()
        record = self.app.report_data["ai_investigation"]["case_summary"]
        self.assertEqual(record["text"], "new")

    def test_independent_host_requests(self):
        callback = Mock()
        first = self.queued_completion("host", "A", "one", callback)
        second = self.queued_completion("host", "B", "two", callback)
        second()
        first()
        self.assertEqual(callback.call_count, 2)
        callback.assert_any_call(True, "A", "mock", "one")
        callback.assert_any_call(True, "B", "mock", "two")

    def analyze(self, **kwargs):
        with patch("analyzer.pyshark.FileCapture"), \
                patch("analyzer.get_total_packet_count", return_value=0), \
                redirect_stdout(io.StringIO()):
            return analyzer.analyze_pcap(str(self.source), interactive=False,
                                         save_reports=True, **kwargs)

    def test_capture_changed_during_read_blocks_ai_and_exports(self):
        ai = Mock()
        with patch("analyzer.fingerprint", side_effect=[self.identity, {}]):
            with self.assertRaisesRegex(RuntimeError, "changed during analysis"):
                self.analyze(generate_ai=True, local_explainer=ai)
        ai.assert_not_called()
        self.assertFalse(list(self.directory.glob("*_security_report.*")))

    def test_exports_with_local_ai_success_failure_and_disabled(self):
        for enabled, failed in ((True, False), (True, True), (False, False)):
            with self.subTest(enabled=enabled, failed=failed):
                ai = Mock(return_value="Local summary")
                if failed:
                    ai.side_effect = RuntimeError("offline")
                with patch("analyzer.generate_ai_explanation") as cloud:
                    report = self.analyze(generate_ai=enabled, local_explainer=ai,
                                          local_model="mock")
                cloud.assert_not_called()
                self.assertEqual(ai.call_count, int(enabled))
                info = report["ai_explanation"]
                self.assertEqual(info["requested"], enabled)
                self.assertEqual(info["generated"], enabled and not failed)
                paths = report["report_export"]
                saved = json.loads(Path(paths["json_path"]).read_text(encoding="utf-8"))
                txt = Path(paths["txt_path"]).read_text(encoding="utf-8")
                self.assertEqual(saved["ai_explanation"], info)
                self.assertEqual(saved["source_capture"], self.identity)
                self.assertEqual(saved["analyzer"]["version"], gui.APP_VERSION)
                self.assertIn(self.identity["sha256"], txt)
                self.assertEqual("Local summary" in txt, enabled and not failed)
                self.assertEqual("AI explanation unavailable" in txt, failed)

    def test_delayed_error_does_not_interrupt_new_analysis(self):
        app = self.app
        callback = Mock()
        app.call_ollama_chat = Mock(side_effect=RuntimeError("unavailable"))
        with patch("gui.threading.Thread") as thread:
            app.request_case_ai("summary", None, "mock", "prompt", callback)
            thread.call_args.kwargs["target"]()
        _, finish, success, detail = app.root.after.call_args.args
        self.assertFalse(success)
        app.analysis_finished({"source_capture": self.identity, "summary": {}})
        finish(success, detail)
        callback.assert_not_called()

    def test_report_buttons_stay_disabled_on_mismatch(self):
        txt = self.directory / "example_security_report.txt"
        txt.touch()
        self.app.report_data["report_export"] = {"txt_path": str(txt)}
        self.save()
        self.app.load_investigation_case()
        self.assertEqual(self.app.txt_report_path, str(txt))
        self.source.write_bytes(b"changed")
        self.app.load_investigation_case()
        self.assertIsNone(self.app.txt_report_path)

    def test_case_without_source_path_is_still_readable(self):
        self.app.capture_baseline.pop("path")
        self.save()
        self.app.load_investigation_case()
        self.assertIsNone(self.app.selected_file)
        self.app.display_overview(self.app.report_data)
        self.assertEqual(self.save()["source_verification"]["status"], "missing")

    def test_missing_fixture_has_distinct_status(self):
        result = regression_test.run_test(regression_test.TEST_CASES[0], self.directory)
        output = io.StringIO()
        with redirect_stdout(output):
            regression_test.print_summary([result])
        self.assertIn("MISSING", output.getvalue())
        self.assertIn(result["filename"], output.getvalue())
        self.assertFalse(result["passed"])


if __name__ == "__main__":
    unittest.main()
