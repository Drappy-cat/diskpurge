import os
import tempfile
import time
import unittest
from unittest.mock import patch

from core.analyzer import (
    SAFETY_TIERS,
    USAGE_TIERS,
    SafetyClassifier,
    UsageTelemetryEngine,
    SoftwareAnalyzer,
    StartupAnalyzer,
    _extract_distinctive_tokens,
)


class TestSafetyClassifier(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0

    def test_file_usage_tiers_by_age(self):
        self.assertEqual(
            SafetyClassifier.classify_file_usage(self.now - 2 * 86400, now=self.now)["usage_level"],
            "frequent",
        )
        self.assertEqual(
            SafetyClassifier.classify_file_usage(self.now - 15 * 86400, now=self.now)["usage_level"],
            "occasional",
        )
        self.assertEqual(
            SafetyClassifier.classify_file_usage(self.now - 60 * 86400, now=self.now)["usage_level"],
            "rare",
        )
        self.assertEqual(
            SafetyClassifier.classify_file_usage(self.now - 180 * 86400, now=self.now)["usage_level"],
            "unused",
        )

    def test_classify_large_file_separates_safe_installers_and_risky_docs(self):
        old_ts = self.now - 45 * 86400
        recent_ts = self.now - 2 * 86400

        old_installer = SafetyClassifier.classify_large_file(
            "ChromeSetup.exe", r"C:\Users\Demo\Downloads\ChromeSetup.exe",
            "Downloads", ".exe", old_ts, old_ts, now=self.now
        )
        self.assertEqual(old_installer["safety"], "safe")
        self.assertEqual(old_installer["recommendation"], "prioritize_clean")

        important_doc = SafetyClassifier.classify_large_file(
            "Skripsi_Final.pdf", r"C:\Users\Demo\Documents\Skripsi_Final.pdf",
            "Documents", ".pdf", old_ts, old_ts, now=self.now
        )
        self.assertEqual(important_doc["safety"], "risky")
        self.assertEqual(important_doc["recommendation"], "keep")

        temp_dump = SafetyClassifier.classify_large_file(
            "huge.tmp", r"C:\Users\Demo\Downloads\huge.tmp",
            "Downloads", ".tmp", recent_ts, recent_ts, now=self.now
        )
        self.assertEqual(temp_dump["safety"], "very_safe")

        recent_video = SafetyClassifier.classify_large_file(
            "ScreenRecording.mp4", r"C:\Users\Demo\Videos\ScreenRecording.mp4",
            "Videos", ".mp4", recent_ts, recent_ts, now=self.now
        )
        self.assertEqual(recent_video["safety"], "risky")

    def test_classify_cache_item_prioritizes_old_safe_and_very_safe(self):
        target_info = {"safety_reason": "Alasan test", "delete_impact": "Dampak test"}
        old_safe = SafetyClassifier.classify_cache_item(
            "safe", ".cache", self.now - 60 * 86400, 0.0, target_info, now=self.now
        )
        self.assertEqual(old_safe["safety"], "safe")
        self.assertEqual(old_safe["recommendation"], "prioritize_clean")

        running_temp = SafetyClassifier.classify_cache_item(
            "very_safe", ".tmp", self.now, 0.0, target_info,
            app_activity={"is_running": True}, now=self.now
        )
        self.assertEqual(running_temp["safety"], "very_safe")
        self.assertEqual(running_temp["recommendation"], "safe_to_clean")


class TestUsageTelemetryEngine(unittest.TestCase):
    def _make_engine(self):
        with patch.object(UsageTelemetryEngine, "refresh", return_value=None):
            eng = UsageTelemetryEngine()
        eng._cache_ts = time.time() + 9999
        eng.running_exes = {"brave.exe", "code.exe"}
        eng.user_assist = [
            {
                "id": r"C:\Program Files\Git\git-bash.exe",
                "id_lower": r"c:\program files\git\git-bash.exe",
                "basename": "git-bash.exe",
                "run_count": 12,
                "focus_count": 20,
                "focus_minutes": 90,
                "last_used_ts": time.time() - 86400,
            },
            {
                "id": r"C:\Apps\OldTool\oldtool.exe",
                "id_lower": r"c:\apps\oldtool\oldtool.exe",
                "basename": "oldtool.exe",
                "run_count": 2,
                "focus_count": 2,
                "focus_minutes": 3,
                "last_used_ts": time.time() - 150 * 86400,
            },
        ]
        eng.app_switched = {"com.squirrel.discord.discord": 200}
        eng.app_launch = {"brave": 50}
        return eng

    def test_token_matching_prevents_false_positives(self):
        self.assertTrue(UsageTelemetryEngine._token_in_identifier("discord", "com.squirrel.discord.discord"))
        self.assertFalse(UsageTelemetryEngine._token_in_identifier("go", "google.chrome"))
        self.assertFalse(UsageTelemetryEngine._token_in_identifier("dart", "standard"))

    def test_query_app_activity_tiers(self):
        eng = self._make_engine()
        active = eng.query_app_activity(keywords=["brave"], exe_names=["brave.exe"])
        self.assertTrue(active["is_running"])
        self.assertEqual(active["usage_level"], "frequent")

        dormant = eng.query_app_activity(keywords=["oldtool"], exe_names=["oldtool.exe"])
        self.assertFalse(dormant["is_running"])
        self.assertEqual(dormant["usage_level"], "rare")

        never = eng.query_app_activity(keywords=["uninstallednever"], exe_names=["never.exe"])
        self.assertEqual(never["usage_level"], "unused")

    def test_bam_records_elevate_recency_and_detail(self):
        eng = self._make_engine()
        eng.bam_records = {r"\device\harddiskvolume3\apps\blender\blender.exe": time.time() - 3600}
        res = eng.query_app_activity(keywords=["blender"], exe_names=["blender.exe"])
        self.assertIn("Tercatat BAM", res["usage_detail"])
        self.assertEqual(res["usage_level"], "frequent")


class TestSoftwareAnalyzerClassification(unittest.TestCase):
    def test_critical_runtime_protected_and_frequent_marked_risky(self):
        with patch.object(UsageTelemetryEngine, "refresh", return_value=None):
            tel = UsageTelemetryEngine()
        tel._cache_ts = time.time() + 9999
        tel.running_exes = {"spotify.exe"}
        tel.user_assist = []
        tel.app_switched = {}
        tel.app_launch = {}

        analyzer = SoftwareAnalyzer(telemetry=tel)

        vcredist = analyzer._enrich_software({
            "id": "vc",
            "display_name": "Microsoft Visual C++ 2022 Redistributable (x64)",
            "publisher": "Microsoft Corporation",
            "version": "14.40",
            "install_date": "2025-01-01",
            "install_ts": 0.0,
            "install_location": "",
            "icon_exe": "",
            "uninstall_string": "",
            "drive": "C:",
            "on_drive_c": True,
            "size_bytes": 25_000_000,
            "size_formatted": "23.8 MB",
            "is_pwa": False,
        }, {})
        self.assertEqual(vcredist["safety"], "do_not_delete")

        spotify = analyzer._enrich_software({
            "id": "spot",
            "display_name": "Spotify",
            "publisher": "Spotify AB",
            "version": "1.2",
            "install_date": "2025-01-01",
            "install_ts": 0.0,
            "install_location": "",
            "icon_exe": r"C:\Users\Demo\AppData\Roaming\Spotify\Spotify.exe",
            "uninstall_string": "",
            "drive": "C:",
            "on_drive_c": True,
            "size_bytes": 300_000_000,
            "size_formatted": "286.1 MB",
            "is_pwa": False,
        }, {})
        self.assertEqual(spotify["usage_level"], "frequent")
        self.assertEqual(spotify["safety"], "risky")

        unused_game = analyzer._enrich_software({
            "id": "unusedgame",
            "display_name": "Obscure Unused Utility 9000",
            "publisher": "Indie Dev",
            "version": "1.0",
            "install_date": "2024-01-01",
            "install_ts": 0.0,
            "install_location": "",
            "icon_exe": "",
            "uninstall_string": "",
            "drive": "C:",
            "on_drive_c": True,
            "size_bytes": 500_000_000,
            "size_formatted": "476.8 MB",
            "is_pwa": False,
        }, {})
        self.assertEqual(unused_game["usage_level"], "unused")
        self.assertEqual(unused_game["safety"], "safe")

    def test_extract_distinctive_tokens_filters_stopwords(self):
        tokens = _extract_distinctive_tokens("Microsoft Visual Studio Code (User x64)")
        self.assertEqual(tokens, [])
        tokens2 = _extract_distinctive_tokens("DaVinci Resolve Control Panels")
        self.assertIn("davinci", tokens2)
        self.assertIn("resolve", tokens2)

    def test_parse_appx_manifest_and_uwp_critical_protection(self):
        xml_content = """<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Properties>
    <DisplayName>My Cool Store Utility</DisplayName>
    <PublisherDisplayName>Cool Soft Inc</PublisherDisplayName>
  </Properties>
  <Applications>
    <Application Id="App" Executable="CoolUtil.exe" />
  </Applications>
</Package>"""
        with tempfile.TemporaryDirectory() as tmpdir:
            mpath = os.path.join(tmpdir, "AppxManifest.xml")
            with open(mpath, "w", encoding="utf-8") as fh:
                fh.write(xml_content)
            parsed = SoftwareAnalyzer._parse_appx_manifest(mpath)
        self.assertEqual(parsed["display_name"], "My Cool Store Utility")
        self.assertEqual(parsed["publisher_display"], "Cool Soft Inc")
        self.assertEqual(parsed["executable"], "CoolUtil.exe")

        with patch.object(UsageTelemetryEngine, "refresh", return_value=None):
            tel = UsageTelemetryEngine()
        tel._cache_ts = time.time() + 9999
        tel.running_exes = set()
        tel.user_assist = []
        tel.app_switched = {}
        tel.app_launch = {}
        tel.bam_records = {}
        analyzer = SoftwareAnalyzer(telemetry=tel)
        store_pkg = analyzer._enrich_software({
            "id": "Microsoft.WindowsStore_8wekyb3d8bbwe",
            "display_name": "Microsoft.WindowsStore",
            "publisher": "Microsoft Corporation",
            "version": "22401.0",
            "install_date": "2025-01-01",
            "install_ts": 0.0,
            "install_location": "",
            "icon_exe": "",
            "uninstall_string": "",
            "drive": "C:",
            "on_drive_c": True,
            "size_bytes": 40_000_000,
            "size_formatted": "38.1 MB",
            "is_pwa": False,
            "source": "Microsoft Store (UWP)",
        }, {})
        self.assertEqual(store_pkg["safety"], "do_not_delete")


class TestStartupAnalyzer(unittest.TestCase):
    def test_extract_exe_and_classify_startup_safety(self):
        self.assertEqual(
            StartupAnalyzer._extract_exe_path('"C:\\Program Files\\Steam\\steam.exe" -silent'),
            r"C:\Program Files\Steam\steam.exe",
        )
        with patch.object(UsageTelemetryEngine, "refresh", return_value=None):
            tel = UsageTelemetryEngine()
        tel._cache_ts = time.time() + 9999
        tel.running_exes = set()
        tel.user_assist = []
        tel.app_switched = {}
        tel.app_launch = {}
        tel.bam_records = {}

        st = StartupAnalyzer(telemetry=tel)
        unused_act = tel.query_app_activity(keywords=["obscurelauncher"], exe_names=["obscure.exe"])

        crit = st._classify_startup_item(
            "SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe",
            r"C:\Windows\system32\SecurityHealthSystray.exe", True, unused_act
        )
        self.assertEqual(crit["safety"], "do_not_delete")

        bloat = st._classify_startup_item(
            "ObscureLauncher", r'"C:\Apps\Obscure\obscure.exe" --tray',
            r"C:\Apps\Obscure\obscure.exe", True, unused_act
        )
        self.assertEqual(bloat["safety"], "safe")

        bad_toggle = st.toggle_hkcu_startup("Demo", "Run32", False)
        self.assertEqual(bad_toggle["status"], "error")


if __name__ == "__main__":
    unittest.main()
