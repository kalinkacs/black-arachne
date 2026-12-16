import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from arachne.__main__ import main
from arachne.files import CHUNK_SIZE, MAX_SIGNATURES, load_indicators, load_signatures, scan


class FileScannerTests(unittest.TestCase):
    def test_finds_indicator_without_following_links_or_reading_special_files(self):
        payload = b"harmless test marker"
        digest = hashlib.sha256(payload).hexdigest()
        indicators = load_indicators(io.StringIO(json.dumps({"sha256": digest, "label": "test-marker"})))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "root"
            root.mkdir()
            external = Path(folder) / "external"
            external.mkdir()
            (external / "external-marker").write_bytes(payload)
            (root / "link-dir").symlink_to(external)
            (root / "link-file").symlink_to(external / "external-marker")
            (root / "indicator").write_bytes(payload)
            (root / "ordinary").write_bytes(b"other")
            (root / "large").write_bytes(b"z" * 80)
            os.mkfifo(root / "pipe")
            result = scan(root, indicators, max_bytes=40)
            self.assertEqual([match["path"] for match in result["matched"]], ["indicator"])
            self.assertEqual(result["counts"]["non_regular"], 2)
            self.assertEqual(result["counts"]["too_large"], 1)
            self.assertEqual(result["counts"]["scanned"], 2)

    def test_limit_and_invalid_indicator_file_are_explicit(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            load_indicators(io.StringIO('{"sha256":"invalid","label":"test"}'))
        with tempfile.TemporaryDirectory() as folder:
            for name in ("first", "second"):
                (Path(folder) / name).write_text("sample")
            result = scan(folder, {}, max_files=1)
            self.assertTrue(result["limit_reached"])
            self.assertEqual(result["counts"]["scanned"], 1)
            self.assertFalse(result["complete"])

    def test_signature_catches_modified_copy_and_keeps_partial_matches_separate(self):
        first, second = b"test-alpha", b"test-beta"
        original = first + b" original content " + second
        padding = b"x" * (CHUNK_SIZE - 3)
        modified = padding + first + b" modified " + second
        indicators = {hashlib.sha256(original).hexdigest(): "known copy"}
        signatures = {"paired markers": (first, second)}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "original").write_bytes(original)
            (root / "modified").write_bytes(modified)
            (root / "partial-alpha").write_bytes(first)
            (root / "partial-beta").write_bytes(second)
            result = scan(root, indicators, signatures=signatures)

        self.assertTrue(result["complete"])
        self.assertEqual([match["path"] for match in result["matched"]], ["original"])
        self.assertEqual(result["signature_matches"], [
            {"path": name, "sha256": hashlib.sha256(data).hexdigest(), "label": "paired markers",
             "offsets": [data.index(first), data.index(second)]}
            for name, data in (("modified", modified), ("original", original))
        ])

    def test_signature_validation(self):
        def record(label, literals):
            return json.dumps({"label": label, "all_of": literals}) + "\n"

        literals = ["deadbeef", "012345ab"]
        self.assertEqual(load_signatures(io.StringIO(record("pair", literals))),
                         {"pair": (bytes.fromhex(literals[0]), bytes.fromhex(literals[1]))})
        for text, error in (
            ("", "empty"),
            (record("pair", ["deadbeef"]), "literals"),
            (record("pair", ["deadbeef", "DEADBEEF"]), "distinct"),
            (record("pair", ["deadbeef", "bad hex!"]), "hexadecimal"),
            (record("pair", ["deadbeef", "ff" * 257]), "hexadecimal"),
            (record("pair", literals) * 2, "unique"),
            ("".join(record(str(i), literals) for i in range(MAX_SIGNATURES + 1)), "at most"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                load_signatures(io.StringIO(text))

    def test_replacement_before_final_path_check_discards_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample = root / "sample"
            sample.write_bytes(b"alpha and beta")
            real_stat = os.stat
            sample_stats = 0

            def replace_before_final_stat(path, *args, **kwargs):
                nonlocal sample_stats
                if path == "sample":
                    sample_stats += 1
                    if sample_stats == 2:
                        replacement = root / "replacement"
                        replacement.write_bytes(b"ordinary content")
                        replacement.replace(sample)
                return real_stat(path, *args, **kwargs)

            with patch("arachne.files.os.stat", side_effect=replace_before_final_stat):
                result = scan(root, {}, signatures={"pair": (b"alpha", b"beta")})

        self.assertEqual(result["counts"]["changed"], 1)
        self.assertEqual(result["signature_matches"], [])
        self.assertFalse(result["complete"])

    def test_cli_reports_signatures_and_incomplete_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "samples"
            root.mkdir()
            (root / "oversize").write_bytes(b"x" * (1024**2 + 1))
            rules = Path(folder) / "rules.jsonl"
            rules.write_text(json.dumps({"label": "pair", "all_of": ["616c706861", "62657461"]}))
            command = ["scan-files", str(root), "--signatures", str(rules), "--max-file-mib", "1"]

            def invoke(*options):
                output = io.StringIO()
                with patch("sys.stdout", output):
                    code = main([*command, *options])
                return code, json.loads(output.getvalue())

            self.assertEqual(invoke()[0], 0)
            code, result = invoke("--require-complete")
            self.assertEqual(code, 3)
            self.assertFalse(result["complete"])
            self.assertEqual(result["counts"]["too_large"], 1)
            self.assertEqual(result["signature_matches"], [])

            (root / "marker").write_bytes(b"beta then alpha")
            code, result = invoke("--require-complete")
            self.assertEqual(code, 2)
            self.assertFalse(result["complete"])
            self.assertEqual(result["signature_matches"][0]["offsets"], [10, 0])
