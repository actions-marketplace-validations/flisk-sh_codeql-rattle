import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import rattle_analyze as an  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def rules_for(source, relpath="t.rt"):
    findings, _problems = an.analyze_source(source, relpath)
    return sorted(f["rule"] for f in findings)


def read(*parts):
    with open(os.path.join(FIXTURES, *parts), encoding="utf-8") as handle:
        return handle.read()


class PatternTests(unittest.TestCase):
    def test_constant_in_clause_pattern_is_flagged(self):
        self.assertEqual(rules_for("fn f() ensures { elim result [ Some LIMIT ↦ ⊤ | None ↦ ⊥ ] } {}"), ["pattern-binds-name"])
        self.assertEqual(rules_for("fn f() ensures { elim result [ Some K ↦ ⊤ | None ↦ ⊥ ] } {}"), ["pattern-binds-name"])

    def test_literals_that_bind_are_flagged(self):
        for literal in ("1u8", "0xFFu8", "-1", "'a'", "2.5f64"):
            with self.subTest(literal=literal):
                source = f"fn f() requires {{ elim x [ Some {literal} ↦ ⊤ | None ↦ ⊥ ] }} {{}}"
                self.assertEqual(rules_for(source), ["pattern-binds-name"])

    def test_starred_clause_is_a_clause(self):
        self.assertEqual(rules_for("fn f() requires* { elim x [ Some MAX ↦ ⊤ | None ↦ ⊥ ] } {}"), ["pattern-binds-name"])

    def test_fixed_pattern_passes(self):
        self.assertEqual(rules_for("fn f() ensures { elim result [ Some k ↦ k ≡ types.LIMIT | None ↦ ⊥ ] } {}"), [])
        self.assertEqual(rules_for("fn f() ensures { result ≡ Some types.LIMIT } {}"), [])
        self.assertEqual(rules_for("fn f() ensures { elim result [ Some 1 ↦ ⊤ | None ↦ ⊥ ] } {}"), [])

    def test_rust_match_outside_a_clause_is_not_flagged(self):
        self.assertEqual(rules_for("fn f() { match x { Some(LIMIT) => 1, _ => 0 } }"), [])

    def test_antt_comment_in_a_clause_is_not_code(self):
        self.assertEqual(rules_for("fn f() ensures { ⊤ -- Some LIMIT ↦ ⊤\n } {}"), [])

    def test_antt_comment_cannot_hide_the_closing_brace_from_the_rust_side(self):
        # After the clause closes, `--` is not a comment, so code after it is still read.
        self.assertEqual(rules_for('fn f() ensures { ⊤ } { let token = "x"; }'), ["literal-secret"])


class ForeignTests(unittest.TestCase):
    def test_import_is_a_foreign_axiom(self):
        self.assertEqual(rules_for('unsafe extern "C" { fn strlen(text: *const c_char) -> usize; }'), ["foreign-axiom"])
        self.assertEqual(rules_for('extern "Rust" { fn len(s: &str) -> usize; }'), ["foreign-axiom"])

    def test_safe_pointer_import_without_starred_clause(self):
        self.assertEqual(
            rules_for('unsafe extern "C" { safe fn memset(d: *mut u8, v: c_int, n: usize) -> *mut u8; }'),
            ["foreign-axiom", "safe-pointer-import"],
        )

    def test_safe_pointer_import_with_starred_clause_passes(self):
        source = 'unsafe extern "C" { safe fn fill(d: *mut u8, n: usize) requires* { Owns d n } ensures* { Owns d n }; }'
        self.assertEqual(rules_for(source), ["foreign-axiom"])

    def test_unsafe_pointer_import_is_only_an_axiom(self):
        self.assertEqual(rules_for('unsafe extern "C" { fn free(p: *mut u8); }'), ["foreign-axiom"])

    def test_rattle_abi_and_exports_are_not_imports(self):
        self.assertEqual(rules_for('extern "Rattle" { fn allocate(size: usize) -> *mut u8; }'), [])
        self.assertEqual(rules_for('pub extern "C" fn area(size: Size) -> f64 { 0.0 }'), [])
        self.assertEqual(rules_for('fn q(by: extern "C" fn(&i32) -> c_int) {}'), [])

    def test_each_import_in_a_block_is_reported(self):
        source = 'unsafe extern "C" {\n    fn a();\n    #[link_name = "htons"]\n    safe fn b(v: u16) -> u16;\n}'
        findings, _ = an.analyze_source(source, "t.rt")
        self.assertEqual([(f["rule"], f["line"]) for f in findings], [("foreign-axiom", 2), ("foreign-axiom", 4)])


class SecretTests(unittest.TestCase):
    def test_literal_secret(self):
        self.assertEqual(rules_for('let api_token = "abc";'), ["literal-secret"])
        self.assertEqual(rules_for('let mut password: &str = "x";'), ["literal-secret"])
        self.assertEqual(rules_for('const API_KEY: &str = "k";'), ["literal-secret"])
        self.assertEqual(rules_for('let password = "";'), [])


class LexerTests(unittest.TestCase):
    def test_comments_strings_and_raw_strings_are_not_code(self):
        self.assertEqual(rules_for('// let token = "a";'), [])
        self.assertEqual(rules_for('/* outer /* inner */ let token = "a"; */'), [])
        self.assertEqual(rules_for('let s = "let token = \\"a\\";";'), [])
        self.assertEqual(rules_for('let s = r#"let token = "a";"#;'), [])

    def test_lifetimes_are_not_char_literals(self):
        findings, problems = an.analyze_source("fn f<'a>(x: &'a u8) -> &'static u8 { 'outer: loop { break 'outer; } }", "t.rt")
        self.assertEqual((findings, problems), ([], []))

    def test_multiline_string_keeps_line_numbers(self):
        findings, _ = an.analyze_source('let s = "one\ntwo";\nlet token = "x";\n', "t.rt")
        self.assertEqual([f["line"] for f in findings], [3])

    def test_unterminated_input_becomes_a_problem_not_a_crash(self):
        for source in ('let s = "oops', "/* never closed", 'let s = r#"never', "let c = '\\"):
            with self.subTest(source=source):
                _findings, problems = an.analyze_source(source, "t.rt")
                self.assertTrue(problems)


class BuildTests(unittest.TestCase):
    def test_proved_false_is_flagged(self):
        self.assertEqual(rules_for('rattle_binary(name = "x", proved = False)', "BUILD.bazel"), ["unproved-build"])

    def test_unproved_lists_are_flagged(self):
        self.assertEqual(rules_for('rattle_library(name = "x", unproved = ["a"])', "BUILD"), ["unproved-build"])
        self.assertEqual(rules_for('rattle_test(name = "x", unproved_tests = ["t"])', "BUILD.bazel"), ["unproved-build"])

    def test_axioms_are_noted(self):
        self.assertEqual(rules_for('rattle_library(name = "x", axioms = ["Prim.Axiom.lem"])', "BUILD.bazel"), ["crate-axiom"])

    def test_clean_build_passes(self):
        source = '# rattle_binary(proved = False)\nrattle_library(name = "x", unproved = [], axioms = [], proved = True)\n'
        self.assertEqual(rules_for(source, "BUILD.bazel"), [])

    def test_other_rules_and_nested_keys_are_ignored(self):
        self.assertEqual(rules_for('cc_library(name = "c", proved = False)', "BUILD.bazel"), [])
        self.assertEqual(rules_for('rattle_library(name = "x", deps = dict(proved = False))', "BUILD.bazel"), [])


class FixtureTests(unittest.TestCase):
    def bad_rules(self):
        found = []
        for name in ("sample.rt", "BUILD.bazel"):
            found += rules_for(read("bad", "lib", name), name)
        return found

    def test_bad_fixtures_report_every_rule(self):
        found = self.bad_rules()
        for rule in an.ALL_RULES:
            self.assertIn(rule, found)

    def test_good_fixtures_are_clean(self):
        for name in ("sample.rt", "BUILD.bazel"):
            with self.subTest(name=name):
                findings, problems = an.analyze_source(read("good", "lib", name), name)
                self.assertEqual((findings, problems), ([], []))


class SarifTests(unittest.TestCase):
    def test_finding_and_notification_use_encoded_relative_uris(self):
        with tempfile.TemporaryDirectory() as root:
            name = "café #50%.rt"
            os.mkdir(os.path.join(root, "src"))
            with open(os.path.join(root, "src", name), "w", encoding="utf-8") as handle:
                handle.write('let token = "x";\n/* unfinished comment\n')
            run = an.build_sarif(root, an.discover(root, an.DEFAULT_PATTERNS))["runs"][0]

        finding = run["results"][0]
        note = run["invocations"][0]["toolExecutionNotifications"][0]
        expected = "src/caf%C3%A9%20%2350%25.rt"
        for item in (finding, note):
            with self.subTest(message=item["message"]["text"]):
                self.assertEqual(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], expected)
        self.assertIn(f"src/{name}", note["message"]["text"])

    def test_identical_findings_on_different_lines_get_distinct_fingerprints(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "two.rt"), "w", encoding="utf-8") as handle:
                handle.write('let token = "a";\nlet token = "a";\n')
            run = an.build_sarif(root, an.discover(root, an.DEFAULT_PATTERNS))["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        hashes = {r["partialFingerprints"]["findingHash/v1"] for r in run["results"]}
        self.assertEqual(len(hashes), 2)

    def test_a_first_finding_hashes_rule_file_and_message(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "one.rt"), "w", encoding="utf-8") as handle:
                handle.write('let token = "a";\n')
            run = an.build_sarif(root, an.discover(root, an.DEFAULT_PATTERNS))["runs"][0]
        expected = hashlib.sha256(b"literal-secret|one.rt|'token' is assigned a string literal.").hexdigest()
        self.assertEqual(run["results"][0]["partialFingerprints"]["findingHash/v1"], expected)

    def test_build_files_are_discovered_by_default(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "a"))
            for rel in ("a/BUILD.bazel", "BUILD", "a/other.bzl"):
                with open(os.path.join(root, rel), "w", encoding="utf-8") as handle:
                    handle.write("")
            self.assertEqual(an.discover(root, an.DEFAULT_PATTERNS), ["BUILD", "a/BUILD.bazel"])

    def test_end_to_end_writes_valid_sarif_shape(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        path = os.path.join(out, "r.sarif")
        self.assertEqual(an.main(["--root", FIXTURES, "--output", path]), 0)
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
        run = doc["runs"][0]
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(run["tool"]["driver"]["name"], "codeql-rattle")
        self.assertEqual({r["ruleId"] for r in run["results"]}, set(an.ALL_RULES))
        for result in run["results"]:
            self.assertIn("findingHash/v1", result["partialFingerprints"])
            self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_fail_on_findings_exits_nonzero(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        code = an.main(["--root", os.path.join(FIXTURES, "bad"), "--output", os.path.join(out, "x.sarif"), "--fail-on-findings"])
        self.assertEqual(code, 1)

    def test_clean_tree_exits_zero_even_with_fail_flag(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        code = an.main(["--root", os.path.join(FIXTURES, "good"), "--output", os.path.join(out, "x.sarif"), "--fail-on-findings"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
