"""Zero network — test openapi_spec_audit (OpenAPI 3.x anti-pattern audit).

Fixtures are built inline from the OpenAPI 3.x JSON structure; check behaviour
is tested against the source's anti-pattern table (additionalProperties/maxLength/
pattern/enum/password-TLS/error-schema/readOnly) + a fail-closed container.
No network requests.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for sub in ("tools",):
    sys.path.insert(0, str(ROOT / sub))

import openapi_spec_audit as osa  # noqa: E402

TOOL = ROOT / "tools" / "openapi_spec_audit.py"


def _spec(**over: object) -> dict:
    """A minimal 'good' spec: https, auth declared, tight schemas."""
    base: dict = {
        "openapi": "3.1.0",
        "info": {"title": "t", "version": "1.0"},
        "servers": [{"url": "https://api.example.com"}],
        "components": {"securitySchemes": {"bearer": {"type": "http",
                                                      "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {
            "/v1/items": {
                "post": {
                    "requestBody": {"content": {"application/json": {
                        "schema": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "name": {"type": "string", "maxLength": 8,
                                         "pattern": "^[a-z]+$"},
                                "kind": {"type": "string",
                                         "enum": ["a", "b"]},
                            },
                        }}}},
                    "responses": {
                        "200": {"description": "ok"},
                        "400": {"description": "bad", "content": {
                            "application/json": {"schema": {
                                "type": "object"}}}},
                    },
                },
            },
        },
    }
    base.update(over)
    return base


class TestFailClosed(unittest.TestCase):
    """Invalid container -> ValueError / exit 2, not 'clean'."""

    def test_openapi_v2_rejected(self):
        with self.assertRaises(ValueError):
            osa.audit_spec({"swagger": "2.0", "paths": {"/x": {}}})

    def test_empty_paths_rejected(self):
        with self.assertRaises(ValueError):
            osa.audit_spec({"openapi": "3.1.0", "paths": {}})

    def test_paths_non_object_rejected(self):
        with self.assertRaises(ValueError):
            osa.audit_spec({"openapi": "3.1.0", "paths": []})

    def test_not_json_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "spec.json"
            p.write_text("not json {", encoding="utf-8")
            r = subprocess.run([sys.executable, str(TOOL), "--spec", str(p)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)

    def test_missing_file_exit_2(self):
        r = subprocess.run(
            [sys.executable, str(TOOL), "--spec", "MISSING-xyz.json"],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


class TestAuthChecks(unittest.TestCase):
    def test_good_spec_clean(self):
        findings, summary, notes = osa.audit_spec(_spec())
        self.assertEqual(findings, [])
        self.assertEqual(summary["operations"], 1)
        self.assertEqual(notes, [])

    def test_no_auth_at_all_high(self):
        spec = _spec()
        spec.pop("components")
        spec.pop("security")
        findings, _, _ = osa.audit_spec(spec)
        self.assertEqual([f["check"] for f in findings],
                         ["no-auth-defined"])

    def test_scheme_present_but_operation_without_security(self):
        spec = _spec()
        spec["security"] = []  # explicitly empty global
        findings, _, _ = osa.audit_spec(spec)
        self.assertEqual([f["check"] for f in findings],
                         ["op-no-security"])
        self.assertEqual(findings[0]["severity"], "high")


class TestServerChecks(unittest.TestCase):
    def test_server_http_non_local_medium(self):
        spec = _spec(servers=[{"url": "http://api.example.com"}])
        findings, _, notes = osa.audit_spec(spec)
        checks = [f["check"] for f in findings]
        self.assertIn("server-url-http", checks)
        self.assertEqual(notes, [])

    def test_local_http_server_filtered(self):
        spec = _spec(servers=[{"url": "http://localhost:3000"}])
        findings, _, notes = osa.audit_spec(spec)
        self.assertNotIn("server-url-http", [f["check"] for f in findings])
        self.assertTrue(any("local" in n for n in notes))

    def test_password_http_high_https_not(self):
        prop = {"password": {"type": "string", "format": "password"}}
        def _mk(url: str) -> dict:
            return _spec(servers=[{"url": url}], paths={
                "/login": {"post": {
                    "requestBody": {"content": {"application/json": {
                        "schema": {"type": "object",
                                   "properties": prop}}}},
                    "responses": {"200": {"description": "ok"}}}}})
        f_http, _, _ = osa.audit_spec(_mk("http://api.example.com"))
        self.assertIn("password-no-tls", [x["check"] for x in f_http])
        self.assertEqual([x["severity"] for x in f_http
                          if x["check"] == "password-no-tls"], ["high"])
        f_https, _, _ = osa.audit_spec(_mk("https://api.example.com"))
        self.assertNotIn("password-no-tls", [x["check"] for x in f_https])


class TestRequestBodyChecks(unittest.TestCase):
    def _body(self, schema: dict) -> dict:
        return _spec(paths={"/v1/x": {"post": {
            "requestBody": {"content": {"application/json": {
                "schema": schema}}},
            "responses": {"200": {"description": "ok"}}}}})

    def test_explicit_additional_true_medium(self):
        sch = {"type": "object", "additionalProperties": True,
               "properties": {"a": {"type": "string", "maxLength": 4}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-props", "req-string-nopattern"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_additional_default_only_top_level_info(self):
        sch = {"type": "object", "properties": {"a": {
            "type": "object", "properties": {"b": {"type": "string",
                                                   "maxLength": 4}}}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        # a nested object without additionalProperties does NOT get the default finding
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-deflt", "req-string-nopattern"])

    def test_string_without_maxlength_medium(self):
        sch = {"type": "object", "properties": {
            "a": {"type": "string"}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-deflt", "req-string-nomax",
                          "req-string-nopattern"])

    def test_format_and_enum_filter(self):
        sch = {"type": "object", "properties": {
            "d": {"type": "string", "format": "date-time"},
            "e": {"type": "string", "enum": ["x"]}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        # format/enum filtered; the top-level object still gets the default check
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-deflt"])

    def test_fixedvocab_without_enum_info(self):
        sch = {"type": "object", "properties": {
            "status": {"type": "string", "maxLength": 4}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-deflt", "req-fixedvocab-noenum",
                          "req-string-nopattern"])

    def test_read_only_medium(self):
        sch = {"type": "object", "properties": {
            "id": {"type": "string", "readOnly": True, "maxLength": 4,
                   "pattern": "^[a-z]+$"}}}
        findings, _, _ = osa.audit_spec(self._body(sch))
        self.assertEqual([f["check"] for f in findings],
                         ["req-additional-deflt", "req-read-only"])

    def test_ref_resolved_and_cycle_safe(self):
        spec = _spec()
        spec["components"]["schemas"] = {
            "Pet": {"type": "object",
                    "additionalProperties": True,
                    "properties": {"friend": {"$ref": "#/components/"
                                                     "schemas/Pet"}}}}
        spec["paths"] = {"/v1/pet": {"post": {
            "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Pet"}}}},
            "responses": {"200": {"description": "ok"}}}}}
        findings, _, _ = osa.audit_spec(spec)
        self.assertIn("req-additional-props", [f["check"] for f in findings])

    def test_external_ref_recorded_in_notes(self):
        spec = _spec()
        spec["paths"] = {"/v1/x": {"post": {
            "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "https://other.example/x.json"}}}},
            "responses": {"200": {"description": "ok"}}}}}
        findings, _, notes = osa.audit_spec(spec)
        self.assertEqual(findings, [])
        self.assertTrue(any("not resolved" in n for n in notes))


class TestResponseChecks(unittest.TestCase):
    def test_error_without_schema_info(self):
        spec = _spec()
        spec["paths"] = {"/v1/x": {"get": {"responses": {
            "404": {"description": "no"},
            "5XX": {"description": "no"},
            "200": {"description": "ok", "content": {"application/json": {
                "schema": {"type": "object"}}}},
        }}}}
        findings, summary, _ = osa.audit_spec(spec)
        self.assertEqual([f["check"] for f in findings],
                         ["resp-error-noschema", "resp-error-noschema"])
        self.assertEqual(summary["error_responses"], 2)
        self.assertEqual(summary["error_responses_noschema"], 2)

    def test_2xx_not_checked(self):
        spec = _spec()
        spec["paths"] = {"/v1/x": {"get": {"responses": {
            "200": {"description": "ok"}}}}}
        findings, _, _ = osa.audit_spec(spec)
        self.assertEqual(findings, [])


class TestCli(unittest.TestCase):
    def test_exit_0_clean_and_exit_1_with_finding(self):
        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "clean.json"
            clean.write_text(json.dumps(_spec()), encoding="utf-8")
            r0 = subprocess.run([sys.executable, str(TOOL), "--spec",
                                 str(clean)], capture_output=True, text=True)
            self.assertEqual(r0.returncode, 0)

            bad = _spec()
            bad.pop("components")
            bad.pop("security")
            fp = Path(td) / "bad.json"
            fp.write_text(json.dumps(bad), encoding="utf-8")
            r1 = subprocess.run([sys.executable, str(TOOL), "--spec",
                                 str(fp)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 1)
            self.assertIn("no-auth-defined", r1.stdout)

    def test_fail_on_medium_ignores_info(self):
        with tempfile.TemporaryDirectory() as td:
            sch = _spec()
            sch["paths"]["/v1/items"]["post"]["requestBody"]["content"][
                "application/json"]["schema"]["properties"]["extra"] = {
                "type": "string", "maxLength": 4}
            fp = Path(td) / "spec.json"
            fp.write_text(json.dumps(sch), encoding="utf-8")
            r = subprocess.run([sys.executable, str(TOOL), "--spec",
                                str(fp), "--fail-on", "medium"],
                               capture_output=True, text=True)
            # info findings only (nopattern) -> does not trigger exit 1
            self.assertEqual(r.returncode, 0)

    def test_json_output_stored(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            fp = Path(td) / "spec.json"
            fp.write_text(json.dumps(_spec()), encoding="utf-8")
            r = subprocess.run([sys.executable, str(TOOL), "--spec",
                                str(fp), "--json", str(out)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["kind"], "openapi-spec-audit")
            self.assertIn("summary", doc)


if __name__ == "__main__":
    unittest.main()
