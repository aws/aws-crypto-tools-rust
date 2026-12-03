#!/usr/bin/env python3
# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the `source`, `model` and `documented` fields on findings.

Run: python3 scripts/smithy-conformance/test_locate.py

A tiny hand-written rustdoc JSON crate goes through rust_surface.walk, which
records each item's span; locate.annotate then turns findings about those
items into repo lines. A small Smithy file in a temp dir stands in for a model
repo checkout.
"""

import json
import os
import tempfile
import unittest

from check import Finding
from locate import ModelFiles, annotate, shape_text, source_of
from model import Model
from rust_surface import walk


def span(line, end):
    return {"filename": "src/keyring.rs", "begin": [line, 1], "end": [end, 2]}


def item(name, inner, line, end, **kw):
    return dict({"name": name, "crate_id": 0, "visibility": "public", "attrs": [], "docs": None,
                 "inner": inner, "span": span(line, end)}, **kw)


FN = {"function": {"sig": {"inputs": [["self", {"borrowed_ref": {"is_mutable": False,
                                                                   "type": {"generic": "Self"}}}]],
                           "output": None},
                   "generics": {"params": []}, "header": {"is_const": False, "is_async": False},
                   "has_body": True}}

# Crate `c`: `pub struct KeyringBuilder` (lines 10-12) with `fn kms_key_id(&self)`
# (line 20) and `pub enum Mode { Strict }` (lines 30-33, variant on line 31).
DOC = {
    "format_version": 61,
    "root": 0,
    "paths": {"1": {"path": ["c", "KeyringBuilder"], "kind": "struct"},
              "3": {"path": ["c", "Mode"], "kind": "enum"}},
    "index": {
        "0": item("c", {"module": {"items": [1, 3]}}, 1, 40),
        "1": item("KeyringBuilder", {"struct": {"kind": {"plain": {"fields": []}}, "impls": [2]}}, 10, 12),
        "2": item(None, {"impl": {"trait": None, "items": [4], "blanket_impl": None, "is_synthetic": False}},
                  15, 25),
        "4": item("kms_key_id", FN, 20, 22),
        "3": item("Mode", {"enum": {"variants": [5], "impls": []}}, 30, 33),
        "5": item("Strict", {"variant": {"kind": "plain"}}, 31, 31),
    },
}

SMITHY = """$version: "2"
namespace aws.cryptography.materialProviders

structure CreateKeyringInput {
  @required
  kmsKeyId: String,
  grantTokens: GrantTokenList
}
"""

AST = {"shapes": {
    "aws.cryptography.materialProviders#CreateKeyringInput": {
        "type": "structure",
        "members": {"kmsKeyId": {"target": "smithy.api#String", "traits": {"smithy.api#required": {}}},
                    "grantTokens": {"target": "aws.cryptography.materialProviders#GrantTokenList"}}},
    "aws.cryptography.materialProviders#GrantTokenList": {
        "type": "list", "member": {"target": "smithy.api#String"}},
}}


def surfaces():
    s = walk(json.loads(json.dumps(DOC)), lambda name: "mpl/" + name)
    return {"mpl": s}


def finding(check, subject, rust_type, rust_member, **kw):
    f = Finding(check, subject, "msg", where="c::KeyringBuilder", rust_type=rust_type, rust_member=rust_member)
    f.crates = {"mpl"}
    f.deviation = None
    for k, v in kw.items():
        setattr(f, k, v)
    return f


class SourceTest(unittest.TestCase):
    def test_walk_records_spans_as_repo_paths(self):
        t = surfaces()["mpl"]["types"]["c::KeyringBuilder"]
        self.assertEqual(t["span"], {"file": "mpl/src/keyring.rs", "line": 10, "end_line": 12})
        self.assertEqual(t["methods"][0]["span"]["line"], 20)

    def test_a_span_outside_the_repo_is_dropped(self):
        s = walk(json.loads(json.dumps(DOC)), lambda name: None)
        self.assertIsNone(s["types"]["c::KeyringBuilder"]["span"])

    def test_member_finding_points_at_the_method(self):
        f = finding("setter_type", "materialProviders#CreateKeyringInput$kmsKeyId#kms_key_id",
                    "KeyringBuilder", "kms_key_id")
        self.assertEqual(source_of(f, surfaces()), {"file": "mpl/src/keyring.rs", "line": 20, "end_line": 22})

    def test_missing_member_points_at_its_type(self):
        f = finding("builder_method_missing", "materialProviders#CreateKeyringInput$kmsKeyId#get_kms_key_id",
                    "KeyringBuilder", "get_kms_key_id")
        self.assertEqual(source_of(f, surfaces())["line"], 10)

    def test_variant_finding_points_at_the_variant(self):
        f = finding("lint.variant_payload", "c::Mode::Strict", "Mode", "Strict")
        f.where = "c::Mode"
        self.assertEqual(source_of(f, surfaces())["line"], 31)

    def test_missing_type_has_no_source(self):
        f = finding("type_missing", "materialProviders#Nope", "Nope", "")
        f.where = ""
        self.assertIsNone(source_of(f, surfaces()))


class ModelAndDocumentedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        os.makedirs(os.path.join(d, "Model"))
        with open(os.path.join(d, "Model", "keyrings.smithy"), "w") as fh:
            fh.write(SMITHY)
        with open(os.path.join(d, "ast.json"), "w") as fh:
            json.dump(AST, fh)
        self.model = Model(os.path.join(d, "ast.json"))
        self.files = ModelFiles([("https://github.com/x/mpl", "abc123", d, ["Model"])])

    def tearDown(self):
        self.tmp.cleanup()

    def test_shape_text_shows_only_the_member(self):
        sid = "aws.cryptography.materialProviders#CreateKeyringInput"
        self.assertEqual(shape_text(self.model, sid, "grantTokens"),
                         "structure CreateKeyringInput {\n  grantTokens: GrantTokenList\n}")
        self.assertEqual(shape_text(self.model, sid),
                         "structure CreateKeyringInput {\n  @required kmsKeyId: String\n"
                         "  grantTokens: GrantTokenList\n}")

    def test_annotate_sets_all_three_fields(self):
        accepted = finding("setter_type", "materialProviders#CreateKeyringInput$kmsKeyId#kms_key_id",
                           "KeyringBuilder", "kms_key_id", deviation="setter_type:*")
        open_ = finding("builder_method_missing",
                        "materialProviders#CreateKeyringInput$grantTokens#get_grant_tokens",
                        "KeyringBuilder", "get_grant_tokens")
        deviations = [{"id": "setter_type:*", "reason": "r", "what_differs": "w", "later": "breaking",
                       "observed": "ignored"}]
        annotate([accepted, open_], surfaces(), self.model, self.files, deviations)
        self.assertEqual(accepted.documented, {"reason": "r", "what_differs": "w", "later": "breaking"})
        self.assertFalse(hasattr(open_, "documented"))
        self.assertEqual(open_.model, {
            "shape": "structure CreateKeyringInput {\n  grantTokens: GrantTokenList\n}",
            "repo": "https://github.com/x/mpl", "ref": "abc123", "file": "Model/keyrings.smithy", "line": 7})
        self.assertEqual(accepted.model["line"], 6)
        self.assertEqual(open_.source["line"], 10)

    def test_lint_findings_get_no_model(self):
        f = finding("lint.debug", "c::KeyringBuilder", "KeyringBuilder", "")
        annotate([f], surfaces(), self.model, self.files, [])
        self.assertFalse(hasattr(f, "model"))
        self.assertEqual(f.source["line"], 10)


if __name__ == "__main__":
    unittest.main()
