import csv
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "generate_frameworks", Path(__file__).resolve().parent.parent / "generate_frameworks.py"
)
gen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen)

FIELDS = [
    "Type",
    "Section",
    "ID",
    "Requirement or Control",
    "Question / CE Clause",
    "M365 Controls",
    "Coverage",
    "Configure / Evidence",
    "Gap / Limit",
]


def row(kind, ident, section="A7 — User access control", clause="", coverage="P"):
    return {
        "Type": kind,
        "Section": section,
        "ID": ident,
        "Requirement or Control": "",
        "Question / CE Clause": clause,
        "M365 Controls": "",
        "Coverage": coverage,
        "Configure / Evidence": "",
        "Gap / Limit": "",
    }


def auto_fail_rows():
    return [row("Question", q) for q in sorted(gen.AUTO_FAIL)]


def test_real_mapping_builds_every_question():
    framework = gen.ce_framework(gen.read_rows(gen.MAPPING))
    ids = [r["Id"] for r in framework["Requirements"]]
    assert len(ids) == len(set(ids)) == 106
    assert {r["Id"] for r in framework["Requirements"] if r["AutoFail"]} == gen.AUTO_FAIL


def test_real_mapping_links_mfa_questions_to_ce_plus_4_1():
    framework = gen.ce_framework(gen.read_rows(gen.MAPPING))
    by_id = {r["Id"]: r for r in framework["Requirements"]}
    assert "ncsc-cyber-essentials-plus:4.1" in by_id["A7.17"]["Related"]
    assert "Related" not in by_id["A1.1"]


def test_every_related_reference_resolves_to_a_ce_plus_requirement():
    plus_ids = {r["Id"] for r in gen.ce_plus_framework()["Requirements"]}
    framework = gen.ce_framework(gen.read_rows(gen.MAPPING))
    for requirement in framework["Requirements"]:
        for ref in requirement.get("Related", []):
            key, _, ident = ref.partition(":")
            assert key == gen.CE_PLUS_KEY
            assert ident in plus_ids


def test_section_label_drops_the_dash():
    assert gen.section_label("A7 — User access control") == "A7 User access control"


def test_missing_auto_fail_question_stops_the_build():
    rows = [r for r in auto_fail_rows() if r["ID"] != "A7.17"]
    with pytest.raises(SystemExit, match=r"A7\.17"):
        gen.ce_framework(rows)


def test_repeated_question_stops_the_build():
    with pytest.raises(SystemExit, match="more than once"):
        gen.ce_framework([*auto_fail_rows(), row("Question", "A6.4")])


def test_unknown_coverage_code_stops_the_build():
    with pytest.raises(SystemExit, match="coverage code"):
        gen.ce_framework([*auto_fail_rows(), row("Question", "A5.1", coverage="X")])


def test_malformed_question_id_stops_the_build():
    with pytest.raises(SystemExit, match="Unexpected assessment question ID"):
        gen.ce_framework([*auto_fail_rows(), row("Question", "B7.1")])


def test_missing_mapping_file_names_the_path(tmp_path):
    with pytest.raises(SystemExit, match="Mapping not found"):
        gen.read_rows(tmp_path / "absent.csv")


def test_ce_plus_scope_row_is_not_a_requirement(tmp_path):
    path = tmp_path / "m.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerow(row("CE+", "CP-SCOPE", section="Scope", clause="A7.17"))
    links = gen.ce_plus_links(gen.read_rows(path))
    assert links == {}
