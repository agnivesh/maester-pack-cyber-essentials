"""Generate the pack's Cyber Essentials framework files from build/data/mapping.csv.

The framework files hold identifiers and facts only. Question and test-case text from the
NCSC is not copied, as Maester asks of benchmark catalogues.
"""

import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAPPING = ROOT / "build" / "data" / "mapping.csv"
FRAMEWORK_DIR = ROOT / "pack" / "tests" / "frameworks"

CE_KEY = "ncsc-cyber-essentials"
CE_PLUS_KEY = "ncsc-cyber-essentials-plus"
CE_VERSION = "3.3"
CE_PLUS_VERSION = "3.2"

# The NCSC assessment questions say a "No" to these questions fails the assessment.
AUTO_FAIL = frozenset({"A6.4", "A6.5", "A7.15", "A7.16", "A7.17"})

COVERAGE = {"E": "Enforced", "V": "Evidenced", "P": "Partial", "O": "Outside"}

# Mapping row ID -> sub-test ID in the CE+ test specification v3.2. CP-SCOPE is sampling
# guidance, not a sub-test, so it has no requirement.
CE_PLUS_TESTS = {
    "CP-1": ("1.1", "1 Remote vulnerability assessment"),
    "CP-2": ("2.1", "2 Patching"),
    "CP-3.1": ("3.1", "3 Malware protection"),
    "CP-3.1.1": ("3.1.1", "3 Malware protection"),
    "CP-3.1.2": ("3.1.2", "3 Malware protection"),
    "CP-3.1.3": ("3.1.3", "3 Malware protection"),
    "CP-3.2": ("3.2", "3 Malware protection"),
    "CP-4": ("4.1", "4 Multi-factor authentication"),
    "CP-5": ("5.1", "5 Account separation"),
}

QUESTION_ID = re.compile(r"^A[1-8](\.\d+){1,2}$")


def read_rows(path: Path) -> list[dict[str, str]]:
    """Read the mapping, failing with the path when it is missing."""
    if not path.is_file():
        sys.exit(f"Mapping not found: {path}. Restore build/data/mapping.csv from the repository.")
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def section_label(section: str) -> str:
    """Turn 'A7 — User access control' into 'A7 User access control'."""
    code, _, name = section.partition("—")
    return f"{code.strip()} {name.strip()}"


def ce_plus_links(rows: list[dict[str, str]]) -> dict[str, list[str]]:
    """Map each assessment question to the CE+ sub-tests whose mapping row names it."""
    links: dict[str, list[str]] = {}
    for row in rows:
        test = CE_PLUS_TESTS.get(row["ID"])
        if row["Type"] != "CE+" or test is None:
            continue
        for question in re.split(r",\s*", row["Question / CE Clause"]):
            links.setdefault(question.strip(), []).append(f"{CE_PLUS_KEY}:{test[0]}")
    return links


def question_requirements(rows: list[dict[str, str]]) -> list[dict[str, object]]:
    """Build one requirement per assessment question, in question order."""
    links = ce_plus_links(rows)
    requirements = []
    for row in rows:
        if row["Type"] != "Question":
            continue
        question = row["ID"]
        if not QUESTION_ID.match(question):
            sys.exit(f"Unexpected assessment question ID '{question}' in {MAPPING}.")
        if row["Coverage"] not in COVERAGE:
            sys.exit(f"Unknown coverage code '{row['Coverage']}' for {question} in {MAPPING}.")
        requirement: dict[str, object] = {
            "Id": question,
            "Section": section_label(row["Section"]),
            "AutoFail": question in AUTO_FAIL,
            "Coverage": COVERAGE[row["Coverage"]],
        }
        if question in links:
            requirement["Related"] = sorted(set(links[question]))
        requirements.append(requirement)
    return requirements


def check_requirements(requirements: list[dict[str, object]]) -> None:
    """Fail when IDs repeat or an automatic-fail question is missing."""
    ids = [str(r["Id"]) for r in requirements]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        sys.exit(f"Assessment question IDs listed more than once: {', '.join(repeated)}.")
    missing = sorted(AUTO_FAIL - set(ids))
    if missing:
        sys.exit(f"Automatic-fail questions missing from the mapping: {', '.join(missing)}.")


def ce_framework(rows: list[dict[str, str]]) -> dict[str, object]:
    """Build the Cyber Essentials framework: one requirement per assessment question."""
    requirements = question_requirements(rows)
    check_requirements(requirements)
    return {
        "Framework": CE_KEY,
        "Name": "Cyber Essentials",
        "Version": CE_VERSION,
        "Url": "https://www.ncsc.gov.uk/cyberessentials/resources",
        "Note": (
            "Requirements are the NCSC Cyber Essentials assessment questions for requirements "
            "v3.3, by ID only. Section is the question's part of the set. AutoFail marks "
            "questions where a 'No' fails the assessment. Coverage is how far a Microsoft 365 "
            "tenant can evidence the question: Enforced, Evidenced, Partial or Outside. "
            "Related names the CE+ sub-tests that verify the question. The question set is "
            "published for the NCSC by its Cyber Essentials Delivery Partner, IASME."
        ),
        "Requirements": requirements,
    }


def ce_plus_framework() -> dict[str, object]:
    """Build the Cyber Essentials Plus framework: one requirement per sub-test."""
    requirements = [
        {"Id": test_id, "Section": section} for test_id, section in CE_PLUS_TESTS.values()
    ]
    return {
        "Framework": CE_PLUS_KEY,
        "Name": "Cyber Essentials Plus",
        "Version": CE_PLUS_VERSION,
        "Url": "https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf",
        "Note": (
            "Requirements are the sub-tests of the NCSC Cyber Essentials Plus test "
            "specification v3.2, by ID only. The assessor runs these tests; tenant checks "
            "mapped here show readiness, not a CE+ result."
        ),
        "Requirements": requirements,
    }


def write_json(path: Path, data: dict[str, object]) -> None:
    """Write JSON with a trailing newline so the output is stable under git."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    """Write both framework files."""
    rows = read_rows(MAPPING)
    write_json(FRAMEWORK_DIR / f"{CE_KEY}.json", ce_framework(rows))
    write_json(FRAMEWORK_DIR / f"{CE_PLUS_KEY}.json", ce_plus_framework())


if __name__ == "__main__":
    main()
