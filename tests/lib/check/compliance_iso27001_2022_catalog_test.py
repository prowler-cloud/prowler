"""Integrity invariants for the full ISO/IEC 27001:2022 compliance catalogs."""

import json
import os
from collections import defaultdict

import pytest

COMPLIANCE_DIR = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "prowler", "compliance")
)

FULL_ISO27001_2022_PROVIDERS = ("aws", "azure", "gcp", "kubernetes", "nhn")

EXPECTED_ANNEX_A_IDS = (
    [f"A.5.{i}" for i in range(1, 38)]
    + [f"A.6.{i}" for i in range(1, 9)]
    + [f"A.7.{i}" for i in range(1, 15)]
    + [f"A.8.{i}" for i in range(1, 35)]
)


def _load_iso27001_2022(provider: str) -> dict:
    path = os.path.join(COMPLIANCE_DIR, provider, f"iso27001_2022_{provider}.json")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


@pytest.mark.parametrize("provider", FULL_ISO27001_2022_PROVIDERS)
class TestIso270012022CatalogIntegrity:
    def test_contains_all_93_annex_a_controls(self, provider):
        catalog = _load_iso27001_2022(provider)
        ids = [req["Id"] for req in catalog["Requirements"]]

        assert len(ids) == 93
        assert ids == EXPECTED_ANNEX_A_IDS

    def test_descriptions_and_summaries_are_unique(self, provider):
        catalog = _load_iso27001_2022(provider)
        by_description: dict[str, list[str]] = defaultdict(list)
        by_summary: dict[str, list[str]] = defaultdict(list)

        for req in catalog["Requirements"]:
            by_description[req["Description"]].append(req["Id"])
            for attr in req["Attributes"]:
                by_summary[attr["Check_Summary"]].append(req["Id"])

        dup_descriptions = [ids for ids in by_description.values() if len(ids) > 1]
        dup_summaries = [ids for ids in by_summary.values() if len(ids) > 1]

        assert not dup_descriptions, (
            f"Duplicate descriptions in {provider}: {dup_descriptions}"
        )
        assert not dup_summaries, (
            f"Duplicate check summaries in {provider}: {dup_summaries}"
        )

    def test_a821_a822_and_a828_controls(self, provider):
        catalog = _load_iso27001_2022(provider)
        by_id = {req["Id"]: req for req in catalog["Requirements"]}

        a821 = by_id["A.8.21"]
        assert a821["Name"] == "Security of Network Services"
        assert "network services" in a821["Description"].lower()
        assert len(a821["Attributes"]) == 1
        assert a821["Attributes"][0]["Objetive_ID"] == "A.8.21"
        assert a821["Attributes"][0]["Objetive_Name"] == "Security of Network Services"
        assert a821["Attributes"][0]["Check_Summary"] == a821["Description"]

        a822 = by_id["A.8.22"]
        assert a822["Name"] == "Segregation of Networks"
        assert "segregated" in a822["Description"].lower()
        assert len(a822["Attributes"]) == 1
        assert a822["Attributes"][0]["Category"] == "A.8 Technological controls"
        assert a822["Attributes"][0]["Objetive_ID"] == "A.8.22"
        assert a822["Attributes"][0]["Objetive_Name"] == "Segregation of Networks"
        assert a822["Attributes"][0]["Check_Summary"] == a822["Description"]

        a828 = by_id["A.8.28"]
        assert a828["Name"] == "Secure Coding"
        assert "secure coding" in a828["Description"].lower()
        assert len(a828["Attributes"]) == 1
        assert a828["Attributes"][0]["Category"] == "A.8 Technological controls"
        assert a828["Attributes"][0]["Objetive_ID"] == "A.8.28"
        assert a828["Attributes"][0]["Objetive_Name"] == "Secure Coding"
        assert a828["Attributes"][0]["Check_Summary"] == a828["Description"]
        assert isinstance(a828["Checks"], list)
