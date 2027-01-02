import re
from types import SimpleNamespace

from prowler.lib.outputs.compliance.kisa_ismsp.kisa_ismsp import get_kisa_ismsp_table

# Real framework keys follow <framework>_<version>_<provider> with underscores.
COMPLIANCE_FRAMEWORK = "kisa_isms_p_2023_aws"
KOREAN_COMPLIANCE_FRAMEWORK = "kisa_isms_p_2023_korean_aws"


def _make_finding(check_id, status="PASS", muted=False):
    return SimpleNamespace(
        check_metadata=SimpleNamespace(CheckID=check_id),
        status=status,
        muted=muted,
    )


def _make_compliance(provider, sections, framework="KISA-ISMS-P", version="2023"):
    """Build a per-check compliance covering the given sections."""
    return SimpleNamespace(
        Framework=framework,
        Version=version,
        Provider=provider,
        Requirements=[
            SimpleNamespace(Attributes=[SimpleNamespace(Section=section)])
            for section in sections
        ],
    )


class TestKISAISMSPTable:
    """Verify multi-section counting and provider-column attribution for the KISA ISMS-P compliance table."""

    def test_multi_section_fail_not_undercounted(self, capsys, tmp_path):
        """A single FAIL check mapped to several sections must show FAIL(1) in
        every section, not just the first one seen."""
        bulk_metadata = {
            "check_a": SimpleNamespace(
                Compliance=[_make_compliance("aws", ["IAM", "Logging"])]
            ),
            "check_b": SimpleNamespace(Compliance=[_make_compliance("aws", ["IAM"])]),
        }
        findings = [
            _make_finding("check_a", "FAIL"),
            _make_finding("check_b", "PASS"),
        ]

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        captured = capsys.readouterr()
        # Both IAM and Logging must report FAIL(1); before the fix Logging was
        # undercounted because the per-section count was gated by the global
        # dedup list.
        assert captured.out.count("FAIL(1)") == 2

    def test_multi_section_muted_not_undercounted(self, capsys, tmp_path):
        """A single MUTED check mapped to several sections must increase the
        per-section Muted count in every section, not only the first one."""
        bulk_metadata = {
            "check_a": SimpleNamespace(
                Compliance=[_make_compliance("aws", ["IAM", "Logging"])]
            ),
            "check_b": SimpleNamespace(Compliance=[_make_compliance("aws", ["IAM"])]),
        }
        findings = [
            _make_finding("check_a", "FAIL", muted=True),
            # A real FAIL is needed so the results table is rendered at all.
            _make_finding("check_b", "FAIL"),
        ]

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        captured = capsys.readouterr()
        plain = re.sub(r"\x1b\[[0-9;]*m", "", captured.out)
        # The muted check belongs to both IAM and Logging, so the Muted column
        # must read 1 in both rows.
        muted_cells = re.findall(r"│\s*1\s*│\s*$", plain, flags=re.MULTILINE)
        assert len(muted_cells) == 2

    def test_provider_column_not_leaked_from_other_framework(self, capsys, tmp_path):
        """The Provider column must come from the matched KISA compliance, never
        from a different framework that happens to be the last entry in the
        check's compliance list."""
        bulk_metadata = {
            "check_a": SimpleNamespace(
                Compliance=[
                    _make_compliance("aws", ["IAM"]),
                    _make_compliance(
                        "leaked_provider", ["Other"], framework="OtherFramework"
                    ),
                ]
            ),
            "check_b": SimpleNamespace(
                Compliance=[
                    _make_compliance("aws", ["IAM"]),
                    _make_compliance(
                        "leaked_provider", ["Other"], framework="OtherFramework"
                    ),
                ]
            ),
        }
        findings = [
            _make_finding("check_a", "FAIL"),
            _make_finding("check_b", "PASS"),
        ]

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        captured = capsys.readouterr()
        assert "aws" in captured.out
        # The provider of the unrelated trailing framework must NOT leak into
        # the rendered table.
        assert "leaked_provider" not in captured.out

    def _build_bilingual_fixture(self):
        """Build checks mapped to both English (2023) and Korean (2023-korean) KISA."""
        bulk_metadata = {
            "bedrock_model_invocation_logging_enabled": SimpleNamespace(
                Compliance=[
                    _make_compliance(
                        "AWS",
                        [
                            "2.9.4 Log and Access Record Management",
                            "2.10.2 Cloud Security",
                        ],
                        version="2023",
                    ),
                    _make_compliance(
                        "AWS",
                        [
                            "2.9.4 로그 및 접속기록 관리",
                            "2.10.2 클라우드 보안",
                        ],
                        version="2023-korean",
                    ),
                ]
            ),
            "rds_instance_copy_tags_to_snapshots": SimpleNamespace(
                Compliance=[
                    _make_compliance(
                        "AWS",
                        ["2.1.3 Management of Information Assets"],
                        version="2023",
                    ),
                    _make_compliance(
                        "AWS",
                        ["2.1.3 정보자산 관리"],
                        version="2023-korean",
                    ),
                ]
            ),
            "codeartifact_packages_external_public_publishing_disabled": SimpleNamespace(
                Compliance=[
                    _make_compliance(
                        "AWS",
                        ["2.10.2 Cloud Security"],
                        version="2023",
                    ),
                    _make_compliance(
                        "AWS",
                        [
                            "2.8.5 소스 프로그램 관리",
                            "2.10.2 클라우드 보안",
                        ],
                        version="2023-korean",
                    ),
                ]
            ),
            # Mapped only in the English framework, not in the Korean framework.
            "cloudtrail_bedrock_logging_enabled": SimpleNamespace(
                Compliance=[
                    _make_compliance(
                        "AWS",
                        ["2.9.4 Log and Access Record Management"],
                        version="2023",
                    ),
                ]
            ),
        }
        findings = [
            _make_finding("bedrock_model_invocation_logging_enabled", "PASS"),
            _make_finding("rds_instance_copy_tags_to_snapshots", "PASS"),
            _make_finding(
                "codeartifact_packages_external_public_publishing_disabled", "FAIL"
            ),
            _make_finding("cloudtrail_bedrock_logging_enabled", "FAIL"),
        ]
        return findings, bulk_metadata

    def test_korean_framework_uses_korean_sections_and_totals(self, capsys, tmp_path):
        """Requesting kisa_isms_p_2023_korean_aws must render Korean sections
        and totals without matching the English 2023 framework."""
        findings, bulk_metadata = self._build_bilingual_fixture()

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            KOREAN_COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        plain = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
        assert "33.33% (1) FAIL" in plain
        assert "66.67% (2) PASS" in plain
        assert "0.0% (0) MUTED" in plain
        assert "2.1.3 정보자산 관리" in plain
        assert "2.8.5 소스 프로그램 관리" in plain
        assert "2.9.4 로그 및 접속기록 관리" in plain
        assert "2.10.2 클라우드 보안" in plain
        assert re.search(r"2\.8\.5 소스 프로그램 관리\s*│\s*FAIL\(1\)", plain)
        assert re.search(r"2\.9\.4 로그 및 접속기록 관리\s*│\s*PASS\(1\)", plain)
        assert "2.1.3 Management of Information Assets" not in plain
        assert "2.9.4 Log and Access Record Management" not in plain
        assert "2.10.2 Cloud Security" not in plain

    def test_english_framework_ignores_korean_variant(self, capsys, tmp_path):
        """Requesting kisa_isms_p_2023_aws must render only English sections
        and totals without matching the Korean 2023-korean framework."""
        findings, bulk_metadata = self._build_bilingual_fixture()

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        plain = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
        assert "50.0% (2) FAIL" in plain
        assert "50.0% (2) PASS" in plain
        assert "2.1.3 Management of Information Assets" in plain
        assert "2.9.4 Log and Access Record Management" in plain
        assert "2.10.2 Cloud Security" in plain
        assert "2.1.3 정보자산 관리" not in plain
        assert "2.8.5 소스 프로그램 관리" not in plain

    def test_korean_framework_overview_uses_korean_totals(self, capsys, tmp_path):
        """Overview mode for kisa_isms_p_2023_korean_aws must report only
        Korean framework totals without printing the detailed sections table."""
        findings, bulk_metadata = self._build_bilingual_fixture()

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            KOREAN_COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            True,
        )

        plain = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
        assert "33.33% (1) FAIL" in plain
        assert "66.67% (2) PASS" in plain
        assert "Results:" not in plain

    def test_other_provider_kisa_framework_is_ignored(self, capsys, tmp_path):
        """A KISA compliance entry for another provider must not match an AWS
        framework request."""
        bulk_metadata = {
            "check_a": SimpleNamespace(
                Compliance=[_make_compliance("Azure", ["2.1.3 Azure Section"])]
            ),
            "check_b": SimpleNamespace(
                Compliance=[_make_compliance("Azure", ["2.1.3 Azure Section"])]
            ),
        }
        findings = [
            _make_finding("check_a", "FAIL"),
            _make_finding("check_b", "PASS"),
        ]

        get_kisa_ismsp_table(
            findings,
            bulk_metadata,
            COMPLIANCE_FRAMEWORK,
            "output",
            str(tmp_path),
            False,
        )

        assert capsys.readouterr().out == ""
