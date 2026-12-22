from csv import DictReader, DictWriter
from types import SimpleNamespace

from prowler.lib.check.compliance_models import (
    AttributeMetadata,
    ComplianceFramework,
    OutputFormats,
    OutputsConfig,
    TableConfig,
    UniversalComplianceRequirement,
)
from prowler.lib.outputs.compliance.universal.universal_output import (
    UniversalComplianceOutput,
)


def _make_finding(check_id, status="PASS", compliance_map=None):
    """Create a mock Finding for output tests."""
    finding = SimpleNamespace()
    finding.provider = "aws"
    finding.account_uid = "123456789012"
    finding.account_name = "test-account"
    finding.region = "us-east-1"
    finding.status = status
    finding.status_extended = f"{check_id} is {status}"
    finding.resource_uid = f"arn:aws:iam::123456789012:{check_id}"
    finding.resource_name = check_id
    finding.muted = False
    finding.check_id = check_id
    finding.metadata = SimpleNamespace(
        Provider="aws",
        CheckID=check_id,
        Severity="medium",
    )
    finding.compliance = compliance_map or {}
    return finding


def _make_framework(requirements, attrs_metadata=None, table_config=None):
    return ComplianceFramework(
        framework="TestFW",
        name="Test Framework",
        provider="AWS",
        version="1.0",
        description="Test framework",
        requirements=requirements,
        attributes_metadata=attrs_metadata,
        outputs=OutputsConfig(table_config=table_config) if table_config else None,
    )


class TestDynamicCSVColumns:
    def test_columns_match_metadata(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM", "SubSection": "Auth"},
                checks={"aws": ["check_a"]},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
            AttributeMetadata(key="SubSection", type="str"),
        ]
        fw = _make_framework(reqs, metadata, TableConfig(group_by="Section"))

        findings = [
            _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )

        assert len(output.data) == 1
        row_dict = output.data[0].dict()
        assert "Requirements_Attributes_Section" in row_dict
        assert "Requirements_Attributes_SubSection" in row_dict
        assert row_dict["Requirements_Attributes_Section"] == "IAM"
        assert row_dict["Requirements_Attributes_SubSection"] == "Auth"


class TestManualRequirements:
    def test_manual_status(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
            UniversalComplianceRequirement(
                id="manual-1",
                description="manual check",
                attributes={"Section": "Governance"},
                checks={},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
        ]
        fw = _make_framework(reqs, metadata, TableConfig(group_by="Section"))

        findings = [
            _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )

        # Should have 1 real finding + 1 manual
        assert len(output.data) == 2
        manual_rows = [r for r in output.data if r.dict()["Status"] == "MANUAL"]
        assert len(manual_rows) == 1
        assert manual_rows[0].dict()["Requirements_Id"] == "manual-1"
        assert manual_rows[0].dict()["ResourceId"] == "manual_check"

    def test_include_manual_false_skips_manual_rows(self, tmp_path):
        """``_transform(..., include_manual=False)`` emits finding rows but
        NOT manual requirements. The streaming caller passes ``False`` for
        batches 2..N so manual rows are not duplicated across batches."""
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
            UniversalComplianceRequirement(
                id="manual-1",
                description="manual check",
                attributes={"Section": "Governance"},
                checks={},
            ),
        ]
        metadata = [AttributeMetadata(key="Section", type="str")]
        fw = _make_framework(reqs, metadata, TableConfig(group_by="Section"))
        findings = [_make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]})]

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "t.csv"),
        )
        # __init__ transforms with include_manual=True (default) → manual present
        assert any(r.dict()["Status"] == "MANUAL" for r in output.data)

        # A subsequent batch re-transforms with include_manual=False
        output._data.clear()
        output._transform(findings, fw, "TestFW-1.0", include_manual=False)

        assert len(output.data) == 1  # only the finding row, no manual
        assert all(r.dict()["Status"] != "MANUAL" for r in output.data)


class TestMITREExtraColumns:
    def test_mitre_columns_present(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="T1190",
                description="Exploit",
                attributes={},
                checks={"aws": ["check_a"]},
                tactics=["Initial Access"],
                sub_techniques=[],
                platforms=["IaaS"],
                technique_url="https://attack.mitre.org/techniques/T1190/",
            ),
        ]
        fw = _make_framework(reqs, None, TableConfig(group_by="_Tactics"))

        findings = [
            _make_finding("check_a", "PASS", {"TestFW-1.0": ["T1190"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )

        assert len(output.data) == 1
        row_dict = output.data[0].dict()
        assert "Requirements_Tactics" in row_dict
        assert row_dict["Requirements_Tactics"] == "Initial Access"
        assert "Requirements_TechniqueURL" in row_dict


class TestCSVFileWrite:
    def test_batch_write(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
        ]
        fw = _make_framework(reqs, metadata, TableConfig(group_by="Section"))

        findings = [
            _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )
        output.batch_write_data_to_file()

        # Verify file was created and has content
        with open(filepath, "r") as f:
            content = f.read()
        assert "PROVIDER" in content  # Headers are uppercase
        assert "REQUIREMENTS_ATTRIBUTES_SECTION" in content
        assert "IAM" in content

    def test_batch_write_neutralises_formula_initiators(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
        ]
        fw = _make_framework(reqs, [AttributeMetadata(key="Section", type="str")])

        finding = _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]})
        finding.status_extended = "=cmd"
        finding.resource_name = "-1"
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=[finding], framework=fw, file_path=filepath
        )
        output.batch_write_data_to_file()

        with open(filepath, "r") as f:
            header, row = f.read().splitlines()
        cells = dict(zip(header.split(";"), row.split(";")))

        assert cells["STATUSEXTENDED"] == "'=cmd"
        assert cells["RESOURCENAME"] == "-1"

    def test_remediation_columns_in_csv(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
            UniversalComplianceRequirement(
                id="manual-1",
                description="manual check",
                attributes={"Section": "Governance"},
                checks={},
            ),
        ]
        fw = _make_framework(reqs, [AttributeMetadata(key="Section", type="str")])

        finding = _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]})
        finding.metadata.Remediation = SimpleNamespace(
            Recommendation=SimpleNamespace(
                Text="Rotate root access keys",
                Url="https://docs.aws.amazon.com/iam",
            ),
            Code=SimpleNamespace(
                NativeIaC="Resources: Key: ...",
                Terraform="resource 'aws_iam_access_key' {}",
                CLI="=aws iam delete-access-key",
                Other="Follow IAM best practices",
            ),
        )
        filepath = str(tmp_path / "universal_remediation.csv")

        output = UniversalComplianceOutput(
            findings=[finding], framework=fw, file_path=filepath
        )
        output.batch_write_data_to_file()

        with open(filepath, "r", newline="", encoding="utf-8") as f:
            reader = DictReader(f, delimiter=";")
            headers = reader.fieldnames
            rows = list(reader)

        expected_headers = [
            "REMEDIATION_RECOMMENDATION_TEXT",
            "REMEDIATION_RECOMMENDATION_URL",
            "REMEDIATION_CODE_NATIVEIAC",
            "REMEDIATION_CODE_TERRAFORM",
            "REMEDIATION_CODE_CLI",
            "REMEDIATION_CODE_OTHER",
        ]
        assert headers[-len(expected_headers) :] == expected_headers
        assert len(rows) == 2

        finding_row, manual_row = rows
        assert (
            finding_row["REMEDIATION_RECOMMENDATION_TEXT"] == "Rotate root access keys"
        )
        assert (
            finding_row["REMEDIATION_RECOMMENDATION_URL"]
            == "https://docs.aws.amazon.com/iam"
        )
        assert finding_row["REMEDIATION_CODE_NATIVEIAC"] == "Resources: Key: ..."
        assert (
            finding_row["REMEDIATION_CODE_TERRAFORM"]
            == "resource 'aws_iam_access_key' {}"
        )
        assert finding_row["REMEDIATION_CODE_CLI"] == "'=aws iam delete-access-key"
        assert finding_row["REMEDIATION_CODE_OTHER"] == "Follow IAM best practices"

        for header in expected_headers:
            assert manual_row[header] == ""

    def test_missing_remediation_metadata_defaults_to_empty(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
        ]
        fw = _make_framework(reqs, [AttributeMetadata(key="Section", type="str")])
        finding = _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]})
        filepath = str(tmp_path / "missing_remediation.csv")

        output = UniversalComplianceOutput(
            findings=[finding], framework=fw, file_path=filepath
        )
        row_dict = output.data[0].dict()
        assert row_dict["Remediation_Recommendation_Text"] == ""
        assert row_dict["Remediation_Recommendation_Url"] == ""
        assert row_dict["Remediation_Code_NativeIaC"] == ""
        assert row_dict["Remediation_Code_Terraform"] == ""
        assert row_dict["Remediation_Code_CLI"] == ""
        assert row_dict["Remediation_Code_Other"] == ""

    def test_migrates_existing_csv_missing_remediation_columns(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
        ]
        fw = _make_framework(reqs, [AttributeMetadata(key="Section", type="str")])
        filepath = tmp_path / "universal_legacy.csv"

        legacy_headers = [
            "PROVIDER",
            "DESCRIPTION",
            "ACCOUNTID",
            "REGION",
            "ASSESSMENTDATE",
            "REQUIREMENTS_ID",
            "REQUIREMENTS_DESCRIPTION",
            "REQUIREMENTS_ATTRIBUTES_SECTION",
            "STATUS",
            "STATUSEXTENDED",
            "RESOURCEID",
            "RESOURCENAME",
            "CHECKID",
            "MUTED",
            "FRAMEWORK",
            "NAME",
        ]
        legacy_row = {h: "" for h in legacy_headers}
        legacy_row.update(
            {
                "PROVIDER": "aws",
                "REQUIREMENTS_ID": "1.1",
                "STATUS": "PASS",
                "RESOURCEID": "legacy-arn",
                "CHECKID": "check_a",
                "MUTED": "False",
                "FRAMEWORK": "TestFW",
                "NAME": "Test Framework",
            }
        )
        with open(filepath, "w", newline="", encoding="utf-8") as csv_file:
            csv_writer = DictWriter(csv_file, fieldnames=legacy_headers, delimiter=";")
            csv_writer.writeheader()
            csv_writer.writerow(legacy_row)

        finding = _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]})
        finding.resource_uid = "new-arn"
        finding.metadata.Remediation = SimpleNamespace(
            Recommendation=SimpleNamespace(
                Text="Enable MFA", Url="https://example.com"
            ),
            Code=SimpleNamespace(
                NativeIaC="iac",
                Terraform="tf",
                CLI="cli",
                Other="other",
            ),
        )
        output = UniversalComplianceOutput(
            findings=[finding], framework=fw, file_path=str(filepath)
        )
        output.batch_write_data_to_file()

        with open(filepath, "r", newline="", encoding="utf-8") as csv_file:
            reader = DictReader(csv_file, delimiter=";")
            headers = reader.fieldnames
            rows = list(reader)

        expected_remediation = [
            "REMEDIATION_RECOMMENDATION_TEXT",
            "REMEDIATION_RECOMMENDATION_URL",
            "REMEDIATION_CODE_NATIVEIAC",
            "REMEDIATION_CODE_TERRAFORM",
            "REMEDIATION_CODE_CLI",
            "REMEDIATION_CODE_OTHER",
        ]
        assert headers[-len(expected_remediation) :] == expected_remediation
        assert len(rows) == 2
        assert all(None not in row for row in rows)
        assert rows[0]["RESOURCEID"] == "legacy-arn"
        for header in expected_remediation:
            assert rows[0][header] == ""
        assert rows[1]["RESOURCEID"] == "new-arn"
        assert rows[1]["REMEDIATION_RECOMMENDATION_TEXT"] == "Enable MFA"
        assert rows[1]["REMEDIATION_CODE_OTHER"] == "other"


class TestNoFindings:
    def test_empty_findings_no_data(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"]},
            ),
        ]
        fw = _make_framework(reqs, None, TableConfig(group_by="Section"))
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=[],
            framework=fw,
            file_path=filepath,
        )
        assert len(output.data) == 0


class TestMultiProviderOutput:
    def test_dict_checks_filtered_by_provider(self, tmp_path):
        """Only checks for the given provider appear in CSV output."""
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"], "azure": ["check_b"]},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
        ]
        fw = ComplianceFramework(
            framework="MultiCloud",
            name="Multi",
            version="1.0",
            description="Test multi-provider",
            requirements=reqs,
            attributes_metadata=metadata,
            outputs=OutputsConfig(table_config=TableConfig(group_by="Section")),
        )

        findings = [
            _make_finding("check_a", "PASS", {"MultiCloud-1.0": ["1.1"]}),
            _make_finding("check_b", "FAIL", {"MultiCloud-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
            provider="aws",
        )

        # Only check_a should match (it's the AWS check)
        assert len(output.data) == 1
        row_dict = output.data[0].dict()
        assert row_dict["Requirements_Attributes_Section"] == "IAM"

    def test_no_provider_includes_all(self, tmp_path):
        """Without provider filter, all checks from all providers are included."""
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM"},
                checks={"aws": ["check_a"], "azure": ["check_b"]},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
        ]
        fw = ComplianceFramework(
            framework="MultiCloud",
            name="Multi",
            version="1.0",
            description="Test multi-provider",
            requirements=reqs,
            attributes_metadata=metadata,
            outputs=OutputsConfig(table_config=TableConfig(group_by="Section")),
        )

        findings = [
            _make_finding("check_a", "PASS", {"MultiCloud-1.0": ["1.1"]}),
            _make_finding("check_b", "FAIL", {"MultiCloud-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )

        # Both checks should be included without provider filter
        assert len(output.data) == 2

    def test_empty_dict_checks_is_manual(self, tmp_path):
        """Requirement with empty dict checks is treated as manual."""
        reqs = [
            UniversalComplianceRequirement(
                id="manual-1",
                description="manual check",
                attributes={"Section": "Governance"},
                checks={},
            ),
        ]
        metadata = [
            AttributeMetadata(key="Section", type="str"),
        ]
        fw = ComplianceFramework(
            framework="MultiCloud",
            name="Multi",
            version="1.0",
            description="Test",
            requirements=reqs,
            attributes_metadata=metadata,
            outputs=OutputsConfig(table_config=TableConfig(group_by="Section")),
        )

        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=[_make_finding("other_check", "PASS", {})],
            framework=fw,
            file_path=filepath,
            provider="aws",
        )

        manual_rows = [r for r in output.data if r.dict()["Status"] == "MANUAL"]
        assert len(manual_rows) == 1
        assert manual_rows[0].dict()["Requirements_Id"] == "manual-1"


class TestCSVExclude:
    def test_csv_false_excludes_column(self, tmp_path):
        reqs = [
            UniversalComplianceRequirement(
                id="1.1",
                description="test",
                attributes={"Section": "IAM", "Internal": "hidden"},
                checks={"aws": ["check_a"]},
            ),
        ]
        metadata = [
            AttributeMetadata(
                key="Section", type="str", output_formats=OutputFormats(csv=True)
            ),
            AttributeMetadata(
                key="Internal", type="str", output_formats=OutputFormats(csv=False)
            ),
        ]
        fw = _make_framework(reqs, metadata, TableConfig(group_by="Section"))

        findings = [
            _make_finding("check_a", "PASS", {"TestFW-1.0": ["1.1"]}),
        ]
        filepath = str(tmp_path / "test.csv")

        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
        )

        row_dict = output.data[0].dict()
        assert "Requirements_Attributes_Section" in row_dict
        assert "Requirements_Attributes_Internal" not in row_dict


def _make_provider_finding(provider, check_id="check_a", status="PASS"):
    """Create a mock Finding with a specific provider."""
    finding = _make_finding(check_id, status, {"TestFW-1.0": ["1.1"]})
    finding.provider = provider
    return finding


def _simple_framework():
    all_providers = [
        "aws",
        "azure",
        "gcp",
        "kubernetes",
        "m365",
        "github",
        "oraclecloud",
        "alibabacloud",
        "nhn",
        "unknown",
    ]
    reqs = [
        UniversalComplianceRequirement(
            id="1.1",
            description="test",
            attributes={"Section": "IAM"},
            checks={p: ["check_a"] for p in all_providers},
        ),
    ]
    metadata = [
        AttributeMetadata(key="Section", type="str"),
    ]
    return _make_framework(reqs, metadata, TableConfig(group_by="Section"))


class TestProviderHeaders:
    def test_aws_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("aws")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="aws",
        )
        row_dict = output.data[0].dict()
        assert "AccountId" in row_dict
        assert "Region" in row_dict
        assert row_dict["AccountId"] == "123456789012"
        assert row_dict["Region"] == "us-east-1"

    def test_azure_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("azure")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="azure",
        )
        row_dict = output.data[0].dict()
        assert "SubscriptionId" in row_dict
        assert "Location" in row_dict
        assert row_dict["SubscriptionId"] == "123456789012"
        assert row_dict["Location"] == "us-east-1"

    def test_gcp_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("gcp")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="gcp",
        )
        row_dict = output.data[0].dict()
        assert "ProjectId" in row_dict
        assert "Location" in row_dict
        assert row_dict["ProjectId"] == "123456789012"

    def test_kubernetes_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("kubernetes")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="kubernetes",
        )
        row_dict = output.data[0].dict()
        assert "Context" in row_dict
        assert "Cluster" in row_dict
        assert "Namespace" in row_dict
        # Kubernetes Context maps to account_name
        assert row_dict["Context"] == "test-account"
        assert row_dict["Cluster"] == "123456789012"
        assert row_dict["Namespace"] == "us-east-1"

    def test_github_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("github")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="github",
        )
        row_dict = output.data[0].dict()
        assert "Account_Name" in row_dict
        assert "Account_Id" in row_dict
        # GitHub: Account_Name (pos 3) from account_name, Account_Id (pos 4) from account_uid
        assert row_dict["Account_Name"] == "test-account"
        assert row_dict["Account_Id"] == "123456789012"
        # Verify column order matches legacy (Account_Name before Account_Id)
        keys = list(row_dict.keys())
        assert keys.index("Account_Name") < keys.index("Account_Id")

    def test_unknown_provider_defaults(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("unknown")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
            provider="unknown",
        )
        row_dict = output.data[0].dict()
        assert "AccountId" in row_dict
        assert "Region" in row_dict

    def test_none_provider_defaults(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("aws")]
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=str(tmp_path / "test.csv"),
        )
        row_dict = output.data[0].dict()
        assert "AccountId" in row_dict
        assert "Region" in row_dict

    def test_csv_write_azure_headers(self, tmp_path):
        fw = _simple_framework()
        findings = [_make_provider_finding("azure")]
        filepath = str(tmp_path / "test.csv")
        output = UniversalComplianceOutput(
            findings=findings,
            framework=fw,
            file_path=filepath,
            provider="azure",
        )
        output.batch_write_data_to_file()

        with open(filepath, "r") as f:
            content = f.read()
        assert "SUBSCRIPTIONID" in content
        assert "LOCATION" in content
        # Should NOT have the default AccountId/Region headers
        assert "ACCOUNTID" not in content

    def test_column_order_matches_legacy(self, tmp_path):
        """Verify that the base column order matches per-provider models.

        Most models define: Provider, Description, <account>, <location>, AssessmentDate.
        Kubernetes includes the dedicated Cluster column between Context and Namespace.
        """
        # Expected column order per provider (positions 3 and 4 after Provider, Description)
        legacy_order = {
            "aws": ("AccountId", "Region"),
            "azure": ("SubscriptionId", "Location"),
            "gcp": ("ProjectId", "Location"),
            "kubernetes": ("Context", "Cluster", "Namespace"),
            "m365": ("TenantId", "Location"),
            "github": ("Account_Name", "Account_Id"),
            "oraclecloud": ("TenancyId", "Region"),
            "alibabacloud": ("AccountId", "Region"),
            "nhn": ("AccountId", "Region"),
        }

        for provider_name, expected_columns in legacy_order.items():
            fw = _simple_framework()
            findings = [_make_provider_finding(provider_name)]
            output = UniversalComplianceOutput(
                findings=findings,
                framework=fw,
                file_path=str(tmp_path / f"test_{provider_name}.csv"),
                provider=provider_name,
            )
            keys = list(output.data[0].dict().keys())
            assert keys[0] == "Provider", f"{provider_name}: col 1 should be Provider"
            assert (
                keys[1] == "Description"
            ), f"{provider_name}: col 2 should be Description"
            for index, expected_column in enumerate(expected_columns, start=2):
                assert keys[index] == expected_column, (
                    f"{provider_name}: col {index + 1} should be "
                    f"{expected_column}, got {keys[index]}"
                )
            assert keys[2 + len(expected_columns)] == "AssessmentDate", (
                f"{provider_name}: col {3 + len(expected_columns)} should be "
                "AssessmentDate"
            )
