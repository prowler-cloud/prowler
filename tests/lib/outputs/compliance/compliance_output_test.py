"""Guard that a compliance formatter emits the manual requirements once per writer.

Every formatter appends the manual requirements of its framework, the ones that map
no checks, after the rows of the findings it transforms. The CLI transforms all the
findings in one call, but the API streams them in batches and calls ``transform`` once
per batch on the same writer, so each manual requirement was written once per batch.

``ComplianceOutput`` guards ``transform`` for all its subclasses. These tests run every
formatter the way the API does and check that only the first batch carries the manual
requirements, while the rows of the findings stay the same. A caller can still decide
per call with ``include_manual``, the flag the universal exporters use.
"""

import importlib
import os
import pkgutil
import stat
from csv import DictReader, DictWriter
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import prowler.lib.outputs.compliance as compliance_outputs
from prowler.lib.outputs.compliance.compliance_output import (
    REMEDIATION_FIELD_PATHS,
    ComplianceOutput,
    extract_remediation_fields,
)
from prowler.lib.outputs.compliance.ens.ens_aws import AWSENS
from tests.lib.outputs.compliance.fixtures import (
    ASD_ESSENTIAL_EIGHT_AWS,
    AWS_WELL_ARCHITECTED,
    C5_AWS,
    CCC_AWS_FIXTURE,
    CIS_2_0_AZURE,
    ENS_RD2022_AWS,
    ISO27001_2013_AWS,
    KISA_ISMSP_AWS,
    MITRE_ATTACK_AWS,
    MITRE_ATTACK_AZURE,
    MITRE_ATTACK_GCP,
    NIST_800_53_REVISION_4_AWS,
    OKTA_IDAAS_STIG_OKTA,
    PROWLER_THREATSCORE_AWS,
)
from tests.lib.outputs.fixtures.fixtures import generate_finding_output

_MANUAL_RESOURCE_ID = "manual_check"

# A formatter only reads the requirement attributes of its family, so one framework per
# family drives all of its formatters. MITRE ATT&CK attributes differ per provider.
_FAMILY_FRAMEWORKS = {
    "asd_essential_eight": ASD_ESSENTIAL_EIGHT_AWS,
    "aws_well_architected": AWS_WELL_ARCHITECTED,
    "c5": C5_AWS,
    "ccc": CCC_AWS_FIXTURE,
    "cis": CIS_2_0_AZURE,
    "cisa_scuba": NIST_800_53_REVISION_4_AWS,
    "ens": ENS_RD2022_AWS,
    "generic": NIST_800_53_REVISION_4_AWS,
    "iso27001": ISO27001_2013_AWS,
    "kisa_ismsp": KISA_ISMSP_AWS,
    "okta_idaas_stig": OKTA_IDAAS_STIG_OKTA,
    "prowler_threatscore": PROWLER_THREATSCORE_AWS,
}
_FORMATTER_FRAMEWORKS = {
    "AWSMitreAttack": MITRE_ATTACK_AWS,
    "AzureMitreAttack": MITRE_ATTACK_AZURE,
    "GCPMitreAttack": MITRE_ATTACK_GCP,
}


def _formatters():
    package = compliance_outputs.__name__
    for module in pkgutil.walk_packages(compliance_outputs.__path__, f"{package}."):
        importlib.import_module(module.name)
    return sorted(
        (
            formatter
            for formatter in ComplianceOutput.__subclasses__()
            if formatter.__module__.startswith(f"{package}.")
        ),
        key=lambda formatter: formatter.__name__,
    )


def _framework_for(formatter):
    family = formatter.__module__.split(".")[-2]
    return _FORMATTER_FRAMEWORKS.get(formatter.__name__) or _FAMILY_FRAMEWORKS.get(
        family
    )


def _finding_for(compliance):
    """A finding of the first check the framework maps, so transform emits a row for it."""
    check_id = next(
        requirement.Checks[0]
        for requirement in compliance.Requirements
        if requirement.Checks
    )
    return generate_finding_output(
        provider=compliance.Provider.lower(),
        check_id=check_id,
        service_name=check_id.split("_")[0],
    )


def _manual_rows(rows):
    return [row for row in rows if row.ResourceId == _MANUAL_RESOURCE_ID]


def _finding_rows(rows):
    return [row for row in rows if row.ResourceId != _MANUAL_RESOURCE_ID]


@pytest.mark.parametrize(
    "formatter",
    [pytest.param(formatter, id=formatter.__name__) for formatter in _formatters()],
)
def test_formatter_emits_manual_requirements_once_across_batches(formatter):
    compliance = _framework_for(formatter)
    if compliance is None:
        # The guard lives in the base class, so it still covers this formatter.
        pytest.skip("no framework fixture for this formatter family")
    requirements = list(compliance.Requirements)
    finding = _finding_for(compliance)

    single_batch = formatter([finding], compliance)
    manual_rows = _manual_rows(single_batch.data)
    finding_rows = _finding_rows(single_batch.data)
    # The framework drives both kinds of row, or the assertions below prove nothing.
    assert manual_rows
    assert finding_rows

    batched = formatter([finding], compliance)
    batched.transform([finding], compliance, compliance.Framework)
    batched.transform([finding], compliance, compliance.Framework)

    assert _manual_rows(batched.data) == manual_rows
    # Each batch still gets the same rows for its findings.
    assert _finding_rows(batched.data) == finding_rows * 3
    # Later batches must not change the framework the caller keeps using.
    assert compliance.Requirements == requirements


def test_writer_without_initial_findings_emits_manual_requirements_once():
    finding = _finding_for(ENS_RD2022_AWS)

    writer = AWSENS([], ENS_RD2022_AWS)
    assert writer.data == []

    writer.transform([finding], ENS_RD2022_AWS, ENS_RD2022_AWS.Framework)
    writer.transform([finding], ENS_RD2022_AWS, ENS_RD2022_AWS.Framework)

    assert len(_manual_rows(writer.data)) == 1
    assert len(writer.data) == 3


def test_include_manual_lets_the_caller_decide_for_a_batch():
    finding = _finding_for(ENS_RD2022_AWS)
    writer = AWSENS([], ENS_RD2022_AWS)

    # Left out on request: the writer has still not emitted them.
    writer.transform(
        [finding], ENS_RD2022_AWS, ENS_RD2022_AWS.Framework, include_manual=False
    )
    assert _manual_rows(writer.data) == []

    writer.transform([finding], ENS_RD2022_AWS, ENS_RD2022_AWS.Framework)
    assert len(_manual_rows(writer.data)) == 1

    # Asked for explicitly: emitted again, whatever the writer did before.
    writer.transform(
        [finding], ENS_RD2022_AWS, ENS_RD2022_AWS.Framework, include_manual=True
    )
    assert len(_manual_rows(writer.data)) == 2
    assert len(_finding_rows(writer.data)) == 3


def test_streamed_csv_holds_each_manual_requirement_once(tmp_path):
    finding = _finding_for(ENS_RD2022_AWS)
    file_path = tmp_path / "ens_rd2022_aws.csv"

    # The API creates the writer with the first batch and reuses it for the rest.
    writer = AWSENS(
        findings=[finding],
        compliance=ENS_RD2022_AWS,
        file_path=str(file_path),
        from_cli=False,
    )
    writer.batch_write_data_to_file()
    writer._data.clear()
    for is_last in (False, True):
        writer.transform([finding], ENS_RD2022_AWS, "ens_rd2022_aws")
        writer.close_file = is_last
        writer.batch_write_data_to_file()
        writer._data.clear()

    with open(file_path, newline="") as csv_file:
        rows = list(DictReader(csv_file, delimiter=";"))

    assert [row["STATUS"] for row in rows].count("MANUAL") == 1
    assert [row["RESOURCEID"] for row in rows].count(_MANUAL_RESOURCE_ID) == 1
    assert len(rows) == 4


def test_extract_remediation_fields_returns_values_and_defaults():
    assert extract_remediation_fields(None) == {
        field: "" for field, _ in REMEDIATION_FIELD_PATHS
    }

    partial = SimpleNamespace(
        metadata=SimpleNamespace(
            Remediation=SimpleNamespace(
                Recommendation=SimpleNamespace(Text="Enable versioning", Url=None)
            )
        )
    )
    assert extract_remediation_fields(partial) == {
        "Remediation_Recommendation_Text": "Enable versioning",
        "Remediation_Recommendation_Url": "",
        "Remediation_Code_NativeIaC": "",
        "Remediation_Code_Terraform": "",
        "Remediation_Code_CLI": "",
        "Remediation_Code_Other": "",
    }


@pytest.mark.parametrize(
    "formatter",
    [pytest.param(formatter, id=formatter.__name__) for formatter in _formatters()],
)
def test_formatter_includes_remediation_columns_in_csv(formatter, tmp_path):
    compliance = _framework_for(formatter)
    if compliance is None:
        pytest.skip("no framework fixture for this formatter family")

    remediation_values = {
        "remediation_recommendation_text": "Enable MFA delete on S3 buckets",
        "remediation_recommendation_url": "https://hub.prowler.com/check/s3_bucket_mfa_delete",
        "remediation_code_nativeiac": "Resources: Bucket: ...",
        "remediation_code_terraform": "resource 'aws_s3_bucket_versioning' {}",
        "remediation_code_cli": "aws s3api put-bucket-versioning",
        "remediation_code_other": "Use SCP guardrails",
    }
    check_id = next(
        requirement.Checks[0]
        for requirement in compliance.Requirements
        if requirement.Checks
    )
    finding = generate_finding_output(
        provider=compliance.Provider.lower(),
        check_id=check_id,
        service_name=check_id.split("_")[0],
        **remediation_values,
    )
    file_path = tmp_path / f"{formatter.__name__.lower()}.csv"
    writer = formatter([finding], compliance, file_path=str(file_path))
    writer.batch_write_data_to_file()

    with open(file_path, newline="", encoding="utf-8") as csv_file:
        reader = DictReader(csv_file, delimiter=";")
        fieldnames = reader.fieldnames
        rows = list(reader)

    expected_headers = [field.upper() for field, _ in REMEDIATION_FIELD_PATHS]
    assert fieldnames is not None
    assert fieldnames[-len(expected_headers) :] == expected_headers

    finding_csv_rows = [r for r in rows if r["RESOURCEID"] != _MANUAL_RESOURCE_ID]
    manual_csv_rows = [r for r in rows if r["RESOURCEID"] == _MANUAL_RESOURCE_ID]
    assert finding_csv_rows
    assert manual_csv_rows
    for header in expected_headers:
        assert finding_csv_rows[0][header] == remediation_values[header.lower()]
        assert manual_csv_rows[0][header] == ""


def test_formatter_neutralises_formula_initiators_in_remediation_fields(tmp_path):
    finding = _finding_for(ENS_RD2022_AWS)
    finding.metadata.Remediation.Recommendation.Text = "=cmd()"
    finding.metadata.Remediation.Code.CLI = "+aws s3 ls"
    file_path = tmp_path / "ens_injection.csv"

    writer = AWSENS([finding], ENS_RD2022_AWS, file_path=str(file_path))
    writer.batch_write_data_to_file()

    with open(file_path, newline="", encoding="utf-8") as csv_file:
        rows = list(DictReader(csv_file, delimiter=";"))

    finding_row = next(r for r in rows if r["RESOURCEID"] != _MANUAL_RESOURCE_ID)
    assert finding_row["REMEDIATION_RECOMMENDATION_TEXT"] == "'=cmd()"
    assert finding_row["REMEDIATION_CODE_CLI"] == "'+aws s3 ls"


def test_batch_write_migrates_existing_csv_missing_remediation_columns(tmp_path):
    file_path = tmp_path / "ens_legacy.csv"
    legacy_probe = AWSENS([_finding_for(ENS_RD2022_AWS)], ENS_RD2022_AWS)
    remediation_headers = [field.upper() for field, _ in REMEDIATION_FIELD_PATHS]
    all_headers = [field.upper() for field in legacy_probe.data[0].dict().keys()]
    legacy_headers = [h for h in all_headers if h not in remediation_headers]

    legacy_row = {h: "" for h in legacy_headers}
    legacy_row["PROVIDER"] = "aws"
    legacy_row["STATUS"] = "FAIL"
    legacy_row["STATUSEXTENDED"] = "'=legacy"
    legacy_row["RESOURCEID"] = "legacy-resource"
    legacy_row["CHECKID"] = "legacy_check"
    legacy_row["MUTED"] = "False"
    legacy_row["FRAMEWORK"] = ENS_RD2022_AWS.Framework
    legacy_row["NAME"] = ENS_RD2022_AWS.Name

    with open(file_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = DictWriter(csv_file, fieldnames=legacy_headers, delimiter=";")
        writer.writeheader()
        writer.writerow(legacy_row)

    new_finding = _finding_for(ENS_RD2022_AWS)
    new_finding.resource_uid = "new-resource"
    new_finding.metadata.Remediation.Recommendation.Text = "Upgrade policy"
    new_finding.metadata.Remediation.Code.CLI = "aws iam put-policy"

    compliance_writer = AWSENS([new_finding], ENS_RD2022_AWS, file_path=str(file_path))
    compliance_writer.batch_write_data_to_file()

    with open(file_path, newline="", encoding="utf-8") as csv_file:
        reader = DictReader(csv_file, delimiter=";")
        fieldnames = reader.fieldnames
        rows = list(reader)

    assert fieldnames == all_headers
    assert len(rows) == 3
    assert all(None not in row for row in rows)
    assert rows[0]["RESOURCEID"] == "legacy-resource"
    assert rows[0]["STATUSEXTENDED"] == "'=legacy"
    for header in remediation_headers:
        assert rows[0][header] == ""
    assert rows[1]["RESOURCEID"] == "new-resource"
    assert rows[1]["REMEDIATION_RECOMMENDATION_TEXT"] == "Upgrade policy"
    assert rows[1]["REMEDIATION_CODE_CLI"] == "aws iam put-policy"
    assert rows[2]["RESOURCEID"] == _MANUAL_RESOURCE_ID


def test_batch_write_rotates_on_incompatible_existing_csv_header(tmp_path):
    file_path = tmp_path / "ens_incompatible.csv"
    original_content = "COL_A;COL_B\r\nfoo;bar\r\n"
    with open(file_path, "w", encoding="utf-8", newline="") as f:
        f.write(original_content)

    finding = _finding_for(ENS_RD2022_AWS)
    finding.metadata.Remediation.Recommendation.Text = "Rotate keys"

    writer = AWSENS([finding], ENS_RD2022_AWS, file_path=str(file_path))
    writer.batch_write_data_to_file()

    with open(file_path, "r", encoding="utf-8", newline="") as f:
        assert f.read() == original_content
    rotated_path = tmp_path / "ens_incompatible_1.csv"
    assert writer.file_path == str(rotated_path)
    assert rotated_path.exists()

    with open(rotated_path, newline="", encoding="utf-8") as csv_file:
        reader = DictReader(csv_file, delimiter=";")
        rows = list(reader)

    assert reader.fieldnames is not None
    assert reader.fieldnames[-6:] == [
        field.upper() for field, _ in REMEDIATION_FIELD_PATHS
    ]
    assert len(rows) == 2
    assert rows[0]["REMEDIATION_RECOMMENDATION_TEXT"] == "Rotate keys"


def test_batch_write_handles_large_cells_on_append_and_migration(tmp_path):
    large_text = "x" * 140000
    remediation_headers = [field.upper() for field, _ in REMEDIATION_FIELD_PATHS]
    probe = AWSENS([_finding_for(ENS_RD2022_AWS)], ENS_RD2022_AWS)
    all_headers = [field.upper() for field in probe.data[0].dict().keys()]
    legacy_headers = [h for h in all_headers if h not in remediation_headers]

    # 1) Matching header with >131072-char cell succeeds without raising field_size_limit
    matching_path = tmp_path / "ens_large_matching.csv"
    matching_row = {h: "" for h in all_headers}
    matching_row["PROVIDER"] = "aws"
    matching_row["STATUSEXTENDED"] = large_text
    matching_row["RESOURCEID"] = "large-existing"
    with open(matching_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = DictWriter(csv_file, fieldnames=all_headers, delimiter=";")
        writer.writeheader()
        writer.writerow(matching_row)

    new_finding = _finding_for(ENS_RD2022_AWS)
    new_finding.resource_uid = "appended-resource"
    compliance_writer = AWSENS(
        [new_finding], ENS_RD2022_AWS, file_path=str(matching_path)
    )
    compliance_writer.batch_write_data_to_file()

    assert "appended-resource" in matching_path.read_text(encoding="utf-8")

    # 2) Legacy header migration with >131072-char cell preserves the oversized cell
    legacy_path = tmp_path / "ens_large_legacy.csv"
    legacy_row = {h: "" for h in legacy_headers}
    legacy_row["PROVIDER"] = "aws"
    legacy_row["STATUSEXTENDED"] = large_text
    legacy_row["RESOURCEID"] = "large-legacy"
    with open(legacy_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = DictWriter(csv_file, fieldnames=legacy_headers, delimiter=";")
        writer.writeheader()
        writer.writerow(legacy_row)

    migrated_finding = _finding_for(ENS_RD2022_AWS)
    migrated_finding.resource_uid = "migrated-resource"
    migrated_finding.metadata.Remediation.Recommendation.Text = "Enable MFA"
    migrated_writer = AWSENS(
        [migrated_finding], ENS_RD2022_AWS, file_path=str(legacy_path)
    )
    migrated_writer.batch_write_data_to_file()

    raw_text = legacy_path.read_text(encoding="utf-8")
    assert all_headers[-1] in raw_text.splitlines()[0]
    assert large_text in raw_text
    assert "Enable MFA" in raw_text


def test_batch_write_restores_descriptor_when_migration_fails(tmp_path):
    file_path = tmp_path / "ens_fail_migration.csv"
    remediation_headers = [field.upper() for field, _ in REMEDIATION_FIELD_PATHS]
    probe = AWSENS([_finding_for(ENS_RD2022_AWS)], ENS_RD2022_AWS)
    all_headers = [field.upper() for field in probe.data[0].dict().keys()]
    legacy_headers = [h for h in all_headers if h not in remediation_headers]

    legacy_row = {h: "" for h in legacy_headers}
    legacy_row["PROVIDER"] = "aws"
    legacy_row["RESOURCEID"] = "legacy-row"
    with open(file_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = DictWriter(csv_file, fieldnames=legacy_headers, delimiter=";")
        writer.writeheader()
        writer.writerow(legacy_row)
    original_content = file_path.read_text(encoding="utf-8")

    finding = _finding_for(ENS_RD2022_AWS)
    finding.resource_uid = "batch-after-failure"
    finding.metadata.Remediation.Recommendation.Text = "Apply guardrail"
    writer = AWSENS([finding], ENS_RD2022_AWS, file_path=str(file_path), from_cli=False)

    with patch(
        "prowler.lib.outputs.compliance.compliance_output._rewrite_csv_file",
        side_effect=OSError("disk full"),
    ):
        writer.batch_write_data_to_file()

    # Original file must be intact, batch must not have been written, and descriptor stays usable
    assert file_path.read_text(encoding="utf-8") == original_content
    assert writer._file_descriptor is not None
    assert not writer._file_descriptor.closed
    assert writer._verified_file_descriptor is None

    # Subsequent batch retries migration and succeeds once failure clears
    writer.close_file = True
    writer.batch_write_data_to_file()
    assert writer._file_descriptor.closed

    with open(file_path, newline="", encoding="utf-8") as csv_file:
        reader = DictReader(csv_file, delimiter=";")
        rows = list(reader)

    assert reader.fieldnames == all_headers
    assert len(rows) == 3
    assert rows[0]["RESOURCEID"] == "legacy-row"
    assert rows[1]["RESOURCEID"] == "batch-after-failure"
    assert rows[1]["REMEDIATION_RECOMMENDATION_TEXT"] == "Apply guardrail"


def test_preserve_file_metadata_restricts_on_group_mismatch(tmp_path):
    from prowler.lib.outputs.compliance.compliance_output import _preserve_file_metadata

    src = tmp_path / "src.csv"
    tmp = tmp_path / "tmp.csv"
    src.write_text("a\n", encoding="utf-8")
    tmp.write_text("b\n", encoding="utf-8")

    src_stat = SimpleNamespace(st_mode=0o100660, st_uid=1000, st_gid=2000)
    tmp_stat = SimpleNamespace(st_mode=0o100600, st_uid=1000, st_gid=9999)

    with (
        patch("prowler.lib.outputs.compliance.compliance_output.os.name", "posix"),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.stat",
            side_effect=[src_stat, tmp_stat],
        ),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.chown",
            side_effect=PermissionError("not allowed"),
            create=True,
        ),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.chmod"
        ) as mock_chmod,
    ):
        _preserve_file_metadata(src, tmp)

    mock_chmod.assert_called_once_with(tmp, 0o600)


def test_preserve_file_metadata_retains_writer_access_across_owners(tmp_path):
    from prowler.lib.outputs.compliance.compliance_output import _preserve_file_metadata

    src = tmp_path / "src.csv"
    tmp = tmp_path / "tmp.csv"
    src.write_text("a\n", encoding="utf-8")
    tmp.write_text("b\n", encoding="utf-8")

    src_stat = SimpleNamespace(st_mode=0o100460, st_uid=1001, st_gid=2000)
    tmp_stat = SimpleNamespace(st_mode=0o100600, st_uid=1002, st_gid=2000)

    with (
        patch("prowler.lib.outputs.compliance.compliance_output.os.name", "posix"),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.stat",
            side_effect=[src_stat, tmp_stat],
        ),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.chown", create=True
        ) as mock_chown,
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.access",
            return_value=True,
        ),
        patch(
            "prowler.lib.outputs.compliance.compliance_output.os.chmod"
        ) as mock_chmod,
    ):
        _preserve_file_metadata(src, tmp)

    mock_chown.assert_called_once_with(tmp, -1, 2000)
    mock_chmod.assert_called_once_with(tmp, 0o460 | stat.S_IRUSR | stat.S_IWUSR)


def test_rewrite_csv_file_resolves_symlink_target(tmp_path):
    from prowler.lib.outputs.compliance.compliance_output import _rewrite_csv_file

    target = tmp_path / "real_report.csv"
    target.write_text("old\n", encoding="utf-8")
    link = tmp_path / "symlink_report.csv"
    try:
        os.symlink(target, link)
    except OSError:
        # Fallback check: verify resolve() is honored even when OS disallows unprivileged symlinks
        with patch.object(type(link), "resolve", return_value=target) as mock_resolve:
            _rewrite_csv_file(link, ["A", "B"], [{"A": "1", "B": "2"}])
            mock_resolve.assert_called_once()
        assert target.read_text(encoding="utf-8").splitlines()[0] == "A;B"
        return

    _rewrite_csv_file(link, ["A", "B"], [{"A": "1", "B": "2"}])
    assert link.is_symlink()
    assert target.read_text(encoding="utf-8").splitlines()[0] == "A;B"
