import csv
import os
import shutil
import stat
import sys
import tempfile
from contextlib import contextmanager
from csv import DictWriter
from functools import wraps
from pathlib import Path
from typing import Callable, List, Optional

from prowler.config.config import encoding_format_utf_8
from prowler.lib.check.compliance_models import Compliance
from prowler.lib.logger import logger
from prowler.lib.outputs.finding import Finding
from prowler.lib.outputs.output import Output
from prowler.lib.outputs.utils import sanitize_csv_value
from prowler.lib.utils.utils import open_file

REMEDIATION_FIELD_PATHS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Remediation_Recommendation_Text", ("Recommendation", "Text")),
    ("Remediation_Recommendation_Url", ("Recommendation", "Url")),
    ("Remediation_Code_NativeIaC", ("Code", "NativeIaC")),
    ("Remediation_Code_Terraform", ("Code", "Terraform")),
    ("Remediation_Code_CLI", ("Code", "CLI")),
    ("Remediation_Code_Other", ("Code", "Other")),
)


def extract_remediation_fields(finding: Optional[Finding] = None) -> dict[str, str]:
    """Extract CSV-ready remediation fields from a finding or return empty defaults.

    Args:
        finding: A ``Finding`` instance (or finding-like object), or ``None``
            for manual compliance rows.

    Returns:
        Dictionary mapping the six remediation field names to string values,
        defaulting to ``""`` when unavailable.
    """
    metadata = getattr(finding, "metadata", None)
    remediation = getattr(metadata, "Remediation", None)
    fields: dict[str, str] = {}
    for field_name, attr_path in REMEDIATION_FIELD_PATHS:
        value = remediation
        for attr in attr_path:
            value = getattr(value, attr, None)
            if value is None:
                break
        if isinstance(value, str):
            fields[field_name] = value
        elif value is not None:
            fields[field_name] = str(value)
        else:
            fields[field_name] = ""
    return fields


@contextmanager
def _unbounded_csv_field_size():
    """Temporarily raise csv.field_size_limit to parse large exported CSV cells."""
    previous_limit = csv.field_size_limit()
    limit = sys.maxsize
    while limit > previous_limit:
        try:
            csv.field_size_limit(limit)
            break
        except OverflowError:
            limit //= 10
    try:
        yield
    finally:
        csv.field_size_limit(previous_limit)


def _read_csv_header(stream) -> list[str]:
    for row in csv.reader(stream, delimiter=";"):
        if row:
            return row
    return []


def _read_nonempty_csv_rows(stream) -> list[list[str]]:
    with _unbounded_csv_field_size():
        return [row for row in csv.reader(stream, delimiter=";") if row]


def _next_available_csv_path(file_path: str) -> str:
    path = Path(file_path)
    counter = 1
    while True:
        candidate = path.with_name(f"{path.stem}_{counter}{path.suffix}")
        if not candidate.exists():
            return str(candidate)
        counter += 1


def _migrate_csv_rows(
    parsed_rows: list[list[str]], fieldnames: list[str]
) -> list[dict[str, str]]:
    existing_header = parsed_rows[0]
    migrated: list[dict[str, str]] = []
    for raw_row in parsed_rows[1:]:
        row_map = {
            col: (raw_row[i] if i < len(raw_row) else "")
            for i, col in enumerate(existing_header)
        }
        migrated.append({col: row_map.get(col, "") for col in fieldnames})
    return migrated


def _preserve_file_metadata(source_path: Path, tmp_path: Path) -> None:
    """Preserve group identity and safe permissions from source_path on tmp_path."""
    if os.name == "nt":
        shutil.copymode(source_path, tmp_path)
        return

    st = os.stat(source_path)
    mode = stat.S_IMODE(st.st_mode)
    target_uid = st.st_uid
    target_gid = st.st_gid

    if hasattr(os, "chown"):
        uid_arg = target_uid if hasattr(os, "geteuid") and os.geteuid() == 0 else -1
        try:
            os.chown(tmp_path, uid_arg, target_gid)
        except OSError:
            pass

    tmp_stat = os.stat(tmp_path)
    if tmp_stat.st_gid != target_gid:
        # Never enable group/other bits if the original group could not be preserved.
        os.chmod(tmp_path, (mode & stat.S_IRWXU) | stat.S_IRUSR | stat.S_IWUSR)
        return

    # Keep owner read/write if ownership changed (e.g. migrating a group-writable 0460 file)
    # or the current process had write access to the source file.
    if tmp_stat.st_uid != target_uid or os.access(source_path, os.W_OK):
        mode |= stat.S_IRUSR | stat.S_IWUSR
    os.chmod(tmp_path, mode)


def _rewrite_csv_file(
    target_path: Path, fieldnames: list[str], migrated_rows: list[dict[str, str]]
) -> None:
    dest_path = target_path.resolve()
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding_format_utf_8,
            newline="",
            dir=dest_path.parent,
            prefix=f".{dest_path.stem}_",
            suffix=dest_path.suffix,
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            writer = DictWriter(tmp_file, fieldnames=fieldnames, delimiter=";")
            writer.writeheader()
            writer.writerows(migrated_rows)
        _preserve_file_metadata(dest_path, tmp_path)
        os.replace(tmp_path, dest_path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _ensure_csv_header_compatible(writer_obj, fieldnames: list[str]) -> bool:
    """Validate an existing CSV header before appending rows, migrating or rotating if needed.

    Args:
        writer_obj: Compliance output writer holding ``_file_descriptor`` and optional ``file_path``.
        fieldnames: Target uppercase CSV column names for the rows being written.

    Returns:
        True if the caller should write the CSV header before appending rows.
    """
    fd = writer_obj._file_descriptor
    if fd.tell() == 0:
        writer_obj._verified_file_descriptor = fd
        return True
    if getattr(writer_obj, "_verified_file_descriptor", None) is fd:
        return False

    file_name = getattr(fd, "name", None) or getattr(writer_obj, "file_path", None)
    target_path = Path(file_name) if isinstance(file_name, (str, os.PathLike)) else None

    if target_path is not None and target_path.is_file():
        with open(
            target_path, "r", encoding=encoding_format_utf_8, newline=""
        ) as existing_file:
            existing_header = _read_csv_header(existing_file)
    elif fd.readable() and fd.seekable():
        pos = fd.tell()
        fd.seek(0)
        existing_header = _read_csv_header(fd)
        fd.seek(pos)
    else:
        writer_obj._verified_file_descriptor = fd
        return False

    if not existing_header:
        writer_obj._verified_file_descriptor = fd
        return True

    if existing_header == fieldnames:
        writer_obj._verified_file_descriptor = fd
        return False

    if len(existing_header) == len(set(existing_header)) and set(
        existing_header
    ).issubset(set(fieldnames)):
        if target_path is not None and target_path.is_file():
            with open(
                target_path, "r", encoding=encoding_format_utf_8, newline=""
            ) as existing_file:
                parsed_rows = _read_nonempty_csv_rows(existing_file)
        else:
            pos = fd.tell()
            fd.seek(0)
            parsed_rows = _read_nonempty_csv_rows(fd)
            fd.seek(pos)

        migrated_rows = _migrate_csv_rows(parsed_rows, fieldnames)
        if target_path is not None and target_path.is_file():
            fd.close()
            try:
                _rewrite_csv_file(target_path, fieldnames, migrated_rows)
            except Exception:
                writer_obj._file_descriptor = open_file(str(target_path), "a")
                writer_obj._verified_file_descriptor = None
                raise
            writer_obj._file_descriptor = open_file(str(target_path), "a")
        else:
            fd.seek(0)
            fd.truncate(0)
            writer = DictWriter(fd, fieldnames=fieldnames, delimiter=";")
            writer.writeheader()
            writer.writerows(migrated_rows)
        writer_obj._verified_file_descriptor = writer_obj._file_descriptor
        return False

    if target_path is not None and target_path.is_file():
        new_path = _next_available_csv_path(str(target_path))
        logger.warning(
            f"Existing CSV '{target_path}' has an incompatible header; writing to '{new_path}' instead."
        )
        fd.close()
        writer_obj.file_path = new_path
        writer_obj._file_descriptor = open_file(new_path, "a")
        writer_obj._verified_file_descriptor = writer_obj._file_descriptor
        return True

    logger.warning(
        "Existing CSV stream has an incompatible header; appending rows without modifying header."
    )
    writer_obj._verified_file_descriptor = fd
    return False


def write_compliance_csv_rows(writer_obj, rows: list) -> None:
    """Write compliance model rows to ``writer_obj._file_descriptor`` safely."""
    try:
        if (
            getattr(writer_obj, "_file_descriptor", None)
            and not writer_obj._file_descriptor.closed
        ):
            if rows:
                fieldnames = [field.upper() for field in rows[0].dict().keys()]
                should_write_header = _ensure_csv_header_compatible(
                    writer_obj, fieldnames
                )
                csv_writer = DictWriter(
                    writer_obj._file_descriptor,
                    fieldnames=fieldnames,
                    delimiter=";",
                )
                if should_write_header:
                    csv_writer.writeheader()
                for row in rows:
                    csv_writer.writerow(
                        {
                            k.upper(): sanitize_csv_value(v)
                            for k, v in row.dict().items()
                        }
                    )
            if writer_obj.close_file or writer_obj._from_cli:
                writer_obj._file_descriptor.close()
    except Exception as error:
        logger.error(
            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
        )


def _without_manual_requirements(compliance: Compliance) -> Compliance:
    """
    Returns the compliance framework without its manual requirements, the ones that map no checks.

    Parameters:
        - compliance (Compliance): A compliance model.

    Returns:
        - Compliance: A copy of the model that keeps only the requirements with checks.
    """
    return compliance.copy(
        update={
            "Requirements": [
                requirement
                for requirement in compliance.Requirements
                if requirement.Checks
            ]
        }
    )


def _emit_manual_requirements_once(transform: Callable) -> Callable:
    """
    Makes a formatter's transform emit the manual requirements once per writer.

    Every formatter appends the manual requirements of the framework after the rows of the
    findings it receives. A writer that streams the findings in batches calls transform once
    per batch, so each manual requirement was written once per batch instead of once per output.

    The transform it returns accepts include_manual, the flag the universal exporters use.
    When the caller does not pass it, the writer decides from its own state: the first batch
    it transforms carries the manual requirements and the rest do not. The state lives in the
    writer because a writer created with no findings has not transformed anything yet, so the
    first batch it receives later still has to carry them.

    Without the manual requirements, transform receives the framework without them. They map
    no checks, so the rows of the findings do not change.

    Parameters:
        - transform (Callable): The transform method of a compliance formatter.

    Returns:
        - Callable: The transform method, emitting the manual requirements once per writer.
    """

    @wraps(transform)
    def guarded_transform(
        self,
        findings,
        compliance,
        *args,
        include_manual: Optional[bool] = None,
        **kwargs,
    ):
        if include_manual is None:
            include_manual = not self._manual_requirements_emitted
        if not include_manual:
            compliance = _without_manual_requirements(compliance)
        result = transform(self, findings, compliance, *args, **kwargs)
        if include_manual:
            self._manual_requirements_emitted = True
        return result

    return guarded_transform


class ComplianceOutput(Output):
    """
    This class represents an abstract base class for defining different types of outputs for findings.

    Attributes:
        _data (list): A list to store transformed data from findings.
        _file_descriptor (TextIOWrapper): A file descriptor to write data to a file.
        _manual_requirements_emitted (bool): Whether transform already emitted the manual requirements.

    Methods:
        __init__: Initializes the Output class with findings, optionally creates a file descriptor.
        data: Property to access the transformed data.
        file_descriptor: Property to access the file descriptor.
        transform: Abstract method to transform findings into a specific format.
        batch_write_data_to_file: Abstract method to write data to a file in batches.
        create_file_descriptor: Method to create a file descriptor for writing data to a file.
    """

    def __init_subclass__(cls, **kwargs) -> None:
        super().__init_subclass__(**kwargs)
        # Guard transform here so that every formatter, current or new, emits the manual
        # requirements once per writer without repeating the check in each of them.
        if "transform" in cls.__dict__:
            cls.transform = _emit_manual_requirements_once(cls.__dict__["transform"])

    def __init__(
        self,
        findings: List[Finding],
        compliance: Compliance,
        file_path: str = None,
        file_extension: str = "",
        from_cli: bool = True,
    ) -> None:
        # TODO: This class needs to be refactored to use the Output class init, methods and properties
        self._data = []
        self._manual_requirements_emitted = False
        self.close_file = False
        self.file_path = file_path
        self.file_descriptor = None
        self._verified_file_descriptor = None
        # This parameter is to avoid refactoring more code, the CLI does not write in batches, the API does
        self._from_cli = from_cli

        if not file_extension and file_path:
            # Compliance reports are always CSV, so just use the last suffix
            # e.g., "cis_5.0_aws.csv" should have extension ".csv", not ".0_aws.csv"
            path_obj = Path(file_path)
            self._file_extension = path_obj.suffix if path_obj.suffix else ""
        if file_extension:
            self._file_extension = file_extension
            self.file_path = f"{file_path}{self.file_extension}"

        if findings:
            # Get the compliance name of the model
            compliance_name = (
                compliance.Framework + "-" + compliance.Version
                if compliance.Version
                else compliance.Framework
            )
            self.transform(findings, compliance, compliance_name)
            if not self._file_descriptor and file_path:
                self.create_file_descriptor(self.file_path)

    def batch_write_data_to_file(self) -> None:
        """
        Writes the findings data to a CSV file in the specific compliance format.

        Returns:
            - None
        """
        write_compliance_csv_rows(self, self._data)
