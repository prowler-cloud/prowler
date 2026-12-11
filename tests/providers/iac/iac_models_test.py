from types import SimpleNamespace

from prowler.config.config import output_file_timestamp
from prowler.providers.iac.models import IACOutputOptions


def test_iac_output_options_default_file_name():
    options = IACOutputOptions(SimpleNamespace(output_directory=None), {})

    assert options.output_filename == f"prowler-output-iac-{output_file_timestamp}"


def test_iac_output_options_given_file_name():
    options = IACOutputOptions(
        SimpleNamespace(output_directory=None, output_filename="report"), {}
    )

    assert options.output_filename == "report"
