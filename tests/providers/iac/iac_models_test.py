from types import SimpleNamespace

from prowler.config.config import output_file_timestamp
from prowler.providers.iac.models import IACOutputOptions


def test_iac_output_options_default_and_given_file_name():
    default = IACOutputOptions(SimpleNamespace(output_directory=None), {})
    given = IACOutputOptions(
        SimpleNamespace(output_directory=None, output_filename="report"), {}
    )

    assert default.output_filename == f"prowler-output-iac-{output_file_timestamp}"
    assert given.output_filename == "report"
