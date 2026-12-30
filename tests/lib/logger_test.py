import json
import os
import re
from contextlib import contextmanager
from unittest import mock

import pytest

from prowler.lib.logger import logger, set_logging_config


@contextmanager
def logging_config(*args, **kwargs):
    """Apply set_logging_config without the handlers that pytest adds to the root logger."""
    level = logger.level
    with (
        mock.patch.object(logger, "handlers", []),
        mock.patch.dict(os.environ),
    ):
        # The environment variable takes precedence over the argument
        os.environ.pop("LOG_LEVEL", None)
        set_logging_config(*args, **kwargs)
        try:
            yield
        finally:
            for handler in logger.handlers:
                handler.close()
            logger.setLevel(level)


class TestJSONLogs:
    @pytest.mark.parametrize(
        "message",
        [
            'field "name" is not valid',
            "first line\nsecond line\r\n\tthird line",
            r"C:\new\path \d+",
            "unicode\x85line\u2028separators\u2029",
        ],
    )
    def test_message_is_escaped(self, message, tmp_path, capsys):
        log_file = tmp_path / "prowler.log"

        with logging_config("ERROR", log_file=str(log_file), only_logs=True):
            logger.error(message)

        for output in (log_file.read_text(), capsys.readouterr().err):
            lines = output.splitlines()
            assert len(lines) == 1
            assert json.loads(lines[0])["message"] == message

    def test_traceback_is_part_of_the_message(self, tmp_path):
        log_file = tmp_path / "prowler.log"

        with logging_config("ERROR", log_file=str(log_file)):
            try:
                raise ValueError("invalid value")
            except ValueError:
                logger.exception("Unexpected error")

        lines = log_file.read_text().splitlines()
        assert len(lines) == 1
        message = json.loads(lines[0])["message"]
        assert message.startswith("Unexpected error\nTraceback")
        assert message.endswith("ValueError: invalid value")

    def test_format_of_plain_messages(self, tmp_path):
        log_file = tmp_path / "prowler.log"

        with logging_config("ERROR", log_file=str(log_file)):
            logger.error("Access denied in %s", "eu-west-1")

        assert re.fullmatch(
            r'\{"timestamp": "[\d-]+ [\d:,]+", "filename": "logger_test\.py:\d+", '
            r'"level": "ERROR", "module": "logger_test", '
            r'"message": "Access denied in eu-west-1"\}\n',
            log_file.read_text(),
        )
