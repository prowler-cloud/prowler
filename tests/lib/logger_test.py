import logging
import os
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


class TestLibraryLogLevel:
    @pytest.mark.parametrize(
        "library_log_level, expected",
        [
            (None, ["prowler info", "library info", "library error"]),
            ("ERROR", ["prowler info", "library error"]),
            # It does not show logs below the log level
            ("DEBUG", ["prowler info", "library info", "library error"]),
        ],
    )
    def test_library_log_level(self, library_log_level, expected, tmp_path, capsys):
        log_file = tmp_path / "prowler.log"
        library_logger = logging.getLogger("azure.core.pipeline")

        with logging_config(
            "INFO", log_file=str(log_file), library_log_level=library_log_level
        ):
            logger.info("prowler info")
            library_logger.debug("library debug")
            library_logger.info("library info")
            library_logger.error("library error")

        messages = ["prowler info", "library debug", "library info", "library error"]
        for output in (log_file.read_text(), capsys.readouterr().err):
            assert [message for message in messages if message in output] == expected
