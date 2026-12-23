import queue
import threading
from unittest.mock import MagicMock, patch

from prowler.lib.powershell.powershell import _StreamReader
from prowler.providers.m365.lib.powershell.m365_powershell import PowerShellSession


class TestPowerShellSession:
    @patch("subprocess.Popen")
    def test_init(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        mock_popen.assert_called_once()
        assert session.process == mock_process
        assert session.END == "<END>"
        session.close()

    @patch("subprocess.Popen")
    def test_sanitize(self, _):
        session = PowerShellSession()

        test_cases = [
            ("test@example.com", "test@example.com"),
            ("test@example.com!", "test@example.com"),
            ("test@example.com#", "test@example.com"),
            ("test@example.com$", "test@example.com"),
            ("test@example.com%", "test@example.com"),
            ("test@example.com^", "test@example.com"),
            ("test@example.com&", "test@example.com"),
            ("test@example.com*", "test@example.com"),
            ("test@example.com(", "test@example.com"),
            ("test@example.com)", "test@example.com"),
            ("test@example.com-", "test@example.com-"),
            ("test@example.com_", "test@example.com_"),
            ("test@example.com+", "test@example.com+"),
            ("test_;echo pwned;password", "test_echopwnedpassword"),
        ]

        for input_str, expected in test_cases:
            assert session.sanitize(input_str) == expected
        session.close()

    @patch("subprocess.Popen")
    def test_remove_ansi(self, mock_popen):
        session = PowerShellSession()

        test_cases = [
            ("\x1b[32mSuccess\x1b[0m", "Success"),
            ("\x1b[31mError\x1b[0m", "Error"),
            ("\x1b[33mWarning\x1b[0m", "Warning"),
            ("Normal text", "Normal text"),
            ("\x1b[1mBold\x1b[0m", "Bold"),
        ]

        for input_str, expected in test_cases:
            assert session.remove_ansi(input_str) == expected
        session.close()

    @patch("subprocess.Popen")
    def test_execute(self, mock_popen):
        """Test the execute method with various scenarios:
        - Normal command execution
        - JSON parsing enabled
        - Timeout handling
        - Error handling
        """
        # Setup
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        # Test 1: Normal command execution
        with patch(
            "prowler.lib.powershell.powershell.uuid.uuid4",
            side_effect=[
                MagicMock(hex="1"),
                MagicMock(hex="2"),
                MagicMock(hex="3"),
                MagicMock(hex="4"),
            ],
        ):
            marker1 = f"{session.END}:1"
            mock_process.stdout.readline.side_effect = [
                "Hello World\n",
                f"{marker1}\n",
            ]
            mock_process.stderr.readline.return_value = f"Write-Error: {marker1}\n"
            with patch.object(session, "remove_ansi", side_effect=lambda x: x):
                result = session.execute("Get-Command")
                assert result == "Hello World"
                mock_process.stdin.write.assert_any_call("Get-Command\n")
                mock_process.stdin.write.assert_any_call(f"Write-Output '{marker1}'\n")
                mock_process.stdin.write.assert_any_call(f"Write-Error '{marker1}'\n")

            # Test 2: JSON parsing enabled
            marker2 = f"{session.END}:2"
            mock_process.stdout.readline.side_effect = [
                '{"key": "value"}\n',
                f"{marker2}\n",
            ]
            mock_process.stderr.readline.return_value = f"Write-Error: {marker2}\n"
            with patch.object(session, "remove_ansi", side_effect=lambda x: x):
                with patch.object(
                    session, "json_parse_output", return_value={"key": "value"}
                ) as mock_json_parse:
                    result = session.execute("Get-Command", json_parse=True)
                    assert result == {"key": "value"}
                    mock_json_parse.assert_called_once_with('{"key": "value"}')

            # Test 3: Timeout handling
            marker3 = f"{session.END}:3"
            mock_process.stdout.readline.side_effect = [
                "test output\n"
            ]  # No END marker
            mock_process.stderr.readline.return_value = f"Write-Error: {marker3}\n"
            result = session.execute("Get-Command", timeout=0.1)
            assert result == ""

            # Test 4: Error handling
            marker4 = f"{session.END}:4"
            mock_process.stdout.readline.side_effect = ["\n", f"{marker4}\n"]
            mock_process.stderr.readline.side_effect = [
                "Write-Error: This is an error\n",
                f"Write-Error: {marker4}\n",
            ]
            with patch.object(session, "remove_ansi", side_effect=lambda x: x):
                with patch("prowler.lib.logger.logger.error") as mock_error:
                    result = session.execute("Get-Command")
                    assert result == ""
                    mock_error.assert_called_once_with(
                        "PowerShell error output: Write-Error: This is an error"
                    )

        session.close()

    @patch("subprocess.Popen")
    def test_read_output(self, mock_popen):
        """Test the read_output method with various scenarios:
        - Normal stdout output
        - Error in stderr
        - Timeout in stdout
        - Empty output
        """
        # Setup
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        # Test 1: Normal stdout output
        mock_process.stdout.readline.side_effect = ["Hello World\n", f"{session.END}\n"]
        mock_process.stderr.readline.return_value = f"Write-Error: {session.END}\n"
        with patch.object(session, "remove_ansi", side_effect=lambda x: x):
            result = session.read_output()
            assert result == "Hello World"

        # Test 2: Error in stderr
        mock_process.stdout.readline.side_effect = ["\n", f"{session.END}\n"]
        mock_process.stderr.readline.side_effect = [
            "Write-Error: This is an error\n",
            f"Write-Error: {session.END}\n",
        ]
        with patch.object(session, "remove_ansi", side_effect=lambda x: x):
            with patch("prowler.lib.logger.logger.error") as mock_error:
                result = session.read_output()
                assert result == ""
                mock_error.assert_called_once_with(
                    "PowerShell error output: Write-Error: This is an error"
                )

        # Test 3: Timeout in stdout
        mock_process.stdout.readline.side_effect = ["test output\n"]  # No END marker
        mock_process.stderr.readline.return_value = f"Write-Error: {session.END}\n"
        result = session.read_output(timeout=0.1, default="timeout")
        assert result == "timeout"

        # Test 4: Empty output
        mock_process.stdout.readline.side_effect = [f"{session.END}\n"]
        mock_process.stderr.readline.return_value = f"Write-Error: {session.END}\n"
        result = session.read_output()
        assert result == ""

        session.close()

    @patch("subprocess.Popen")
    def test_json_parse_output(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        test_cases = [
            ('{"key": "value"}', {"key": "value"}),
            ('[{"key": "value"}]', [{"key": "value"}]),
            (
                '[{"key": "value"},{"key": "value"}]',
                [{"key": "value"}, {"key": "value"}],
            ),
            ("[{}]", [{}]),
            ("[{},{}]", [{}, {}]),
            ("not json", {}),
            ("", {}),
        ]

        for input_str, expected in test_cases:
            result = session.json_parse_output(input_str)
            assert result == expected
        session.close()

    @patch("subprocess.Popen")
    def test_json_parse_output_logging(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        # Test warning for non-JSON output
        with patch("prowler.lib.logger.logger.error") as mock_error:
            result = session.json_parse_output("some text without json")
            assert result == {}
            mock_error.assert_called_once_with(
                "Unexpected PowerShell output: some text without json\n"
            )

        session.close()

    @patch("subprocess.Popen")
    def test_json_parse_output_with_text_around_json(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        # Test JSON extraction from text with surrounding content
        result = session.json_parse_output('some text {"key": "value"} more text')
        assert result == {"key": "value"}

        result = session.json_parse_output('prefix [{"key": "value"}] suffix')
        assert result == [{"key": "value"}]

        result = session.json_parse_output(
            'INFO {context data} {"key": "value", "list": [1, 2]} extra'
        )
        assert result == {"key": "value", "list": [1, 2]}

        result = session.json_parse_output('{"key": "value"} trailing {log}')
        assert result == {"key": "value"}

        # Test non-JSON text returns empty dict
        result = session.json_parse_output("just some text")
        assert result == {}

        session.close()

    @patch("subprocess.Popen")
    def test_json_parse_output_empty(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        # Test empty string
        result = session.json_parse_output("")
        assert result == {}

        session.close()

    @patch("subprocess.Popen")
    def test_close(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        session.close()

        mock_process.stdin.flush.assert_called_once()
        mock_process.terminate.assert_called_once()
        mock_process = None

    @staticmethod
    def _make_piped_process(handler):
        """Create a mock Popen process backed by thread-safe pipe queues."""
        stdout_q = queue.Queue()
        stderr_q = queue.Queue()
        command_q = queue.Queue()
        written_lines = []

        class _PipeReader:
            def __init__(self, q):
                self._q = q

            def readline(self):
                return self._q.get()

            def close(self):
                self._q.put("")

        class _PipeWriter:
            def write(self, data):
                text = data.rstrip("\n")
                if text == "exit":
                    command_q.put(None)
                    return
                written_lines.append(text)
                if text.startswith("Write-Error '") and len(written_lines) >= 3:
                    cmd = written_lines[-3]
                    marker = text[len("Write-Error '") : -1]
                    command_q.put((cmd, marker))

            def flush(self):
                pass

            def close(self):
                pass

        def worker():
            while True:
                item = command_q.get()
                if item is None:
                    stdout_q.put("")
                    stderr_q.put("")
                    return
                cmd, marker = item
                handler(cmd, marker, stdout_q, stderr_q)

        threading.Thread(target=worker, daemon=True).start()

        mock_process = MagicMock()
        mock_process.stdin = _PipeWriter()
        mock_process.stdout = _PipeReader(stdout_q)
        mock_process.stderr = _PipeReader(stderr_q)
        mock_process.terminate.side_effect = lambda: command_q.put(None)
        return mock_process, written_lines

    @patch("subprocess.Popen")
    def test_execute_uses_unique_end_markers(self, mock_popen):
        def handler(cmd, marker, stdout_q, stderr_q):
            stdout_q.put(f"out:{cmd}\n")
            stdout_q.put(f"{marker}\n")
            stderr_q.put(f"Write-Error: {marker}\n")

        mock_process, written_lines = self._make_piped_process(handler)
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        assert session.execute("cmd1") == "out:cmd1"
        assert session.execute("cmd2") == "out:cmd2"

        markers = [
            line[len("Write-Output '") : -1]
            for line in written_lines
            if line.startswith("Write-Output '")
        ]
        assert len(markers) == 2
        assert markers[0] != markers[1]
        assert all(m.startswith(f"{session.END}:") for m in markers)
        session.close()

    @patch("subprocess.Popen")
    def test_execute_timeout_drains_late_output_without_leaking(self, mock_popen):
        slow_started = threading.Event()
        release_slow = threading.Event()

        def handler(cmd, marker, stdout_q, stderr_q):
            if cmd == "slow":
                slow_started.set()
                release_slow.wait(timeout=5)
                stdout_q.put("slow output\n")
                stdout_q.put(f"{marker}\n")
                stderr_q.put("Write-Error: late slow error\n")
                stderr_q.put(f"Write-Error: {marker}\n")
            else:
                stdout_q.put(f"{cmd}\n")
                stdout_q.put(f"{marker}\n")
                stderr_q.put(f"Write-Error: {marker}\n")

        mock_process, _ = self._make_piped_process(handler)
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        assert session.execute("ready", timeout=2) == "ready"

        with (
            patch("prowler.lib.logger.logger.warning") as mock_warning,
            patch("prowler.lib.logger.logger.error") as mock_error,
        ):
            assert session.execute("slow", timeout=0.05) == ""
            assert slow_started.wait(timeout=1)
            assert mock_warning.call_count == 1

            # Subsequent command sent while slow command is still running also times out.
            assert session.execute("c2", timeout=0.05) == ""
            assert mock_warning.call_count == 2

            # Unblock slow command while c3 is waiting; c3 must receive only its own output.
            timer = threading.Timer(0.05, release_slow.set)
            timer.start()
            try:
                assert session.execute("c3", timeout=2) == "c3"
            finally:
                timer.cancel()

            assert session.execute("c4", timeout=2) == "c4"
            mock_error.assert_not_called()

        session.close()

    @patch("subprocess.Popen")
    def test_execute_json_after_timeout_does_not_leak(self, mock_popen):
        release_slow = threading.Event()

        def handler(cmd, marker, stdout_q, stderr_q):
            if cmd == "slow-json":
                release_slow.wait(timeout=5)
                stdout_q.put('{"stale": true}\n')
            else:
                stdout_q.put('{"fresh": 1}\n')
            stdout_q.put(f"{marker}\n")
            stderr_q.put(f"Write-Error: {marker}\n")

        mock_process, _ = self._make_piped_process(handler)
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        with patch("prowler.lib.logger.logger.warning") as mock_warning:
            assert session.execute("slow-json", json_parse=True, timeout=0.05) == {}
            mock_warning.assert_called_once()

        release_slow.set()
        assert session.execute("fast-json", json_parse=True, timeout=2) == {"fresh": 1}
        session.close()

    @patch("subprocess.Popen")
    def test_execute_ignores_literal_end_in_output(self, mock_popen):
        def handler(cmd, marker, stdout_q, stderr_q):
            stdout_q.put(f"{PowerShellSession.END}\n")
            stdout_q.put("after literal end\n")
            stdout_q.put(f"{marker}\n")
            stderr_q.put(f"Write-Error: {marker}\n")

        mock_process, _ = self._make_piped_process(handler)
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        result = session.execute("Get-Data", timeout=2)
        assert result == f"{session.END}\nafter literal end"
        session.close()

    @patch("subprocess.Popen")
    def test_execute_handles_a_marker_after_unterminated_output(self, mock_popen):
        def handler(cmd, marker, stdout_q, stderr_q):
            stdout_q.put(f"{cmd}{marker}\n")
            stderr_q.put(f"Write-Error: {marker}\n")

        mock_popen.return_value, _ = self._make_piped_process(handler)
        session = PowerShellSession()
        try:
            assert session.execute("first", timeout=1) == "first"
            assert session.execute("second", timeout=1) == "second"
        finally:
            session.close()

    @patch("subprocess.Popen")
    def test_read_output_normalizes_a_custom_marker_and_matches_the_whole_line(
        self, mock_popen
    ):
        mock_popen.return_value.stdout.readline.side_effect = [
            "NOT DONE\n",
            "output\n",
            "DONE \n",
            AssertionError("read past the marker"),
        ]
        mock_popen.return_value.stderr.readline.return_value = "Write-Error: DONE \n"
        session = PowerShellSession()
        try:
            assert session.read_output(timeout=1, end_marker="DONE ") == (
                "NOT DONE\noutput"
            )
        finally:
            session.close()

    @patch("subprocess.Popen")
    def test_read_output_handles_eof(self, mock_popen):
        mock_process = MagicMock()
        mock_popen.return_value = mock_process
        session = PowerShellSession()

        mock_process.stdout.readline.side_effect = ["partial\n", ""]
        mock_process.stderr.readline.return_value = ""
        with patch.object(session, "remove_ansi", side_effect=lambda x: x):
            assert session.read_output(timeout=1) == "partial"

        session.close()

    def test_reader_restarts_when_a_command_is_queued_after_a_read_error(self):
        stream = MagicMock()
        stream.readline.side_effect = [OSError("read failed"), "next output\n", "NEXT\n"]
        reader = _StreamReader(lambda: stream, lambda line: line)
        deliver = reader._deliver
        next_results = []

        def queue_next_command(request, value):
            if value == "read failed":
                next_results.append(reader.enqueue("NEXT", threading.Event()))
            deliver(request, value)

        with patch.object(reader, "_deliver", side_effect=queue_next_command):
            first_result = reader.enqueue("FIRST", threading.Event())
            assert first_result.get(timeout=1) == "read failed"
            assert next_results[0].get(timeout=1) == "next output"
