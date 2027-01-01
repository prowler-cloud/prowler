import json
import queue
import re
import subprocess
import threading
import uuid
from collections import deque
from typing import IO, Callable, Optional, Union

from prowler.lib.logger import logger


class _StreamRequest:
    """Tracks a single command's read marker, timeout state, and result queue."""

    def __init__(
        self, marker: str, timed_out: threading.Event, *, inline_marker: bool
    ) -> None:
        """Create a read request with its own result queue.

        Args:
            marker: End marker for this command's output.
            timed_out: Event set when the caller stops waiting.
            inline_marker: Whether the marker can follow output on the same line.
        """
        self.marker = marker
        self.timed_out = timed_out
        self.inline_marker = inline_marker
        self.result_queue: queue.Queue = queue.Queue(maxsize=1)


class _StreamReader:
    """Serialized single-thread reader for a subprocess output stream."""

    def __init__(
        self,
        stream_getter: Callable[[], Optional[IO[str]]],
        remove_ansi: Callable[[str], str],
    ) -> None:
        """Initialize the queue for a single subprocess stream.

        Args:
            stream_getter: Callback that returns the current subprocess stream.
            remove_ansi: Callback that strips terminal escape codes from output.
        """
        self._stream_getter = stream_getter
        self._remove_ansi = remove_ansi
        self._lock = threading.Lock()
        self._requests: deque[_StreamRequest] = deque()
        self._thread: Optional[threading.Thread] = None

    def enqueue(
        self, marker: str, timed_out: threading.Event, *, inline_marker: bool = False
    ) -> queue.Queue:
        """Queue a read request and ensure a single reader thread is active."""
        request = _StreamRequest(
            marker=self._remove_ansi(marker.strip()),
            timed_out=timed_out,
            inline_marker=inline_marker,
        )
        with self._lock:
            self._requests.append(request)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, daemon=True)
                self._thread.start()
        return request.result_queue

    def cancel_pending(self) -> None:
        """Unblock any pending callers when the session is closed."""
        with self._lock:
            while self._requests:
                request = self._requests.popleft()
                request.timed_out.set()
                self._put_if_empty(request.result_queue, "")

    @staticmethod
    def _put_if_empty(result_queue: queue.Queue, value: str) -> None:
        """Queue a result without waiting or replacing a previous result.

        Args:
            result_queue: Single-slot queue for the request.
            value: Result to queue.
        """
        try:
            result_queue.put_nowait(value)
        except queue.Full:
            pass

    @classmethod
    def _deliver(cls, request: _StreamRequest, value: str) -> None:
        """Deliver a result if its caller is still waiting.

        Args:
            request: Read request that may have timed out.
            value: Output or error text to deliver.
        """
        if not request.timed_out.is_set():
            cls._put_if_empty(request.result_queue, value)

    def _retire(self) -> None:
        """Finish pending requests with empty results and clear the worker."""
        with self._lock:
            while self._requests:
                pending = self._requests.popleft()
                self._deliver(pending, "")
            self._thread = None

    def _run(self) -> None:
        """Read queued requests in order, draining timed-out output to its marker."""
        request: Optional[_StreamRequest] = None
        try:
            while True:
                with self._lock:
                    if not self._requests:
                        self._thread = None
                        return
                    request = self._requests.popleft()

                stream = self._stream_getter()
                if stream is None:
                    self._deliver(request, "")
                    request = None
                    continue

                lines = []
                while True:
                    raw_line = stream.readline()
                    if not raw_line:
                        self._retire()
                        self._deliver(request, "\n".join(lines))
                        return
                    line = self._remove_ansi(raw_line.strip())
                    if line == request.marker or (
                        request.inline_marker and line.endswith(request.marker)
                    ):
                        prefix = line.removesuffix(request.marker).rstrip()
                        if prefix and not request.timed_out.is_set():
                            lines.append(prefix)
                        break
                    # Drop output once timed out so late lines never buffer or leak.
                    if not request.timed_out.is_set():
                        lines.append(line)

                self._deliver(request, "\n".join(lines))
                request = None
        except Exception as error:
            self._retire()
            if request is not None:
                self._deliver(request, str(error))


class PowerShellSession:
    """
    Base class for managing PowerShell sessions.

    This class provides the core functionality for interacting with PowerShell,
    including command execution, output handling, and session management.
    It serves as a foundation for more specific PowerShell implementations.

    Features:
    - Maintains a persistent PowerShell session
    - Handles command execution and output parsing
    - Provides secure input sanitization
    - Manages ANSI escape sequence removal
    - Supports JSON output parsing
    - Implements timeout handling for long-running commands

    Attributes:
        END (str): Marker string used to signal the end of PowerShell command output.
        process (subprocess.Popen): The underlying PowerShell subprocess with open stdin, stdout, and stderr streams.

    Note:
        This is an abstract base class that should be extended by specific implementations
        for different PowerShell use cases.
    """

    END = "<END>"

    def __init__(self):
        """
        Initialize a persistent PowerShell session.

        Creates a subprocess running PowerShell with pipes for stdin, stdout, and stderr.
        The session is configured to run in interactive mode with no exit.

        Note:
            This is a base implementation that should be extended by subclasses
            to add specific initialization logic (e.g., credential setup).
        """
        powershell_cmd = "pwsh"
        self.process = subprocess.Popen(
            [powershell_cmd, "-NoExit", "-Command", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._command_lock = threading.Lock()
        self._stdout_reader = _StreamReader(
            lambda: self.process.stdout if self.process else None,
            lambda text: self.remove_ansi(text),
        )
        self._stderr_reader = _StreamReader(
            lambda: self.process.stderr if self.process else None,
            lambda text: self.remove_ansi(text),
        )

    def sanitize(self, credential: str) -> str:
        """
        Sanitize input to prevent command injection.

        Filters the input string to allow only letters, numbers, @, periods, underscores,
        plus signs, and hyphens. This is a security measure to prevent command injection
        attacks through credential input.

        Args:
            credential (str): The string to sanitize.

        Returns:
            str: The sanitized string containing only allowed characters.

        Example:
            >>> sanitize("user@domain.com!@#$")
            "user@domain.com"
        """
        return re.sub(r"[^a-zA-Z0-9@._+\-]", "", credential)

    def remove_ansi(self, text: str) -> str:
        """
        Remove ANSI color codes and other escape sequences from PowerShell output.

        PowerShell often includes ANSI escape sequences in its output for terminal
        coloring and formatting. This method strips these sequences to produce clean,
        parseable text that can be processed programmatically.

        Args:
            text (str): Raw text containing ANSI escape sequences from PowerShell output.

        Returns:
            str: Clean text with all ANSI escape sequences removed, suitable for parsing.

        Example:
            >>> remove_ansi("\x1b[32mSuccess\x1b[0m")
            "Success"
        """
        ansi_escape = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
        return ansi_escape.sub("", text)

    def _create_end_marker(self) -> str:
        """Generate a unique per-command end marker derived from END."""
        return f"{self.END}:{uuid.uuid4().hex}"

    def _enqueue_read(
        self, end_marker: str, *, inline_marker: bool = False
    ) -> tuple[threading.Event, queue.Queue, queue.Queue]:
        """Register synchronized stdout and stderr read requests for one marker."""
        timed_out = threading.Event()
        result_queue = self._stdout_reader.enqueue(
            end_marker, timed_out, inline_marker=inline_marker
        )
        error_queue = self._stderr_reader.enqueue(
            f"Write-Error: {end_marker}", timed_out, inline_marker=inline_marker
        )
        return timed_out, result_queue, error_queue

    def _await_output(
        self,
        pending: tuple[threading.Event, queue.Queue, queue.Queue],
        timeout: Union[int, float] = 10,
        default: str = "",
    ) -> str:
        """Wait for queued command output, logging and marking timed-out reads."""
        timed_out, result_queue, error_queue = pending
        error_result = None
        try:
            result = result_queue.get(timeout=timeout) or default
            error_result = error_queue.get(timeout=1)
        except queue.Empty:
            timed_out.set()
            logger.warning(f"PowerShell output read timed out after {timeout} seconds.")
            result = default

        if error_result:
            self._process_error(error_result)

        return result

    def execute(
        self, command: str, json_parse: bool = False, timeout: Union[int, float] = 10
    ) -> Union[str, dict]:
        """
        Send a command to PowerShell and retrieve its output.

        Executes the given command in the PowerShell session, appends a unique
        per-command end marker, and parses the output as JSON if requested. The
        command is executed asynchronously with a timeout mechanism.

        Args:
            command (str): PowerShell command to execute.
            json_parse (bool, optional): Whether to parse output as JSON.
                Defaults to False.
            timeout (Union[int, float], optional): Maximum seconds to wait for
                command output. Defaults to 10.

        Returns:
            Union[str, dict]: Parsed JSON output if ``json_parse`` is True
                (or ``{}`` if empty/unparseable), otherwise the raw string output.

        Example:
            >>> execute("Get-Process | ConvertTo-Json")
            {"Name": "process1", "Id": 1234}
        """
        end_marker = self._create_end_marker()
        # Keep stdin command/marker writes and reader queue order identical.
        with self._command_lock:
            self.process.stdin.write(f"{command}\n")
            self.process.stdin.write(f"Write-Output '{end_marker}'\n")
            self.process.stdin.write(f"Write-Error '{end_marker}'\n")
            pending = self._enqueue_read(end_marker, inline_marker=True)

        output = self._await_output(pending, timeout=timeout, default="")
        return self.json_parse_output(output) if json_parse else output

    def read_output(
        self,
        timeout: Union[int, float] = 10,
        default: str = "",
        end_marker: Optional[str] = None,
    ) -> str:
        """
        Read output from a process with timeout functionality.

        This method reads lines from process stdout and stderr using synchronized
        single-stream readers until it encounters the end marker for each stream.
        If reading stdout takes longer than the timeout period, the method logs a
        warning and returns a default value while draining the timed-out command's
        remaining output in the background so it cannot leak into subsequent calls.

        Any errors from stderr are logged but do not affect the return value.

        Args:
            timeout (Union[int, float], optional): Maximum time in seconds to wait
                for stdout output. Defaults to 10.
            default (str, optional): Value to return if stdout timeout occurs.
                Defaults to empty string.
            end_marker (Optional[str], optional): Marker string marking the end
                of command output. Defaults to ``self.END``.

        Returns:
            str: The stdout output if available, otherwise the default value.
                Errors from stderr are logged but not returned.
        """
        pending = self._enqueue_read(end_marker or self.END)
        return self._await_output(pending, timeout=timeout, default=default)

    def _process_error(self, error_result: str) -> None:
        """
        Process error output from the PowerShell command.

        Subclasses can override this to provide custom error handling.

        Args:
            error_result (str): The error output from the PowerShell command.
        """
        logger.error(f"PowerShell error output: {error_result}")

    def json_parse_output(self, output: str) -> dict:
        """
        Parse command execution output to JSON format.

        Searches for a JSON object in the output string and parses it.
        The method looks for both object and array JSON structures.

        Args:
            output (str): The string output from a PowerShell command.

        Returns:
            dict: Parsed JSON object if found, otherwise an empty dictionary.

        Raises:
            JSONDecodeError: If the JSON parsing fails.

        Example:
            >>> json_parse_output('Some text {"key": "value"} more text')
            {"key": "value"}
        """
        if output == "":
            return {}

        decoder = json.JSONDecoder()
        for index, character in enumerate(output):
            if character not in ("{", "["):
                continue
            try:
                parsed_json, _ = decoder.raw_decode(output[index:])
                return parsed_json
            except json.JSONDecodeError:
                continue

        logger.error(
            f"Unexpected PowerShell output: {output}\n",
        )

        return {}

    def close(self) -> None:
        """
        Terminate the PowerShell session.

        Sends an exit command to PowerShell and terminates the subprocess.
        This method should be called when the session is no longer needed
        to ensure proper cleanup of resources.

        Note:
            It's important to call this method when done with the session
            to prevent resource leaks.
        """
        if self.process:
            try:
                # Send exit command
                self.process.stdin.write("exit\n")
                self.process.stdin.flush()

                # Terminate the process
                self.process.terminate()

                # Wait for the process to finish
                self.process.wait(timeout=5)
            except Exception:
                # If process is still running, force kill it
                self.process.kill()
            finally:
                # Close all pipes
                self.process.stdin.close()
                self.process.stdout.close()
                self.process.stderr.close()
                self.process = None
                self._stdout_reader.cancel_pending()
                self._stderr_reader.cancel_pending()
