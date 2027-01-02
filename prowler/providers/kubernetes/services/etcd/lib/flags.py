import re


def is_flag_enabled(command: list[str] | None, flag: str) -> bool:
    """
    Check whether a boolean etcd flag is turned on in a container command.

    A bare `--flag` means true and `--flag=<value>` is read like Go's
    `strconv.ParseBool`. If the flag appears more than once, the last
    occurrence wins. Flags inside a shell string, such as
    `sh -c "etcd --flag=value"`, are read too.

    Args:
        command (list[str] | None): The container command and arguments.
        flag (str): The flag name, including the leading dashes.

    Returns:
        bool: True if the flag is set to true, False if it is false or missing.
    """
    enabled = False
    for argument in command or []:
        # A shell wrapper (`sh -c "etcd --flag=value"`) holds all the flags in one string
        unquoted = re.sub(r"[\"']", "", argument)
        for token in re.split(r"[\s;&|()<>]+", unquoted):
            name, separator, value = token.partition("=")
            if name == flag:
                enabled = not separator or value.lower() in ("true", "t", "1")
    return enabled
