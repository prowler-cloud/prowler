def is_flag_enabled(command, flag):
    """
    Check whether a boolean etcd flag is turned on in a container command.

    A bare `--flag` means true and `--flag=<value>` is read like Go's
    `strconv.ParseBool`. If the flag appears more than once, the last
    occurrence wins.

    Args:
        command (Optional[List[str]]): The container command and arguments.
        flag (str): The flag name, including the leading dashes.

    Returns:
        bool: True if the flag is set to true, False if it is false or missing.
    """
    enabled = False
    for argument in command or []:
        if argument == flag:
            enabled = True
        elif argument.startswith(f"{flag}="):
            value = argument.split("=", 1)[1].strip().lower()
            enabled = value in ("true", "t", "1")
    return enabled
