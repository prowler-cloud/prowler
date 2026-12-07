def is_public_cidr(cidr: str) -> bool:
    """Return True when the CIDR represents public/unrestricted access."""
    return cidr in ("0.0.0.0/0", "::/0")


def port_in_range(port_range: str, target_port: int) -> bool:
    """
    Check if target_port is within the provided port range.

    Port range examples:
    - "-1/-1" -> all ports (Alibaba Cloud wildcard)
    - "3389/3389" -> single port range
    - "1/65535" -> port range
    - "22" -> single port
    """
    if not isinstance(port_range, str) or not port_range:
        return False

    try:
        if "/" in port_range:
            from_port, to_port = map(int, port_range.split("/"))
            if from_port == -1 and to_port == -1:
                return True
            if from_port < 0 or to_port < 0:
                return False
            return from_port <= target_port <= to_port
        return int(port_range) == target_port
    except ValueError:
        return False
