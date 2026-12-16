import sys

import pytest


@pytest.fixture
def isolated_directoryservice_imports():
    """Restore client and check imports after tests inject an isolated client."""
    module_names = (
        "prowler.providers.aws.services.directoryservice.directoryservice_client",
        "prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled",
    )
    missing = object()
    modules = {}
    attributes = {}
    for name in module_names:
        modules[name] = sys.modules.pop(name, missing)
        parent_name, _, attribute = name.rpartition(".")
        parent = sys.modules.get(parent_name)
        attributes[name] = getattr(parent, attribute, missing)
        if parent is not None and attributes[name] is not missing:
            delattr(parent, attribute)

    try:
        yield
    finally:
        for name in module_names:
            sys.modules.pop(name, None)
            if modules[name] is not missing:
                sys.modules[name] = modules[name]
            parent_name, _, attribute = name.rpartition(".")
            parent = sys.modules.get(parent_name)
            if parent is not None:
                if attributes[name] is not missing:
                    setattr(parent, attribute, attributes[name])
                elif hasattr(parent, attribute):
                    delattr(parent, attribute)
