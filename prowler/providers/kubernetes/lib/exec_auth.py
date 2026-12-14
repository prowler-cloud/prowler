"""Identify exec credentials from the current Kubernetes session."""

from inspect import getclosurevars, isfunction

from kubernetes.client import Configuration
from kubernetes.config import kube_config


def exec_token_loader(
    configuration: Configuration,
) -> kube_config.KubeConfigLoader | None:
    """Return the active loader only for expiring kubeconfig exec tokens."""
    hook = configuration.refresh_api_key_hook
    if not isfunction(hook) or hook.__module__ != kube_config.__name__:
        return None
    # The pinned Python SDK exposes the active loader only through the hook
    # created in KubeConfigLoader._set_config. Never infer it from global state.
    loader = getclosurevars(hook).nonlocals.get("self")
    if not isinstance(loader, kube_config.KubeConfigLoader):
        raise ValueError("Unknown Kubernetes kubeconfig refresh hook")
    user = loader._user
    if not user or "exec" not in user or not hasattr(loader, "expiry"):
        return None
    return loader
