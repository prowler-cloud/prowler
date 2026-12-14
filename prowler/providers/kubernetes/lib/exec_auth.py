"""Identify kubeconfig credentials that can run a helper during refresh."""

from inspect import getclosurevars, isfunction

from kubernetes.client import Configuration
from kubernetes.config import kube_config


def expiring_token_loader(
    configuration: Configuration,
) -> kube_config.KubeConfigLoader | None:
    """Return the active loader when the SDK would refresh an expiring token."""
    hook = configuration.refresh_api_key_hook
    if not isfunction(hook) or hook.__module__ != kube_config.__name__:
        return None
    # The pinned Python SDK exposes the active loader only through the hook
    # created in KubeConfigLoader._set_config. Never infer it from global state.
    loader = getclosurevars(hook).nonlocals.get("self")
    if not isinstance(loader, kube_config.KubeConfigLoader):
        raise ValueError("Unknown Kubernetes kubeconfig refresh hook")
    return loader if hasattr(loader, "expiry") else None
