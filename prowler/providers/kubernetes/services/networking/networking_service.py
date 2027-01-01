"""Collect complete namespaced Pod and NetworkPolicy lists for coverage analysis."""

import json
import re
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from copy import copy
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import partial
from random import uniform
from time import monotonic, sleep
from typing import TypeVar, overload

from kubernetes.client import ApiClient, ApiException, CoreV1Api, NetworkingV1Api
from urllib3 import HTTPResponse, Timeout
from urllib3 import exceptions as transport_errors

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.lib.logger import logger
from prowler.providers.kubernetes.kubernetes_provider import KubernetesProvider
from prowler.providers.kubernetes.lib.service.service import KubernetesService
from prowler.providers.kubernetes.services.networking.lib.selector import (
    parse_label_selector as _parse_selector,
)
from prowler.providers.kubernetes.services.networking.lib.transport import (
    BudgetExpired as _BudgetExpired,
)
from prowler.providers.kubernetes.services.networking.lib.transport import (
    ListHTTPPool,
    ListHTTPSPool,
    bounded_read,
    collection_refresh,
)
from prowler.providers.kubernetes.services.networking.networking_models import (
    CollectionError,
    CollectionStatus,
    CoveragePod,
    Direction,
    ErrorCode,
    ListCollectionState,
    NamespaceAuditResult,
    NamespaceCollection,
    NetworkPolicy,
    NetworkPolicyRule,
    ResourceKind,
    ResourceReference,
)

_LIST_TIMEOUT = 60
_SERVER_TIMEOUT = 10
_CONNECT_TIMEOUT = 3
_READ_TIMEOUT = 15
_MAX_PAGE_ATTEMPTS = 3
_RESPONSE_CHUNK_SIZE = 64 * 1024

_RESOURCE_TYPES = {
    ResourceKind.PODS: ("Pod", "v1"),
    ResourceKind.NETWORK_POLICIES: ("NetworkPolicy", "networking.k8s.io/v1"),
}
_HTTP_ERRORS = {
    401: ErrorCode.HTTP_401,
    403: ErrorCode.HTTP_403,
    404: ErrorCode.HTTP_404,
    410: ErrorCode.TOKEN_EXPIRED,
    429: ErrorCode.HTTP_429,
}
_RETRYABLE_HTTP = {ErrorCode.HTTP_429, ErrorCode.HTTP_5XX}
_RETRYABLE_ERRORS = _RETRYABLE_HTTP | {ErrorCode.TIMEOUT, ErrorCode.TRANSIENT_TRANSPORT}
_PORT_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")

T = TypeVar("T", CoveragePod, NetworkPolicy)


class _InvalidResponse(ValueError):
    """An HTTP response could not be used as a valid list page."""


class _ClientInitializationError(Exception):
    """The collection client could not be initialized."""


class _PageCollectionError(Exception):
    """A terminal page failure with the actual number of request attempts."""

    def __init__(self, error: CollectionError, requests: int) -> None:
        """Keep only sanitized diagnostic data."""
        super().__init__(error.code.value)
        self.error = error
        self.requests = requests


class _ListDeadline:
    """Share the active LIST deadline with pooled connections without retaining the client."""

    expires_at: float = 0.0

    def remaining(self) -> float:
        """Return the time left for the current operation."""
        remaining = self.expires_at - monotonic()
        if remaining <= 0:
            raise _BudgetExpired
        return remaining


class _CollectionApiClient(ApiClient):
    """Use the SDK's connection pool and return raw GET responses at all statuses."""

    def __init__(self, configuration, cookie=None) -> None:
        """Keep credentials, logging and deadlines local to this client."""
        self.deadline = _ListDeadline()
        self._collection_token = collection_refresh(configuration)
        super().__init__(configuration, cookie=cookie)
        self.rest_client.pool_manager.pool_classes_by_scheme = {
            "http": partial(ListHTTPPool, remaining=self.deadline.remaining),
            "https": partial(ListHTTPSPool, remaining=self.deadline.remaining),
        }

    def update_params_for_auth(
        self,
        headers: dict[str, str],
        querys: list[tuple[str, object]],
        auth_settings: list[str] | None,
    ) -> None:
        """Check token expiry and classify refresh failures before transport."""
        try:
            if self._collection_token is not None:
                self._collection_token.refresh(
                    self.configuration, self.deadline.remaining()
                )
            super().update_params_for_auth(headers, querys, auth_settings)
        except _BudgetExpired:
            raise
        except Exception:
            raise ApiException(status=0) from None

    def request(
        self,
        method: str,
        url: str,
        query_params: list[tuple[str, object]] | None = None,
        headers: dict[str, str] | None = None,
        post_params: list | None = None,
        body: object = None,
        _preload_content: bool = True,
        _request_timeout: tuple[float, float] | None = None,
    ) -> HTTPResponse:
        """Send the request prepared by the SDK and leave response reads to the collector."""
        # SDK 32.0.1's REST client eagerly reads the body when it raises ApiException.
        if (
            method != "GET"
            or _preload_content
            or _request_timeout is None
            or post_params
            or body
        ):
            raise ValueError("The collection client requires a bounded raw GET request")
        remaining = self.deadline.remaining()
        connect, read = _request_timeout
        return self.rest_client.pool_manager.request(
            method,
            url,
            fields=query_params,
            headers=headers,
            timeout=Timeout(connect=min(remaining, connect), read=min(remaining, read)),
            preload_content=False,
            redirect=False,
        )


def _object(value: object, field: str, keys: tuple[str, ...] | None = None) -> dict:
    if not isinstance(value, dict):
        raise _InvalidResponse(f"{field} must be an object")
    if keys is not None and value.keys() - set(keys):
        raise _InvalidResponse(f"{field} contains unsupported fields")
    return value


def _array(value: object, field: str) -> list:
    if not isinstance(value, list):
        raise _InvalidResponse(f"{field} must be an array")
    return value


def _parse_reference(
    item: dict, namespace: str, kind: ResourceKind
) -> tuple[ResourceReference, dict]:
    object_kind, api_version = _RESOURCE_TYPES[kind]
    if (
        item.get("kind", object_kind) != object_kind
        or item.get("apiVersion", api_version) != api_version
    ):
        raise _InvalidResponse("Unexpected resource type")
    metadata = _object(item.get("metadata"), "metadata")
    ref = ResourceReference(metadata["uid"], metadata["name"], metadata["namespace"])
    if ref.namespace != namespace:
        raise _InvalidResponse("Resource namespace does not match the list scope")
    return ref, metadata


def _parse_pod(item: dict, namespace: str) -> CoveragePod:
    ref, metadata = _parse_reference(item, namespace, ResourceKind.PODS)
    spec = _object(item.get("spec"), "spec")
    return CoveragePod(
        ref=ref,
        labels=_object(metadata.get("labels", {}), "metadata.labels"),
        host_network=spec.get("hostNetwork", False),
    )


def _validate_peer(value: object) -> None:
    peer = _object(value, "peer", ("podSelector", "namespaceSelector", "ipBlock"))
    if not peer:
        raise _InvalidResponse("A peer requires a selector or IP block")
    if "ipBlock" in peer:
        if len(peer) != 1:
            raise _InvalidResponse("An IP block cannot be combined with selectors")
        block = _object(peer["ipBlock"], "ipBlock", ("cidr", "except"))
        cidrs = [block.get("cidr"), *_array(block.get("except", []), "ipBlock.except")]
        if any(not isinstance(cidr, str) or not cidr for cidr in cidrs):
            raise _InvalidResponse("IP block CIDRs must be nonempty strings")
        return
    for selector in peer.values():
        _parse_selector(selector)


def _validate_port(value: object) -> None:
    spec = _object(value, "port", ("protocol", "port", "endPort"))
    if spec.get("protocol", "TCP") not in ("TCP", "UDP", "SCTP"):
        raise _InvalidResponse("Unknown NetworkPolicy protocol")
    port = spec.get("port")
    if "port" in spec:
        if type(port) is int:
            if not 1 <= port <= 65535:
                raise _InvalidResponse("Port number is outside the valid range")
        elif (
            not isinstance(port, str)
            or len(port) > 15
            or not _PORT_NAME.fullmatch(port)
            or not any(char.isalpha() for char in port)
        ):
            raise _InvalidResponse("Invalid port name")
    if "endPort" in spec:
        end_port = spec["endPort"]
        if (
            type(port) is not int
            or type(end_port) is not int
            or not port <= end_port <= 65535
        ):
            raise _InvalidResponse("endPort requires an ordered numeric port range")


def _parse_rules(
    value: object, field: str, peer_field: str
) -> tuple[NetworkPolicyRule, ...]:
    rules = []
    for index, raw_rule in enumerate(_array(value, field)):
        rule = _object(raw_rule, "rule", (peer_field, "ports"))
        peers = _array(rule.get(peer_field, []), peer_field)
        ports = _array(rule.get("ports", []), "ports")
        for peer in peers:
            _validate_peer(peer)
        for port in ports:
            _validate_port(port)
        rules.append(NetworkPolicyRule(index, len(peers), len(ports)))
    return tuple(rules)


def _parse_policy(item: dict, namespace: str) -> NetworkPolicy:
    ref, _ = _parse_reference(item, namespace, ResourceKind.NETWORK_POLICIES)
    spec = _object(
        item.get("spec"), "spec", ("podSelector", "policyTypes", "ingress", "egress")
    )
    selector = _parse_selector(spec.get("podSelector"))
    ingress = _parse_rules(spec.get("ingress", []), "ingress", "from")
    egress = _parse_rules(spec.get("egress", []), "egress", "to")
    types = _array(spec.get("policyTypes", []), "policyTypes")
    if len(types) > 2:
        raise _InvalidResponse("policyTypes allows at most two entries")
    if types:
        directions = frozenset(Direction(value) for value in types)
    else:
        directions = frozenset(
            (Direction.INGRESS, Direction.EGRESS) if egress else (Direction.INGRESS,)
        )
    return NetworkPolicy(ref, selector, directions, ingress, egress)


def _page_fields(payload: dict, resource: ResourceKind) -> tuple[str, str | None, list]:
    kind, api_version = _RESOURCE_TYPES[resource]
    if payload.get("kind") != f"{kind}List" or payload.get("apiVersion") != api_version:
        raise _InvalidResponse("Unexpected list type")
    metadata = _object(payload.get("metadata"), "list metadata")
    version = metadata.get("resourceVersion")
    token = metadata.get("continue", "")
    if not isinstance(version, str) or not version or not isinstance(token, str):
        raise _InvalidResponse("Invalid list version or continuation token")
    return version, token or None, _array(payload.get("items"), "items")


def _reject_json_constant(_: str) -> None:
    raise _InvalidResponse("Non-finite JSON constant")


def _read_page(response: HTTPResponse, deadline: float) -> dict:
    body = bytearray()
    while monotonic() < deadline:
        chunk = response.read(_RESPONSE_CHUNK_SIZE)
        if not chunk:
            if monotonic() >= deadline:
                break
            try:
                return _object(
                    json.loads(
                        body.decode("utf-8"), parse_constant=_reject_json_constant
                    ),
                    "list",
                )
            except (ValueError, RecursionError) as error:
                raise _InvalidResponse("Invalid list JSON") from error
        body.extend(chunk)
    raise _BudgetExpired


def _http_error(status: int) -> ErrorCode:
    if 500 <= status <= 599:
        return ErrorCode.HTTP_5XX
    return _HTTP_ERRORS.get(status, ErrorCode.HTTP_OTHER)


def _transport_error(error: BaseException | None) -> ErrorCode:
    if isinstance(error, transport_errors.MaxRetryError):
        error = error.reason
    if isinstance(error, (ssl.SSLError, transport_errors.SSLError)):
        return ErrorCode.TLS_ERROR
    # NewConnectionError inherits ConnectTimeoutError in urllib3.
    if isinstance(
        error,
        (
            ConnectionError,
            transport_errors.NewConnectionError,
            transport_errors.ProtocolError,
        ),
    ):
        return ErrorCode.TRANSIENT_TRANSPORT
    if isinstance(error, (TimeoutError, transport_errors.TimeoutError)):
        return ErrorCode.TIMEOUT
    if isinstance(error, transport_errors.DecodeError):
        return ErrorCode.INVALID_RESPONSE
    return ErrorCode.CLIENT_ERROR


def _retry_delay(attempt: int, retry_after: str | None) -> float:
    jitter = uniform(0, min(4, 0.5 * 2 ** (attempt - 1)))
    if not isinstance(retry_after, str):
        return jitter
    value = retry_after.strip()
    if value.isascii() and value.isdecimal():
        return max(jitter, float(value))
    try:
        retry_at = parsedate_to_datetime(value)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        return max(jitter, (retry_at - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return jitter


def _not_requested(reason: str) -> ListCollectionState:
    return ListCollectionState(CollectionStatus.NOT_REQUESTED, reason=reason)


class Networking(KubernetesService):
    """Read the explicitly scoped lists through a collection-owned SDK client."""

    def __init__(self, provider: KubernetesProvider) -> None:
        """Bind the supplied Provider's session and Namespace scope."""
        super().__init__(provider)
        self._namespaces = frozenset(provider.namespaces)

    @contextmanager
    def _collection_api_client(self, source: ApiClient) -> Iterator[ApiClient]:
        try:
            configuration = copy(source.configuration)
            configuration.api_key = source.configuration.api_key.copy()
            configuration.api_key_prefix = source.configuration.api_key_prefix.copy()
            if configuration.proxy_headers is not None:
                configuration.proxy_headers = configuration.proxy_headers.copy()
            configuration.retries = False
            headers = source.default_headers.copy()
            api_client = _CollectionApiClient(configuration, cookie=source.cookie)
        except Exception:
            raise _ClientInitializationError from None
        try:
            api_client.default_headers = headers
            yield api_client
        finally:
            try:
                api_client.close()
            finally:
                api_client.rest_client.pool_manager.clear()

    @overload
    def collect(
        self, config: NetworkPolicyCoverageConfig, *, analyze: None = None
    ) -> tuple[NamespaceCollection, ...]:
        """Return the collected resources for each Namespace."""

    @overload
    def collect(
        self,
        config: NetworkPolicyCoverageConfig,
        *,
        analyze: Callable[[NamespaceCollection], NamespaceAuditResult],
    ) -> tuple[NamespaceAuditResult, ...]:
        """Return the analysis while releasing each Namespace's input after use."""

    def collect(
        self,
        config: NetworkPolicyCoverageConfig,
        *,
        analyze: Callable[[NamespaceCollection], NamespaceAuditResult] | None = None,
    ) -> tuple[NamespaceCollection | NamespaceAuditResult, ...]:
        """Collect scoped lists and optionally keep only their per-Namespace analysis."""
        namespaces = sorted(config.namespaces)

        def skipped_results(reason: str):
            skipped = _not_requested(reason)
            collections = (
                NamespaceCollection(name, skipped, skipped) for name in namespaces
            )
            return tuple(collections if analyze is None else map(analyze, collections))

        if not config.enabled:
            return skipped_results("disabled")
        if not namespaces:
            return ()
        outside_scope = set(namespaces) - self._namespaces
        if outside_scope:
            logger.warning(
                "Networking: namespaces outside the Provider scope: %s",
                ", ".join(sorted(outside_scope)),
            )
            return skipped_results("outside_provider_scope")

        results: list[NamespaceCollection | NamespaceAuditResult] = []
        try:
            with self._collection_api_client(self.api_client) as api_client:
                core_api = CoreV1Api(api_client)
                networking_api = NetworkingV1Api(api_client)
                scan_deadline = monotonic() + config.collection_timeout_seconds
                for name in namespaces:
                    collection = self._collect_namespace(
                        core_api, networking_api, name, config.page_size, scan_deadline
                    )
                    if analyze is None:
                        results.append(collection)
                    else:
                        started = monotonic()
                        results.append(analyze(collection))
                        # The collection timeout excludes time spent in the analyzer.
                        scan_deadline += monotonic() - started
                    del collection
        except _ClientInitializationError:
            logger.error(
                "Networking: code=%s while initializing the collection client",
                ErrorCode.CLIENT_ERROR.value,
            )
            collections = skipped_results(ErrorCode.CLIENT_ERROR.value)
        else:
            collections = tuple(results)
        self._log_collection(collections)
        return collections

    def _collect_namespace(
        self,
        core_api: CoreV1Api,
        networking_api: NetworkingV1Api,
        namespace: str,
        page_size: int,
        scan_deadline: float,
    ) -> NamespaceCollection:
        pods_state, pods = self._list_pages(
            core_api,
            namespace,
            ResourceKind.PODS,
            page_size,
            scan_deadline,
            _parse_pod,
        )
        if pods_state.status is not CollectionStatus.COMPLETE:
            policies_state = _not_requested(pods_state.reason or "pod_list_incomplete")
            return NamespaceCollection(namespace, pods_state, policies_state)
        policies_state, policies = self._list_pages(
            networking_api,
            namespace,
            ResourceKind.NETWORK_POLICIES,
            page_size,
            scan_deadline,
            _parse_policy,
        )
        return NamespaceCollection(
            namespace, pods_state, policies_state, pods, policies
        )

    def _list_pages(
        self,
        api: CoreV1Api | NetworkingV1Api,
        namespace: str,
        resource: ResourceKind,
        page_size: int,
        scan_deadline: float,
        normalize: Callable[[dict, str], T],
    ) -> tuple[ListCollectionState, tuple[T, ...]]:
        start = monotonic()
        if start >= scan_deadline:
            return _not_requested(ErrorCode.BUDGET_EXHAUSTED.value), ()
        started_at = datetime.now(timezone.utc)
        deadline = min(scan_deadline, start + _LIST_TIMEOUT)
        api.api_client.deadline.expires_at = deadline
        list_api = (
            api.list_namespaced_pod
            if resource is ResourceKind.PODS
            else api.list_namespaced_network_policy
        )
        items: list[T] = []
        uids: set[str] = set()
        names: set[str] = set()
        tokens: set[str] = set()
        requests = restarts = discarded = 0
        page = 1
        version = token = None
        while True:
            try:
                payload, page_requests = self._request_page_with_retry(
                    list_api, namespace, resource, page_size, token, deadline, page
                )
            except _PageCollectionError as failure:
                requests += failure.requests
                error = failure.error
                if (
                    error.code is ErrorCode.TOKEN_EXPIRED
                    and token is not None
                    and restarts == 0
                    and monotonic() < deadline
                ):
                    discarded += len(items)
                    items.clear()
                    uids.clear()
                    names.clear()
                    tokens.clear()
                    version = token = None
                    page = 1
                    restarts += 1
                    continue
                break

            requests += page_requests
            try:
                page_version, next_token, raw_items = _page_fields(payload, resource)
                if (
                    version is not None and version != page_version
                ) or next_token in tokens:
                    raise _InvalidResponse(
                        "Inconsistent list version or repeated continuation token"
                    )
                page_items = []
                for value in raw_items:
                    if monotonic() >= deadline:
                        raise _BudgetExpired
                    item = normalize(_object(value, "list item"), namespace)
                    if item.ref.uid in uids or item.ref.name in names:
                        raise _InvalidResponse("Duplicate resource in the list")
                    uids.add(item.ref.uid)
                    names.add(item.ref.name)
                    page_items.append(item)
                finished = monotonic()
                if finished >= deadline:
                    raise _BudgetExpired
            except _BudgetExpired:
                error = CollectionError(
                    namespace, resource, ErrorCode.BUDGET_EXHAUSTED, page, page_requests
                )
                break
            except (KeyError, ValueError, TypeError):
                error = CollectionError(
                    namespace,
                    resource,
                    ErrorCode.INVALID_RESPONSE,
                    page,
                    page_requests,
                    http_status=200,
                )
                break

            items.extend(page_items)
            if next_token is None:
                state = ListCollectionState(
                    CollectionStatus.COMPLETE,
                    count=len(items),
                    resource_version=page_version,
                    started_at=started_at,
                    finished_at=started_at + timedelta(seconds=finished - start),
                    requests=requests,
                    restarts=restarts,
                )
                return state, tuple(items)
            version, token = page_version, next_token
            tokens.add(token)
            page += 1

        if not requests and error.code is ErrorCode.BUDGET_EXHAUSTED:
            return _not_requested(ErrorCode.BUDGET_EXHAUSTED.value), ()
        state = ListCollectionState(
            CollectionStatus.INCOMPLETE,
            count=discarded + len(items),
            started_at=started_at,
            finished_at=started_at + timedelta(seconds=monotonic() - start),
            requests=requests,
            restarts=restarts,
            error=error,
        )
        return state, ()

    def _request_page_with_retry(
        self,
        list_api: Callable[..., HTTPResponse],
        namespace: str,
        resource: ResourceKind,
        page_size: int,
        token: str | None,
        deadline: float,
        page: int,
    ) -> tuple[dict, int]:
        continuation = {} if token is None else {"_continue": token}
        attempts = 0
        status = None
        while (remaining := deadline - monotonic()) > 0:
            attempts += 1
            status = None
            retry_after = None
            try:
                response = list_api(
                    namespace,
                    limit=page_size,
                    timeout_seconds=_SERVER_TIMEOUT,
                    _preload_content=False,
                    _request_timeout=(
                        min(_CONNECT_TIMEOUT, remaining),
                        min(_READ_TIMEOUT, remaining),
                    ),
                    **continuation,
                )
                try:
                    status = response.status
                    if status == 200:
                        with bounded_read(response.shutdown, deadline - monotonic()):
                            return _read_page(response, deadline), attempts
                    code = _http_error(status)
                    if code in _RETRYABLE_HTTP:
                        retry_after = response.headers.get("Retry-After")
                finally:
                    try:
                        response.close()
                    finally:
                        response.release_conn()
            except _BudgetExpired:
                break
            except _InvalidResponse:
                code = ErrorCode.INVALID_RESPONSE
            except ApiException as error:
                if type(error.status) is int and error.status > 0:
                    status = error.status
                    code = _http_error(status)
                    if code in _RETRYABLE_HTTP and error.headers:
                        retry_after = error.headers.get(
                            "Retry-After"
                        ) or error.headers.get("retry-after")
                else:
                    cause = _transport_error(error.__cause__ or error.__context__)
                    code = (
                        ErrorCode.TLS_ERROR
                        if cause is ErrorCode.TLS_ERROR
                        else ErrorCode.CLIENT_ERROR
                    )
            except Exception as error:
                code = _transport_error(error)

            if monotonic() >= deadline:
                break
            if code not in _RETRYABLE_ERRORS or attempts >= _MAX_PAGE_ATTEMPTS:
                raise _PageCollectionError(
                    CollectionError(namespace, resource, code, page, attempts, status),
                    attempts,
                )
            delay = _retry_delay(attempts, retry_after)
            if delay >= deadline - monotonic():
                break
            if delay > 0:
                sleep(delay)

        raise _PageCollectionError(
            CollectionError(
                namespace,
                resource,
                ErrorCode.BUDGET_EXHAUSTED,
                page,
                max(1, attempts),
                status,
            ),
            attempts,
        )

    @staticmethod
    def _log_collection(
        results: tuple[NamespaceCollection | NamespaceAuditResult, ...],
    ) -> None:
        for result in results:
            for state in (result.pods_state, result.policies_state):
                error = state.error
                if error is not None:
                    if error.resource is ResourceKind.PODS:
                        api, resource = "list_namespaced_pod", "pods"
                    else:
                        api, resource = (
                            "list_namespaced_network_policy",
                            "networkpolicies.networking.k8s.io",
                        )
                    logger.error(
                        "Networking: namespace=%s api=%s code=%s status=%s verb=list resource=%s page=%s attempt=%s",
                        error.namespace,
                        api,
                        error.code.value,
                        error.http_status,
                        resource,
                        error.page,
                        error.attempt,
                    )
        complete = sum(result.status is CollectionStatus.COMPLETE for result in results)
        incomplete = sum(
            result.status is CollectionStatus.INCOMPLETE for result in results
        )
        states = [
            state
            for result in results
            for state in (result.pods_state, result.policies_state)
        ]
        message = (
            "Networking: requested_namespaces=%s complete_namespaces=%s incomplete_namespaces=%s "
            "not_requested_namespaces=%s list_requests=%s restarts=%s collected_pods=%s"
        )
        counts = (
            len(results),
            complete,
            incomplete,
            len(results) - complete - incomplete,
            sum(state.requests for state in states),
            sum(state.restarts for state in states),
            sum(
                result.pods_state.count
                for result in results
                if result.pods_state.status is CollectionStatus.COMPLETE
            ),
        )
        analyses = [
            result for result in results if isinstance(result, NamespaceAuditResult)
        ]
        if analyses:
            message += " eligible_pods=%s host_network_excluded=%s user_excluded=%s"
            counts += (
                sum(len(result.pods) for result in analyses),
                sum(result.host_network_excluded for result in analyses),
                sum(result.user_excluded for result in analyses),
            )
        log = logger.info if complete == len(results) else logger.warning
        log(message, *counts)
