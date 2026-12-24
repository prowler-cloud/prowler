from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict

from prowler.lib.logger import logger

MAX_WORKERS = 10


class AlibabaCloudService:
    """
    The AlibabaCloudService class offers a parent class for each Alibaba Cloud Service to generate:
    - Alibaba Cloud Regional Clients
    - Shared information like the account ID, the checks audited
    - Thread pool for the __threading_call__
    - Handles if the service is Regional or Global
    """

    def __init__(self, service: str, provider, global_service: bool = False):
        """
        Initialize the AlibabaCloudService.

        Args:
            service: The service name (e.g., 'RAM', 'ECS', 'OSS')
            provider: The AlibabaCloudProvider instance
            global_service: Whether this is a global service (default: False)
        """
        # Audit Information
        self.provider = provider
        self.audited_account = provider.identity.account_id
        self.audited_account_name = provider.identity.account_name
        self.audit_resources = provider.audit_resources
        self.audited_checks = provider.audit_metadata.expected_checks
        self.audit_config = provider.audit_config

        # Session
        self.session = provider.session

        # Service name
        self.service = service.lower() if not service.islower() else service

        # Generate Regional Clients
        self.regional_clients: Dict[str, Any] = {}
        if not global_service:
            self.regional_clients = provider.generate_regional_clients(self.service)

        # Get default region and client
        self.region = provider.get_default_region(self.service)
        self.client = self.session.client(self.service, self.region)

        # Thread pool for __threading_call__
        self.thread_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS)

    def __get_session__(self):
        """Get the session."""
        return self.session

    def __get_client__(self, region: str = None):
        """
        Get a client for the specified region or the default region.

        Args:
            region: The region to get the client for (optional)

        Returns:
            A client instance for the service
        """
        if region and region in self.regional_clients:
            return self.regional_clients[region]
        return self.client

    @staticmethod
    def _is_retriable_error(error: Exception) -> bool:
        """Return True when an Alibaba API error is worth retrying once."""
        error_code = getattr(error, "code", "")
        status_code = getattr(error, "statusCode", None) or getattr(
            error, "status_code", None
        )
        message = str(error)

        retriable_codes = {"ServiceUnavailable", "Throttling", "Throttling.User"}
        retriable_substrings = (
            "Connection reset by peer",
            "Connection aborted",
            "ConnectTimeoutError",
            "ReadTimeout",
            "timed out",
            "temporarily unavailable",
        )

        return (
            error_code in retriable_codes
            or status_code in {429, 500, 502, 503, 504}
            or any(fragment in message for fragment in retriable_substrings)
        )

    def _call_with_retries(self, func, *args, retries: int = 1, **kwargs):
        """Call a function and retry once for transient Alibaba API failures."""
        last_error = None

        for attempt in range(retries + 1):
            try:
                return func(*args, **kwargs)
            except Exception as error:  # pragma: no cover - exercised via services
                last_error = error
                if attempt >= retries or not self._is_retriable_error(error):
                    raise

        raise last_error

    def _iterate_pages(self, func, request, page_size: int, get_items, get_total):
        """
        Yield the items of every page of a page-numbered list operation.

        Items are yielded as each page is read, so the ones already processed
        are kept when a later page fails.

        Args:
            func: The client method that lists the resources
            request: The request, whose page number and size are set here
            page_size: The number of items to ask for in each page
            get_items: Function returning the list of items of a response body
            get_total: Function returning the total item count of a response body
        """
        page_number = 1
        while True:
            request.page_number = page_number
            request.page_size = page_size
            response = self._call_with_retries(func, request)
            if not response or not response.body:
                return

            items = get_items(response.body)
            if not items:
                return
            yield from items

            if page_number * page_size >= (get_total(response.body) or 0):
                return
            page_number += 1

    def __threading_call__(self, call, iterator=None):
        """
        Execute a function across multiple regions or items using threads.

        Args:
            call: The function to call
            iterator: The items to iterate over (default: regional clients)
        """
        # Use the provided iterator, or default to self.regional_clients
        items = iterator if iterator is not None else self.regional_clients.values()
        # Determine the total count for logging
        item_count = (
            len(list(items)) if iterator is not None else len(self.regional_clients)
        )

        # Trim leading and trailing underscores from the call's name
        call_name = call.__name__.strip("_")
        # Add Capitalization
        call_name = " ".join([x.capitalize() for x in call_name.split("_")])

        # Print a message based on the call's name
        if iterator is None:
            logger.info(
                f"{self.service.upper()} - Starting threads for '{call_name}' function across {item_count} regions..."
            )
        else:
            logger.info(
                f"{self.service.upper()} - Starting threads for '{call_name}' function to process {item_count} items..."
            )

        # Re-create the iterator for submission if it was a generator
        items = iterator if iterator is not None else self.regional_clients.values()

        # Submit tasks to the thread pool
        futures = [self.thread_pool.submit(call, item) for item in items]

        # Wait for all tasks to complete
        for future in as_completed(futures):
            try:
                future.result()  # Raises exceptions from the thread, if any
            except Exception:
                # Handle exceptions if necessary
                pass  # Currently handled within the called function
