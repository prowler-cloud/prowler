from typing import List, Optional

from huaweicloudsdkobs.v1 import (
    GetBucketPolicyPublicStatusRequest,
    GetBucketPublicStatusRequest,
    ListBucketsRequest,
)

from prowler.lib.logger import logger
from prowler.providers.huaweicloud.lib.service.service import HuaweiCloudService
from prowler.providers.huaweicloud.models import HuaweiCloudBaseModel


class OBS(HuaweiCloudService):
    """
    OBS (Object Storage Service) service class for Huawei Cloud.

    This class provides methods to interact with Huawei Cloud OBS service
    to retrieve buckets and their configuration.
    """

    def __init__(self, provider):
        super().__init__(__class__.__name__, provider, global_service=True)

        self.buckets: List[Bucket] = []
        self._region_clients = {}

        self._list_buckets()

    def _client_for_region(self, region):
        """Return an OBS client bound to the bucket's region (cached).

        Bucket-scoped operations must target the bucket's own region endpoint,
        so a client is created per bucket region and reused. Falls back to the
        default-region client if one cannot be created.
        """
        if region not in self._region_clients:
            try:
                self._region_clients[region] = self.session.client("obs", region)
            except Exception as error:
                logger.error(
                    f"OBS - Could not create client for region {region}: {error}"
                )
                self._region_clients[region] = None
        return self._region_clients[region] or self.client

    def _list_buckets(self):
        """List all OBS buckets."""
        if not self.client:
            return

        region = self.region
        logger.info(f"OBS - Listing Buckets in {region}...")

        try:
            response = self._call_with_retries(
                self.client.list_buckets, ListBucketsRequest()
            )

            if response and response.buckets and response.buckets.bucket:
                for bucket_data in response.buckets.bucket:
                    bucket_name = getattr(bucket_data, "name", "") or ""
                    bucket_region = getattr(bucket_data, "location", None) or region
                    bucket_client = self._client_for_region(bucket_region)

                    is_public = False
                    status_unread = False

                    try:
                        public_status = self._call_with_retries(
                            bucket_client.get_bucket_public_status,
                            GetBucketPublicStatusRequest(bucket_name=bucket_name),
                        )
                        if public_status and public_status.is_public:
                            is_public = True
                    except Exception as public_error:
                        status_unread = True
                        logger.error(
                            f"OBS - Public status check failed for bucket {bucket_name}: {public_error}"
                        )

                    try:
                        policy_status = self._call_with_retries(
                            bucket_client.get_bucket_policy_public_status,
                            GetBucketPolicyPublicStatusRequest(bucket_name=bucket_name),
                        )
                        if policy_status and policy_status.is_public:
                            is_public = True
                    except Exception as policy_error:
                        # Buckets without a policy answer 404 NoSuchBucketPolicy
                        if not self._is_missing_bucket_policy(policy_error):
                            status_unread = True
                            logger.error(
                                f"OBS - Policy public status check failed for bucket {bucket_name}: {policy_error}"
                            )

                    if status_unread and not is_public:
                        is_public = None
                        acl = ""
                    else:
                        acl = "public" if is_public else "private"

                    self.buckets.append(
                        Bucket(
                            name=bucket_name,
                            region=bucket_region,
                            is_public=is_public,
                            acl=acl,
                        )
                    )

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    @staticmethod
    def _is_missing_bucket_policy(error: Exception) -> bool:
        """Return whether the error only says that the bucket has no policy."""
        return getattr(error, "status_code", None) == 404 and "NoSuchBucketPolicy" in (
            f"{getattr(error, 'error_code', '')} {getattr(error, 'error_msg', '')}"
        )


class Bucket(HuaweiCloudBaseModel):
    """OBS Bucket model."""

    name: str
    region: str = ""
    # None when the public status could not be read
    is_public: Optional[bool] = False
    acl: str = ""
