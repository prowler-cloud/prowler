from prowler.providers.aws.services.route53resolver.route53resolver_service import (
    Route53Resolver,
)
from prowler.providers.common.provider import Provider

route53resolver_client = Route53Resolver(Provider.get_global_provider())
