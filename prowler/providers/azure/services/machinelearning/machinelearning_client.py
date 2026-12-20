from prowler.providers.azure.services.machinelearning.machinelearning_service import (
    MachineLearning,
)
from prowler.providers.common.provider import Provider

machinelearning_client = MachineLearning(Provider.get_global_provider())
