# GCP Provider Configuration

# Default retry configuration
RETRY_ATTEMPTS_DEFAULT = 3
# Retry attempts used by the API calls. GcpProvider sets it on every instantiation
# (the --gcp-retries-max-attempts value, or RETRY_ATTEMPTS_DEFAULT when it is not given)
DEFAULT_RETRY_ATTEMPTS = RETRY_ATTEMPTS_DEFAULT
