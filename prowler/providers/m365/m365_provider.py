import asyncio
import base64
import logging
import os
from argparse import ArgumentTypeError
from os import getenv
from uuid import UUID

from azure.core.credentials import TokenCredential
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.identity import (
    CertificateCredential,
    ClientSecretCredential,
    CredentialUnavailableError,
    DefaultAzureCredential,
    InteractiveBrowserCredential,
)
from colorama import Fore, Style
from kiota_authentication_azure.azure_identity_authentication_provider import (
    AzureIdentityAuthenticationProvider,
)
from msal import ConfidentialClientApplication
from msgraph import GraphServiceClient
from msgraph.graph_request_adapter import GraphRequestAdapter, options
from msgraph_core import GraphClientFactory

from prowler.config.config import (
    default_config_file_path,
    get_default_mute_file_path,
    load_and_validate_config_file,
)
from prowler.lib.logger import logger
from prowler.lib.utils.utils import print_boxes
from prowler.providers.common.models import Audit_Metadata, Connection
from prowler.providers.common.provider import Provider
from prowler.providers.m365.exceptions.exceptions import (
    M365ArgumentTypeValidationError,
    M365BrowserAuthNoFlagError,
    M365BrowserAuthNoTenantIDError,
    M365ClientAuthenticationError,
    M365ClientIdAndClientSecretNotBelongingToTenantIdError,
    M365ConfigCredentialsError,
    M365CredentialsUnavailableError,
    M365DefaultAzureCredentialError,
    M365EnvironmentVariableError,
    M365GetTokenIdentityError,
    M365HTTPResponseError,
    M365InteractiveBrowserCredentialError,
    M365InvalidProviderIdError,
    M365NoAuthenticationMethodError,
    M365NotTenantIdButClientIdAndClientSecretError,
    M365NotValidCertificateContentError,
    M365NotValidCertificatePathError,
    M365NotValidClientIdError,
    M365NotValidClientSecretError,
    M365NotValidTenantIdError,
    M365SetUpRegionConfigError,
    M365SetUpSessionError,
    M365TenantIdAndClientIdNotBelongingToClientSecretError,
    M365TenantIdAndClientSecretNotBelongingToClientIdError,
)
from prowler.providers.m365.lib.mutelist.mutelist import M365Mutelist
from prowler.providers.m365.lib.powershell.m365_powershell import (
    M365PowerShell,
    initialize_m365_powershell_modules,
)
from prowler.providers.m365.lib.regions.regions import get_regions_config
from prowler.providers.m365.models import (
    M365Credentials,
    M365IdentityInfo,
    M365RegionConfig,
)


class M365Provider(Provider):
    """
    Represents an M365 provider.

    This class provides functionality to interact with the M365 resources.
    It handles authentication, region configuration, and provides access to various properties and methods
    related to the M365 provider.

    Attributes:
        _type (str): The type of the provider, which is set to "m365".
        _session (DefaultM365Credential): The session object associated with the M365 provider.
        _identity (M365IdentityInfo): The identity information for the M365 provider.
        _audit_config (dict): The audit configuration for the M365 provider.
        _region_config (M365RegionConfig): The region configuration for the M365 provider.
        _mutelist (M365Mutelist): The mutelist object associated with the M365 provider.
        audit_metadata (Audit_Metadata): The audit metadata for the M365 provider.

    Methods:
        __init__ -> Initializes the M365 provider.
        identity(self): Returns the identity of the M365 provider.
        type(self): Returns the type of the M365 provider.
        session(self): Returns the session object associated with the M365 provider.
        region_config(self): Returns the region configuration for the M365 provider.
        audit_config(self): Returns the audit configuration for the M365 provider.
        fixer_config(self): Returns the fixer configuration.
        output_options(self, options: tuple): Sets the output options for the M365 provider.
        mutelist(self) -> M365Mutelist: Returns the mutelist object associated with the M365 provider.
        setup_region_config(cls, region): Sets up the region configuration for the M365 provider.
        print_credentials(self): Prints the M365 credentials information.
        setup_session(cls, az_cli_auth, sp_env_auth, browser_auth, managed_identity_auth, tenant_id, region_config): Set up the M365 session with the specified authentication method.
    """

    _type: str = "m365"
    sdk_only: bool = False
    _session: DefaultAzureCredential  # Must be used besides being named for Azure
    _identity: M365IdentityInfo
    _audit_config: dict
    _region_config: M365RegionConfig
    _mutelist: M365Mutelist
    _credentials: M365Credentials = {}
    # TODO: this is not optional, enforce for all providers
    audit_metadata: Audit_Metadata

    # TODO: The user and password parameters are deprecated and will be removed in a future version.
    #       They are currently only kept for backwards compatibility with the API.
    #       Use client credentials or certificate authentication instead.
    def __init__(
        self,
        sp_env_auth: bool = False,
        az_cli_auth: bool = False,
        browser_auth: bool = False,
        certificate_auth: bool = False,
        tenant_id: str = None,
        client_id: str = None,
        client_secret: str = None,
        user: str = None,
        password: str = None,
        certificate_content: str = None,
        certificate_path: str = None,
        init_modules: bool = False,
        region: str = "M365Global",
        region_endpoints: dict = None,
        config_content: dict = None,
        config_path: str = None,
        mutelist_path: str = None,
        mutelist_content: dict = None,
        fixer_config: dict = {},
    ):
        """
        Initializes the M365 provider.

        Args:
            tenant_id (str): The M365 Active Directory tenant ID.
            region (str): The M365 region.
            region_endpoints (dict): The endpoints of the M365Custom region. Keys: authority_host and graph.
            client_id (str): The M365 client ID.
            client_secret (str): The M365 client secret.
            config_path (str): The path to the configuration file.
            config_content (dict): The configuration content.
            fixer_config (dict): The fixer configuration.
            mutelist_path (str): The path to the mutelist file.
            mutelist_content (dict): The mutelist content.

        Returns:
            None

        Raises:
            M365ArgumentTypeValidationError: If there is an error in the argument type validation.
            M365SetUpRegionConfigError: If there is an error in setting up the region configuration.
            M365ConfigCredentialsError: If there is an error in configuring the M365 credentials from a dictionary.
            M365GetTokenIdentityError: If there is an error in getting the token from the M365 identity.
            M365HTTPResponseError: If there is an HTTP response error.
        """
        logger.info("Setting M365 provider ...")

        # Mute HPACK library logs to prevent token leakage in debug mode
        logging.getLogger("hpack").setLevel(logging.CRITICAL)

        logger.info("Checking if any credentials mode is set ...")

        # Validate the authentication arguments
        self.validate_arguments(
            az_cli_auth,
            sp_env_auth,
            browser_auth,
            certificate_auth,
            tenant_id,
            client_id,
            client_secret,
            certificate_content,
            certificate_path,
        )

        logger.info("Checking if region is different than default one")
        self._region_config = self.setup_region_config(region, region_endpoints)

        # Get the dict from the static credentials
        m365_credentials = None
        if tenant_id and client_id:
            m365_credentials = self.validate_static_credentials(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
                certificate_content=certificate_content,
                certificate_path=certificate_path,
                region_config=self._region_config,
            )

        # Set up the M365 session
        self._session = self.setup_session(
            az_cli_auth,
            sp_env_auth,
            browser_auth,
            certificate_auth,
            certificate_path,
            tenant_id,
            m365_credentials,
            self._region_config,
        )

        # Set up the identity
        self._identity = self.setup_identity(
            sp_env_auth,
            browser_auth,
            az_cli_auth,
            certificate_auth,
            self._session,
            region_config=self._region_config,
        )

        # Set up PowerShell session credentials
        self._credentials = self.setup_powershell(
            sp_env_auth=sp_env_auth,
            certificate_auth=certificate_auth,
            certificate_path=certificate_path,
            m365_credentials=m365_credentials,
            identity=self.identity,
            init_modules=init_modules,
            region_config=self._region_config,
        )

        # Audit Config
        if config_content:
            self._audit_config = config_content
        else:
            if not config_path:
                config_path = default_config_file_path
            self._audit_config = load_and_validate_config_file(self._type, config_path)

        # Fixer Config
        self._fixer_config = fixer_config

        # Mutelist
        if mutelist_content:
            self._mutelist = M365Mutelist(
                mutelist_content=mutelist_content,
            )
        else:
            if not mutelist_path:
                mutelist_path = get_default_mute_file_path(self.type)
            self._mutelist = M365Mutelist(
                mutelist_path=mutelist_path,
            )

        Provider.set_global_provider(self)

    @property
    def identity(self):
        """Returns the identity of the M365 provider."""
        return self._identity

    @property
    def type(self):
        """Returns the type of the M365 provider."""
        return self._type

    @property
    def session(self):
        """Returns the session object associated with the M365 provider."""
        return self._session

    @property
    def region_config(self):
        """Returns the region configuration for the M365 provider."""
        return self._region_config

    @property
    def audit_config(self):
        """Returns the audit configuration for the M365 provider."""
        return self._audit_config

    @property
    def fixer_config(self):
        """Returns the fixer configuration."""
        return self._fixer_config

    @property
    def mutelist(self) -> M365Mutelist:
        """Mutelist object associated with this M365 provider."""
        return self._mutelist

    @property
    def credentials(self) -> M365Credentials:
        """Return powershell credentials"""
        return self._credentials

    @staticmethod
    def validate_arguments(
        az_cli_auth: bool,
        sp_env_auth: bool,
        browser_auth: bool,
        certificate_auth: bool,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        certificate_content: str,
        certificate_path: str,
    ):
        """
        Validates the authentication arguments for the M365 provider.

        Args:
            az_cli_auth (bool): Flag indicating whether Azure CLI authentication is enabled.
            sp_env_auth (bool): Flag indicating whether application authentication with environment variables is enabled.
            browser_auth (bool): Flag indicating whether browser authentication is enabled.
            certificate_auth (bool): Flag indicating whether certificate authentication is enabled.
            tenant_id (str): The M365 Tenant ID.
            client_id (str): The M365 Client ID.
            client_secret (str): The M365 Client Secret.
            certificate_content (str): The M365 Certificate Content.
            certificate_path (str): The path to the certificate file.

        Raises:
            M365BrowserAuthNoTenantIDError: If browser authentication is enabled but the tenant ID is not found.
        """

        if not client_id and not client_secret:
            if not browser_auth and tenant_id:
                raise M365BrowserAuthNoFlagError(
                    file=os.path.basename(__file__),
                    message="M365 tenant ID error: browser authentication flag (--browser-auth) not found",
                )
            elif (
                not az_cli_auth
                and not sp_env_auth
                and not browser_auth
                and not certificate_auth
            ):
                raise M365NoAuthenticationMethodError(
                    file=os.path.basename(__file__),
                    message="M365 provider requires at least one authentication method set: [--az-cli-auth | --sp-env-auth | --browser-auth | --certificate-auth]",
                )
            elif browser_auth and not tenant_id:
                raise M365BrowserAuthNoTenantIDError(
                    file=os.path.basename(__file__),
                    message="M365 Tenant ID (--tenant-id) is required for browser authentication mode",
                )
        else:
            if not tenant_id:
                raise M365NotTenantIdButClientIdAndClientSecretError(
                    file=os.path.basename(__file__),
                    message="Tenant Id is required for M365 static credentials. Make sure you are using the correct credentials.",
                )
            if not certificate_content and not certificate_path and not client_secret:
                raise M365ConfigCredentialsError(
                    file=os.path.basename(__file__),
                    message="You must provide a valid set of credentials. Please check your credentials and try again.",
                )

    @staticmethod
    def setup_region_config(region, region_endpoints: dict = None):
        """
        Sets up the region configuration for the M365 provider.

        Args:
            region (str): The name of the region.
            region_endpoints (dict): The endpoints of the M365Custom region. Keys: authority_host and graph.

        Returns:
            M365RegionConfig: The region configuration object.

        """
        try:
            config = get_regions_config(region, region_endpoints)
            return M365RegionConfig(
                name=region,
                authority=config["authority"],
                base_url=config["base_url"],
                credential_scopes=config["credential_scopes"],
                powershell=config.get("powershell"),
            )
        except ArgumentTypeError as validation_error:
            logger.error(
                f"{validation_error.__class__.__name__}[{validation_error.__traceback__.tb_lineno}]: {validation_error}"
            )
            raise M365ArgumentTypeValidationError(
                file=os.path.basename(__file__),
                original_exception=validation_error,
            )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            raise M365SetUpRegionConfigError(
                file=os.path.basename(__file__),
                original_exception=error,
            )

    @staticmethod
    def get_credential_kwargs(region_config: M365RegionConfig) -> dict:
        """Returns the azure-identity credential arguments for the region."""
        credential_kwargs = {"authority": region_config.authority}
        if region_config.name == "M365Custom":
            # azure-identity only accepts a host with a port as an https:// URL
            credential_kwargs["authority"] = f"https://{region_config.authority}"
            # MSAL validates an authority host it does not know against the commercial cloud
            credential_kwargs["disable_instance_discovery"] = True
        return credential_kwargs

    @staticmethod
    def build_graph_client(
        credentials: TokenCredential, region_config: M365RegionConfig = None
    ) -> GraphServiceClient:
        """
        Builds a Microsoft Graph client for the region's Graph endpoint, M365Global when no region is given.

        GraphServiceClient(credentials) alone always targets graph.microsoft.com.
        """
        if region_config is None:
            region_config = M365Provider.setup_region_config("M365Global")
        auth_provider = AzureIdentityAuthenticationProvider(
            credentials, scopes=region_config.credential_scopes
        )
        # msgraph's default options carry the /me URL replacement and the SDK telemetry
        http_client = GraphClientFactory.create_with_default_middleware(
            host=region_config.base_url, options=options
        )
        return GraphServiceClient(
            request_adapter=GraphRequestAdapter(auth_provider, client=http_client)
        )

    @staticmethod
    def setup_powershell(
        sp_env_auth: bool = False,
        certificate_auth: bool = False,
        certificate_path: str = None,
        m365_credentials: dict = {},
        identity: M365IdentityInfo = None,
        init_modules: bool = False,
        region_config: M365RegionConfig = None,
    ) -> M365Credentials:
        """Gets the M365 credentials.

        Args:
            sp_env_auth (bool): Flag indicating whether to use application authentication with environment variables.
            region_config (M365RegionConfig): The region configuration, M365Global when none is given.

        Returns:
            M365Credentials: Object containing the credentials for PowerShell operations.
        """
        logger.info("M365 provider: Setting up PowerShell session...")
        credentials = None

        if region_config is None:
            region_config = M365Provider.setup_region_config("M365Global")
        # M365Custom has no PowerShell values, so the checks that need PowerShell are skipped
        if not region_config.powershell:
            logger.warning(
                f"M365 provider: PowerShell is not available for region {region_config.name}. Checks that need it will be skipped."
            )
            return None

        if m365_credentials:
            credentials = M365Credentials(
                client_id=m365_credentials.get("client_id", ""),
                client_secret=m365_credentials.get("client_secret", ""),
                tenant_id=m365_credentials.get("tenant_id", ""),
                certificate_content=m365_credentials.get("certificate_content", ""),
                tenant_domains=identity.tenant_domains,
            )
        elif sp_env_auth:
            client_id = getenv("AZURE_CLIENT_ID")
            client_secret = getenv("AZURE_CLIENT_SECRET")
            tenant_id = getenv("AZURE_TENANT_ID")
            credentials = M365Credentials(
                client_id=client_id,
                client_secret=client_secret,
                tenant_id=tenant_id,
                tenant_domains=identity.tenant_domains,
            )

        elif certificate_auth:
            client_id = getenv("AZURE_CLIENT_ID")
            tenant_id = getenv("AZURE_TENANT_ID")
            if certificate_path:
                with open(certificate_path, "rb") as cert_file:
                    # Encode the certificate content to base64 since PowerShell expects a base64 string
                    certificate_content = base64.b64encode(cert_file.read())
            else:
                certificate_content = getenv("M365_CERTIFICATE_CONTENT")
            credentials = M365Credentials(
                client_id=client_id,
                tenant_id=tenant_id,
                certificate_content=certificate_content,
                tenant_domains=identity.tenant_domains,
            )

        if credentials:
            if identity and credentials.certificate_content:
                identity.identity_type = "Service Principal with Certificate"
            test_session = M365PowerShell(credentials, identity, region_config)
            try:
                if init_modules:
                    initialize_m365_powershell_modules()
                return credentials
            finally:
                test_session.close()

    def print_credentials(self):
        """M365 credentials information.

        This method prints the M365 Tenant Domain, M365 Tenant ID, M365 Region,
        M365 Subscriptions, M365 Identity Type, and M365 Identity ID.

        Args:
            None

        Returns:
            None
        """
        report_lines = [
            f"M365 Region: {Fore.YELLOW}{self.region_config.name}{Style.RESET_ALL}",
            f"M365 Tenant Domain: {Fore.YELLOW}{self._identity.tenant_domain}{Style.RESET_ALL} M365 Tenant ID: {Fore.YELLOW}{self._identity.tenant_id}{Style.RESET_ALL}",
            f"M365 Identity Type: {Fore.YELLOW}{self._identity.identity_type}{Style.RESET_ALL} M365 Identity ID: {Fore.YELLOW}{self._identity.identity_id}{Style.RESET_ALL}",
        ]
        if self.credentials and self.credentials.certificate_content:
            report_lines.append(
                f"M365 Certificate Thumbprint: {Fore.YELLOW}{self._identity.certificate_thumbprint}{Style.RESET_ALL}"
            )
        report_title = (
            f"{Style.BRIGHT}Using the M365 credentials below:{Style.RESET_ALL}"
        )
        print_boxes(report_lines, report_title)

    # TODO: setup_session or setup_credentials?
    # This should be setup_credentials, since it is setting up the credentials for the provider
    @staticmethod
    def setup_session(
        az_cli_auth: bool,
        sp_env_auth: bool,
        browser_auth: bool,
        certificate_auth: bool,
        certificate_path: str,
        tenant_id: str,
        m365_credentials: dict,
        region_config: M365RegionConfig,
    ):
        """Returns the M365 credentials object.

        Set up the M365 session with the specified authentication method.

        Args:
            az_cli_auth (bool): Flag indicating whether to use Azure CLI authentication.
            sp_env_auth (bool): Flag indicating whether to use application authentication with environment variables.
            browser_auth (bool): Flag indicating whether to use interactive browser authentication.
            tenant_id (str): The M365 Active Directory tenant ID.
            m365_credentials (dict): The M365 configuration object. It contains the following keys:
                - tenant_id: The M365 Active Directory tenant ID.
                - client_id: The M365 client ID.
                - client_secret: The M365 client secret
                - certificate_content: The M365 certificate content
                - certificate_path: The path to the certificate file.
                - provider_id: The M365 provider ID (in this case the Tenant ID).
            region_config (M365RegionConfig): The region configuration object.

        Returns:
            credentials: The M365 credentials object.

        Raises:
            Exception: If failed to retrieve M365 credentials.

        """
        logger.info("M365 provider: Setting up session...")
        credential_kwargs = M365Provider.get_credential_kwargs(region_config)
        if not browser_auth:
            if sp_env_auth:
                try:
                    M365Provider.check_service_principal_creds_env_vars()
                except M365EnvironmentVariableError as environment_credentials_error:
                    logger.critical(
                        f"{environment_credentials_error.__class__.__name__}[{environment_credentials_error.__traceback__.tb_lineno}] -- {environment_credentials_error}"
                    )
                    raise environment_credentials_error
            elif certificate_auth:
                try:
                    M365Provider.check_certificate_creds_env_vars(
                        check_certificate_content=not certificate_path
                    )
                except M365EnvironmentVariableError as environment_variable_error:
                    logger.critical(
                        f"{environment_variable_error.__class__.__name__}[{environment_variable_error.__traceback__.tb_lineno}] -- {environment_variable_error}"
                    )
                    raise environment_variable_error
            try:
                if m365_credentials:
                    try:
                        if m365_credentials["certificate_content"]:
                            credentials = CertificateCredential(
                                tenant_id=m365_credentials["tenant_id"],
                                client_id=m365_credentials["client_id"],
                                certificate_data=base64.b64decode(
                                    m365_credentials["certificate_content"]
                                ),
                                **credential_kwargs,
                            )
                        elif m365_credentials["certificate_path"]:
                            with open(
                                m365_credentials["certificate_path"], "rb"
                            ) as cert_file:
                                certificate_data = cert_file.read()
                            credentials = CertificateCredential(
                                tenant_id=m365_credentials["tenant_id"],
                                client_id=m365_credentials["client_id"],
                                certificate_data=certificate_data,
                                **credential_kwargs,
                            )
                        else:
                            credentials = ClientSecretCredential(
                                tenant_id=m365_credentials["tenant_id"],
                                client_id=m365_credentials["client_id"],
                                client_secret=m365_credentials["client_secret"],
                                **credential_kwargs,
                            )
                        return credentials
                    except ClientAuthenticationError as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365ClientAuthenticationError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                    except CredentialUnavailableError as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365CredentialsUnavailableError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                    except Exception as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365ConfigCredentialsError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                elif certificate_auth:
                    try:
                        if certificate_path:
                            with open(certificate_path, "rb") as cert_file:
                                certificate_data = cert_file.read()
                        else:
                            certificate_data = base64.b64decode(
                                getenv("M365_CERTIFICATE_CONTENT")
                            )
                        credentials = CertificateCredential(
                            tenant_id=getenv("AZURE_TENANT_ID"),
                            client_id=getenv("AZURE_CLIENT_ID"),
                            certificate_data=certificate_data,
                            **credential_kwargs,
                        )
                    except ClientAuthenticationError as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365ClientAuthenticationError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                else:
                    # Since the authentication method to be used will come as True, we have to negate it since
                    # DefaultAzureCredential sets just one authentication method, excluding the others
                    try:
                        credentials = DefaultAzureCredential(
                            exclude_environment_credential=not (
                                sp_env_auth or certificate_auth
                            ),
                            exclude_cli_credential=not az_cli_auth,
                            # M365 Auth using Managed Identity is not supported
                            exclude_managed_identity_credential=True,
                            # M365 Auth using Visual Studio is not supported
                            exclude_visual_studio_code_credential=True,
                            # M365 Auth using Shared Token Cache is not supported
                            exclude_shared_token_cache_credential=True,
                            # M365 Auth using PowerShell is not supported
                            exclude_powershell_credential=True,
                            # Workload identity ignores the authority below and would sign in to AZURE_AUTHORITY_HOST
                            exclude_workload_identity_credential=True,
                            # set Authority of a Microsoft Entra endpoint
                            **credential_kwargs,
                        )
                    except ClientAuthenticationError as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365ClientAuthenticationError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                    except CredentialUnavailableError as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365CredentialsUnavailableError(
                            file=os.path.basename(__file__), original_exception=error
                        )
                    except Exception as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                        )
                        raise M365DefaultAzureCredentialError(
                            file=os.path.basename(__file__), original_exception=error
                        )
            except Exception as error:
                logger.critical("Failed to retrieve M365 credentials")
                logger.critical(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                )
                raise M365SetUpSessionError(
                    file=os.path.basename(__file__), original_exception=error
                )
        else:
            try:
                credentials = InteractiveBrowserCredential(
                    tenant_id=tenant_id, **credential_kwargs
                )
            except Exception as error:
                logger.critical(
                    "Failed to retrieve M365 credentials using browser authentication"
                )
                logger.critical(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                )
                raise M365InteractiveBrowserCredentialError(
                    file=os.path.basename(__file__), original_exception=error
                )

        return credentials

    @staticmethod
    def test_connection(
        az_cli_auth: bool = False,
        sp_env_auth: bool = False,
        browser_auth: bool = False,
        certificate_auth: bool = False,
        tenant_id: str = None,
        region: str = "M365Global",
        region_endpoints: dict = None,
        raise_on_exception: bool = True,
        client_id: str = None,
        client_secret: str = None,
        certificate_content: str = None,
        certificate_path: str = None,
        provider_id: str = None,
    ) -> Connection:
        """Test connection to M365 tenant and PowerShell modules.

        Test the connection to an M365 tenant and PowerShell modules using the provided credentials.

        Args:

            az_cli_auth (bool): Flag indicating whether to use Azure CLI authentication.
            sp_env_auth (bool): Flag indicating whether to use application authentication with environment variables.
            browser_auth (bool): Flag indicating whether to use interactive browser authentication.
            certificate_auth (bool): Flag indicating whether to use certificate authentication.
            tenant_id (str): The M365 Active Directory tenant ID.
            region (str): The M365 region.
            region_endpoints (dict): The endpoints of the M365Custom region. Keys: authority_host and graph.
            raise_on_exception (bool): Flag indicating whether to raise an exception if the connection fails.
            client_id (str): The M365 client ID.
            client_secret (str): The M365 client secret.
            provider_id (str): The M365 provider ID (in this case the Tenant ID).


        Returns:
            bool: True if the connection is successful, False otherwise.

        Raises:
            Exception: If failed to test the connection to M365 subscription.
            M365ArgumentTypeValidationError: If there is an error in the argument type validation.
            M365SetUpRegionConfigError: If there is an error in setting up the region configuration.
            M365InteractiveBrowserCredentialError: If there is an error in retrieving the M365 credentials using browser authentication.
            M365HTTPResponseError: If there is an HTTP response error.
            M365ConfigCredentialsError: If there is an error in configuring the M365 credentials from a dictionary.
            M365InvalidProviderIdError: If the provider ID does not match the application tenant domain.

        Examples:
            >>> M365Provider.test_connection(az_cli_auth=True)
            True
            >>> M365Provider.test_connection(sp_env_auth=False, browser_auth=True, tenant_id=None)
            False, ArgumentTypeError: M365 Tenant ID is required only for browser authentication mode
            >>> M365Provider.test_connection(tenant_id="XXXXXXXXXX", client_id="XXXXXXXXXX", client_secret="XXXXXXXXXX")
            True
        """
        try:
            M365Provider.validate_arguments(
                az_cli_auth,
                sp_env_auth,
                browser_auth,
                certificate_auth,
                tenant_id,
                client_id,
                client_secret,
                certificate_content,
                certificate_path,
            )
            region_config = M365Provider.setup_region_config(region, region_endpoints)

            # Get the dict from the static credentials
            m365_credentials = None
            if tenant_id and client_id and client_secret:
                m365_credentials = M365Provider.validate_static_credentials(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    client_secret=client_secret,
                    region_config=region_config,
                )
            elif tenant_id and client_id and certificate_content:
                m365_credentials = M365Provider.validate_static_credentials(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    certificate_content=certificate_content,
                    region_config=region_config,
                )

            # Set up the M365 session
            session = M365Provider.setup_session(
                az_cli_auth,
                sp_env_auth,
                browser_auth,
                certificate_auth,
                certificate_path,
                tenant_id,
                m365_credentials,
                region_config,
            )

            M365Provider.build_graph_client(session, region_config)

            logger.info("M365 provider: Connection to MSGraph successful")

            # Set up Identity
            identity = M365Provider.setup_identity(
                sp_env_auth,
                browser_auth,
                az_cli_auth,
                certificate_auth,
                session,
                region_config=region_config,
            )

            if not identity:
                raise M365GetTokenIdentityError(
                    file=os.path.basename(__file__),
                    message="Failed to retrieve M365 identity",
                )

            if provider_id not in identity.tenant_domains:
                raise M365InvalidProviderIdError(
                    file=os.path.basename(__file__),
                    message=f"The provider ID {provider_id} does not match any of the service principal tenant domains: {', '.join(identity.tenant_domains)}",
                )

            logger.info("M365 provider: Identity retrieved successfully")

            # Set up PowerShell credentials
            M365Provider.setup_powershell(
                sp_env_auth,
                certificate_auth,
                certificate_path,
                m365_credentials,
                identity,
                region_config=region_config,
            )
            if region_config.powershell:
                logger.info("M365 provider: Connection to PowerShell successful")

            return Connection(is_connected=True)

        # Exceptions from setup_region_config
        except M365ArgumentTypeValidationError as type_validation_error:
            logger.error(
                f"{type_validation_error.__class__.__name__}[{type_validation_error.__traceback__.tb_lineno}]: {type_validation_error}"
            )
            if raise_on_exception:
                raise type_validation_error
            return Connection(error=type_validation_error)
        except M365SetUpRegionConfigError as region_config_error:
            logger.error(
                f"{region_config_error.__class__.__name__}[{region_config_error.__traceback__.tb_lineno}]: {region_config_error}"
            )
            if raise_on_exception:
                raise region_config_error
            return Connection(error=region_config_error)
        # Exceptions from setup_session
        except M365EnvironmentVariableError as environment_credentials_error:
            logger.error(
                f"{environment_credentials_error.__class__.__name__}[{environment_credentials_error.__traceback__.tb_lineno}]: {environment_credentials_error}"
            )
            if raise_on_exception:
                raise environment_credentials_error
            return Connection(error=environment_credentials_error)
        except M365ConfigCredentialsError as config_credentials_error:
            logger.error(
                f"{config_credentials_error.__class__.__name__}[{config_credentials_error.__traceback__.tb_lineno}]: {config_credentials_error}"
            )
            if raise_on_exception:
                raise config_credentials_error
            return Connection(error=config_credentials_error)
        except M365ClientAuthenticationError as client_auth_error:
            logger.error(
                f"{client_auth_error.__class__.__name__}[{client_auth_error.__traceback__.tb_lineno}]: {client_auth_error}"
            )
            if raise_on_exception:
                raise client_auth_error
            return Connection(error=client_auth_error)
        except M365CredentialsUnavailableError as credential_unavailable_error:
            logger.error(
                f"{credential_unavailable_error.__class__.__name__}[{credential_unavailable_error.__traceback__.tb_lineno}]: {credential_unavailable_error}"
            )
            if raise_on_exception:
                raise credential_unavailable_error
            return Connection(error=credential_unavailable_error)
        except (
            M365ClientIdAndClientSecretNotBelongingToTenantIdError
        ) as tenant_id_error:
            logger.error(
                f"{tenant_id_error.__class__.__name__}[{tenant_id_error.__traceback__.tb_lineno}]: {tenant_id_error}"
            )
            if raise_on_exception:
                raise tenant_id_error
            return Connection(error=tenant_id_error)
        except (
            M365TenantIdAndClientSecretNotBelongingToClientIdError
        ) as client_id_error:
            logger.error(
                f"{client_id_error.__class__.__name__}[{client_id_error.__traceback__.tb_lineno}]: {client_id_error}"
            )
            if raise_on_exception:
                raise client_id_error
            return Connection(error=client_id_error)
        except (
            M365TenantIdAndClientIdNotBelongingToClientSecretError
        ) as client_secret_error:
            logger.error(
                f"{client_secret_error.__class__.__name__}[{client_secret_error.__traceback__.tb_lineno}]: {client_secret_error}"
            )
            if raise_on_exception:
                raise client_secret_error
            return Connection(error=client_secret_error)
        # Exceptions from provider_id validation
        except M365InvalidProviderIdError as invalid_credentials_error:
            logger.error(
                f"{invalid_credentials_error.__class__.__name__}[{invalid_credentials_error.__traceback__.tb_lineno}]: {invalid_credentials_error}"
            )
            if raise_on_exception:
                raise invalid_credentials_error
            return Connection(error=invalid_credentials_error)
        # Exceptions from SubscriptionClient
        except HttpResponseError as http_response_error:
            logger.error(
                f"{http_response_error.__class__.__name__}[{http_response_error.__traceback__.tb_lineno}]: {http_response_error}"
            )
            if raise_on_exception:
                raise M365HTTPResponseError(
                    file=os.path.basename(__file__),
                    original_exception=http_response_error,
                )
            return Connection(error=http_response_error)
        except Exception as error:
            logger.critical(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            if raise_on_exception:
                # Raise directly the exception
                raise error
            return Connection(error=error)

    @staticmethod
    def check_service_principal_creds_env_vars():
        """
        Checks the presence of required environment variables for service principal authentication against Azure.

        This method checks for the presence of the following environment variables:
        - AZURE_CLIENT_ID: Azure client ID
        - AZURE_TENANT_ID: Azure tenant ID
        - AZURE_CLIENT_SECRET: Azure client secret, or AZURE_CLIENT_CERTIFICATE_PATH: path to a
          PEM certificate (with private key) for certificate-based authentication

        If any of the environment variables is missing, it logs a critical error and exits the program.
        """
        logger.info(
            "M365 provider: checking service principal environment variables  ..."
        )
        for env_var in ["AZURE_CLIENT_ID", "AZURE_TENANT_ID"]:
            if not getenv(env_var):
                logger.critical(
                    f"M365 provider: Missing environment variable {env_var} needed to authenticate against M365."
                )
                raise M365EnvironmentVariableError(
                    file=os.path.basename(__file__),
                    message=f"Missing environment variable {env_var} required to authenticate.",
                )
        if not getenv("AZURE_CLIENT_SECRET") and not getenv(
            "AZURE_CLIENT_CERTIFICATE_PATH"
        ):
            logger.critical(
                "M365 provider: Missing environment variable AZURE_CLIENT_SECRET or AZURE_CLIENT_CERTIFICATE_PATH needed to authenticate against M365"
            )
            raise M365EnvironmentVariableError(
                file=os.path.basename(__file__),
                message="Missing environment variable AZURE_CLIENT_SECRET or AZURE_CLIENT_CERTIFICATE_PATH required to authenticate.",
            )

    @staticmethod
    def check_certificate_creds_env_vars(check_certificate_content: bool):
        """
        Checks the presence of required environment variables for service principal authentication against Azure.

        This method checks for the presence of the following environment variables:
        - AZURE_CLIENT_ID: Azure client ID
        - AZURE_TENANT_ID: Azure tenant ID
        - M365_CERTIFICATE_CONTENT: Azure certificate content

        If any of the environment variables is missing, it logs a critical error and exits the program.
        """
        logger.info(
            "M365 provider: checking service principal environment variables  ..."
        )
        env_vars = [
            "AZURE_CLIENT_ID",
            "AZURE_TENANT_ID",
        ]
        if check_certificate_content:
            env_vars.append("M365_CERTIFICATE_CONTENT")
        for env_var in env_vars:
            if not getenv(env_var):
                logger.critical(
                    f"M365 provider: Missing environment variable {env_var} needed to authenticate against M365."
                )
                raise M365EnvironmentVariableError(
                    file=os.path.basename(__file__),
                    message=f"Missing environment variable {env_var} required to authenticate.",
                )

    @staticmethod
    def setup_identity(
        sp_env_auth,
        browser_auth,
        az_cli_auth,
        certificate_auth,
        session,
        region_config: M365RegionConfig = None,
    ):
        """
        Sets up the identity for the M365 provider.

        Args:
            az_cli_auth (bool): Flag indicating if Azure CLI authentication is used.
            sp_env_auth (bool): Flag indicating if application authentication with environment variables is used.
            browser_auth (bool): Flag indicating if interactive browser authentication is used.
            client_id (str): The M365 client ID.
            region_config (M365RegionConfig): The region configuration used to reach the cloud's Graph endpoint.

        Returns:
            M365IdentityInfo: An instance of M365IdentityInfo containing the identity information.
        """
        logger.info("M365 provider: Setting up identity...")
        # TODO: fill this object with real values not default and set to none
        identity = M365IdentityInfo()

        # If credentials comes from service principal or browser, if the required permissions are assigned
        # the identity can access AAD and retrieve the tenant domain name.
        # With cli also should be possible but right now it does not work, m365 python package issue is coming
        # At the time of writting this with az cli creds is not working, despite that is included

        async def get_m365_identity(identity):
            # Trying to recover tenant domain info
            try:
                logger.info(
                    "Trying to retrieve tenant domain from AAD to populate identity structure ..."
                )
                client = M365Provider.build_graph_client(session, region_config)

                domain_result = await client.domains.get()
                for domain in getattr(domain_result, "value", []):
                    identity.tenant_domains.append(domain.id)
                    if getattr(domain, "is_default", None):
                        identity.tenant_domain = domain.id

            except HttpResponseError as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                )
                raise M365HTTPResponseError(
                    file=os.path.basename(__file__),
                    original_exception=error,
                )
            except ClientAuthenticationError as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                )
                raise M365GetTokenIdentityError(
                    file=os.path.basename(__file__),
                    original_exception=error,
                )
            except Exception as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                )
            # since that exception is not considered as critical, we keep filling another identity fields
            if sp_env_auth:
                identity.identity_type = "Service Principal"
                identity.identity_id = (
                    getenv("AZURE_CLIENT_ID")
                    or session.credentials[0]._credential.client_id
                    or "Unknown user id (Missing AAD permissions)"
                )
            elif certificate_auth:
                identity.identity_type = "Service Principal with Certificate"
                identity.identity_id = (
                    getenv("AZURE_CLIENT_ID")
                    or session.credentials[0]._credential.client_id
                    or "Unknown user id (Missing AAD permissions)"
                )
                identity.certificate_thumbprint = session._client_credential.get(
                    "thumbprint", "Unknown certificate thumbprint"
                )
            elif browser_auth or az_cli_auth:
                identity.identity_type = "User"
                try:
                    logger.info(
                        "Trying to retrieve user information from AAD to populate identity structure ..."
                    )
                    client = M365Provider.build_graph_client(session, region_config)

                    me = await client.me.get()
                    if me:
                        if getattr(me, "user_principal_name"):
                            identity.identity_id = me.user_principal_name

                except Exception as error:
                    logger.error(
                        f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}] -- {error}"
                    )
            else:
                # Static Credentials
                identity.identity_id = session._client_id
                if isinstance(session, CertificateCredential):
                    identity.identity_type = "Service Principal with Certificate"
                    identity.certificate_thumbprint = session._client_credential.get(
                        "thumbprint", "Unknown certificate thumbprint"
                    )
                else:
                    identity.identity_type = "Service Principal"

            # Retrieve tenant id from the client
            client = M365Provider.build_graph_client(session, region_config)
            organization_info = await client.organization.get()
            identity.tenant_id = organization_info.value[0].id

        asyncio.run(get_m365_identity(identity))
        return identity

    @staticmethod
    def validate_static_credentials(
        tenant_id: str = None,
        client_id: str = None,
        client_secret: str = None,
        certificate_content: str = None,
        certificate_path: str = None,
        region_config: M365RegionConfig = None,
    ) -> dict:
        """
        Validates the static credentials for the M365 provider.

        Args:
            tenant_id (str): The M365 Active Directory tenant ID.
            client_id (str): The M365 client ID.
            client_secret (str): The M365 client secret.
            certificate_content (str): The M365 Certificate Content.
            certificate_path (str): The path to the certificate file.
            region_config (M365RegionConfig): The region configuration used to reach the cloud's login and Graph endpoints.
                Defaults to the M365Global configuration when not provided.

        Raises:
            M365NotValidTenantIdError: If the provided M365 Tenant ID is not valid.
            M365NotValidClientIdError: If the provided M365 Client ID is not valid.
            M365NotValidClientSecretError: If the provided M365 Client Secret is not valid.
            M365ClientIdAndClientSecretNotBelongingToTenantIdError: If the provided M365 Client ID and Client Secret do not belong to the specified Tenant ID.
            M365TenantIdAndClientSecretNotBelongingToClientIdError: If the provided M365 Tenant ID and Client Secret do not belong to the specified Client ID.
            M365TenantIdAndClientIdNotBelongingToClientSecretError: If the provided M365 Tenant ID and Client ID do not belong to the specified Client Secret.

        Returns:
            dict: A dictionary containing the validated static credentials.
        """
        # Validate the Tenant ID
        try:
            UUID(tenant_id)
        except ValueError:
            raise M365NotValidTenantIdError(
                file=os.path.basename(__file__),
                message="The provided Tenant ID is not valid.",
            )

        # Validate the Client ID
        try:
            UUID(client_id)
        except ValueError:
            raise M365NotValidClientIdError(
                file=os.path.basename(__file__),
                message="The provided Client ID is not valid.",
            )

        if not certificate_content and not certificate_path and not client_secret:
            raise M365NotValidClientSecretError(
                file=os.path.basename(__file__),
                message="You must provide a client secret, certificate content or certificate path. Please check your credentials and try again.",
            )

        if certificate_content:
            try:
                # Validate that certificate content can be properly decoded from base64
                base64.b64decode(certificate_content)
            except Exception as e:
                raise M365NotValidCertificateContentError(
                    file=os.path.basename(__file__),
                    message=f"The provided certificate content is not valid base64 encoded data: {str(e)}",
                )
        if certificate_path:
            try:
                with open(certificate_path, "rb") as cert_file:
                    certificate_content = cert_file.read()
            except Exception as e:
                raise M365NotValidCertificatePathError(
                    file=os.path.basename(__file__),
                    message=f"The provided certificate path is not valid: {str(e)}",
                )

        try:
            M365Provider.verify_client(
                tenant_id,
                client_id,
                client_secret,
                certificate_content,
                certificate_path,
                region_config=region_config,
            )
            return {
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": client_secret,
                "certificate_content": certificate_content,
                "certificate_path": certificate_path,
            }
        except M365NotValidTenantIdError as tenant_id_error:
            logger.error(
                f"{tenant_id_error.__class__.__name__}[{tenant_id_error.__traceback__.tb_lineno}]: {tenant_id_error}"
            )
            raise M365ClientIdAndClientSecretNotBelongingToTenantIdError(
                file=os.path.basename(__file__),
                message="The provided Client ID and Client Secret do not belong to the specified Tenant ID.",
            )
        except M365NotValidClientIdError as client_id_error:
            logger.error(
                f"{client_id_error.__class__.__name__}[{client_id_error.__traceback__.tb_lineno}]: {client_id_error}"
            )
            raise M365TenantIdAndClientSecretNotBelongingToClientIdError(
                file=os.path.basename(__file__),
                message="The provided Tenant ID and Client Secret do not belong to the specified Client ID.",
            )
        except M365NotValidClientSecretError as client_secret_error:
            logger.error(
                f"{client_secret_error.__class__.__name__}[{client_secret_error.__traceback__.tb_lineno}]: {client_secret_error}"
            )
            raise M365TenantIdAndClientIdNotBelongingToClientSecretError(
                file=os.path.basename(__file__),
                message="The provided Tenant ID and Client ID do not belong to the specified Client Secret.",
            )

    @staticmethod
    def verify_client(
        tenant_id,
        client_id,
        client_secret,
        certificate_content,
        certificate_path,
        region_config: M365RegionConfig = None,
    ) -> None:
        """
        Verifies the M365 client credentials using the specified tenant ID, client ID, and client secret.

        Args:
            tenant_id (str): The M365 Active Directory tenant ID.
            client_id (str): The M365 client ID.
            client_secret (str): The M365 client secret.
            certificate_content (str): The M365 certificate content.
            certificate_path (str): The path to the certificate file.
            region_config (M365RegionConfig): The region configuration used to reach the cloud's login and Graph endpoints.
                Defaults to the M365Global configuration when not provided.

        Raises:
            M365NotValidTenantIdError: If the provided M365 Tenant ID is not valid.
            M365NotValidClientIdError: If the provided M365 Client ID is not valid.
            M365NotValidClientSecretError: If the provided M365 Client Secret is not valid.
            M365NotValidCertificateContentError: If the provided M365 Certificate Content is not valid.
            M365NotValidCertificatePathError: If the provided M365 Certificate Path is not valid.

        Returns:
            None
        """
        if region_config is None:
            region_config = M365Provider.setup_region_config("M365Global")
        credential_kwargs = M365Provider.get_credential_kwargs(region_config)
        authority = f"https://{region_config.authority or 'login.microsoftonline.com'}/{tenant_id}"
        try:
            if client_secret:
                # Create a ConfidentialClientApplication instance
                app = ConfidentialClientApplication(
                    client_id=client_id,
                    client_credential=client_secret,
                    authority=authority,
                    instance_discovery=region_config.name != "M365Custom",
                )
                # Attempt to acquire a token
                result = app.acquire_token_for_client(
                    scopes=region_config.credential_scopes
                )

                # Check if token acquisition was successful
                if "access_token" not in result:
                    # Handle specific errors based on the MSAL response
                    error_description = result.get("error_description", "")
                    if f"Tenant '{tenant_id}'" in error_description:
                        raise M365NotValidTenantIdError(
                            file=os.path.basename(__file__),
                            message="The provided Tenant ID is not valid for the specified Client ID and Client Secret.",
                        )
                    if (
                        f"Application with identifier '{client_id}'"
                        in error_description
                    ):
                        raise M365NotValidClientIdError(
                            file=os.path.basename(__file__),
                            message="The provided Client ID is not valid for the specified Tenant ID and Client Secret.",
                        )
                    if "Invalid client secret provided" in error_description:
                        raise M365NotValidClientSecretError(
                            file=os.path.basename(__file__),
                            message="The provided Client Secret is not valid for the specified Tenant ID and Client ID.",
                        )
            elif certificate_content:
                credential = CertificateCredential(
                    client_id=client_id,
                    tenant_id=tenant_id,
                    certificate_data=base64.b64decode(certificate_content),
                    **credential_kwargs,
                )
                client = M365Provider.build_graph_client(credential, region_config)

                # Verify that the certificate is valid
                async def verify_certificate():
                    result = await client.domains.get()
                    return result.value

                result = asyncio.run(verify_certificate())
                if not result:
                    raise M365NotValidCertificateContentError(
                        file=os.path.basename(__file__),
                        message="The provided certificate content is not valid.",
                    )
            elif certificate_path:
                with open(certificate_path, "rb") as cert_file:
                    certificate_content = cert_file.read()
                credential = CertificateCredential(
                    client_id=client_id,
                    tenant_id=tenant_id,
                    certificate_data=certificate_content,
                    **credential_kwargs,
                )
                client = M365Provider.build_graph_client(credential, region_config)

                # Verify that the certificate is valid
                async def verify_certificate():
                    result = await client.domains.get()
                    return result.value

                result = asyncio.run(verify_certificate())
                if not result:
                    raise M365NotValidCertificatePathError(
                        file=os.path.basename(__file__),
                        message="The provided certificate is not valid.",
                    )

        except (
            M365NotValidTenantIdError,
            M365NotValidClientIdError,
            M365NotValidClientSecretError,
            M365NotValidCertificateContentError,
            M365NotValidCertificatePathError,
        ) as m365_error:
            # M365 specific errors already raised
            raise RuntimeError(f"{m365_error}")
        except Exception as error:
            # Generic exception handling for unexpected errors
            raise RuntimeError(f"An unexpected error occurred: {str(error)}")
