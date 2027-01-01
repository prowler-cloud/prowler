from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field

from prowler.lib.logger import logger
from prowler.providers.vercel.exceptions.exceptions import (
    VercelAPIError,
    VercelRateLimitError,
)
from prowler.providers.vercel.lib.service.service import VercelService

_PREVIEW_PROTECTION_LEVELS = (
    "all",
    "prod_deployment_urls_and_all_previews",
    "all_except_custom_domains",
    "preview",
)


class Project(VercelService):
    """Retrieve Vercel projects with security-relevant settings and environment variables."""

    def __init__(self, provider):
        super().__init__("Project", provider)
        self.projects: dict[str, VercelProject] = {}
        self._list_projects()
        self.__threading_call__(self._fetch_env_vars, list(self.projects.values()))

    def _list_projects(self):
        """List all projects, optionally filtered by --project argument."""
        try:
            raw_projects = self._paginate_scopes("/v9/projects", "projects")
            identity = getattr(self.provider, "identity", None)

            filter_projects = self.provider.filter_projects
            seen_ids: set[str] = set()

            for team_id, proj in raw_projects:
                project_id = proj.get("id")
                if not project_id or project_id in seen_ids:
                    continue
                seen_ids.add(project_id)

                project_name = proj.get("name", "")

                # Apply project filter if specified
                if filter_projects and (
                    project_id not in filter_projects
                    and project_name not in filter_projects
                ):
                    continue

                # Parse deployment protection
                dp = None
                prod_dp = None
                if "ssoProtection" in proj or "passwordProtection" in proj:
                    levels = [
                        protection.get("deploymentType")
                        for protection in (
                            proj.get("ssoProtection"),
                            proj.get("passwordProtection"),
                        )
                        if isinstance(protection, dict)
                    ]
                    preview_dp = next(
                        (
                            level
                            for level in _PREVIEW_PROTECTION_LEVELS
                            if level in levels
                        ),
                        None,
                    )
                    # Standard protection excludes the live production domain.
                    prod_level = "all" if "all" in levels else None
                else:
                    dp_raw = proj.get("deploymentProtection") or {}
                    preview_dp = dp_raw.get("deploymentType")
                    prod_level = (dp_raw.get("prod") or {}).get("deploymentType")
                if preview_dp and preview_dp != "none":
                    dp = DeploymentProtectionConfig(level=preview_dp)
                if prod_level and prod_level != "none":
                    prod_dp = DeploymentProtectionConfig(level=prod_level)

                # Parse password protection
                pwd_protection = proj.get("passwordProtection")
                security = proj.get("security", {}) or {}
                if "skewProtectionMaxAge" in proj:
                    max_age = proj["skewProtectionMaxAge"]
                    skew_protection = type(max_age) is int and max_age > 0
                else:
                    skew = proj.get("skewProtection", False)
                    skew_protection = (
                        skew == "enabled" if isinstance(skew, str) else bool(skew)
                    )

                project_team_id = proj.get("accountId") or team_id

                self.projects[project_id] = VercelProject(
                    id=project_id,
                    name=project_name,
                    team_id=project_team_id,
                    billing_plan=(
                        identity.get_billing_plan_for(project_team_id)
                        if identity
                        else None
                    ),
                    framework=proj.get("framework"),
                    node_version=proj.get("nodeVersion"),
                    auto_expose_system_envs=proj.get("autoExposeSystemEnvs", False),
                    directory_listing=proj.get("directoryListing", False),
                    skew_protection=skew_protection,
                    deployment_protection=dp,
                    production_deployment_protection=prod_dp,
                    password_protection=pwd_protection,
                    git_fork_protection=proj.get("gitForkProtection", True),
                    git_repository=proj.get("link"),
                    secure_compute=proj.get("secureCompute"),
                    firewall_enabled=security.get("firewallEnabled"),
                    firewall_config_version=(
                        str(security.get("firewallConfigVersion"))
                        if security.get("firewallConfigVersion") is not None
                        else None
                    ),
                    managed_rules=security.get(
                        "managedRules", security.get("managedRulesets")
                    ),
                    bot_id_enabled=security.get("botIdEnabled"),
                )

            logger.info(f"Project - Found {len(self.projects)} project(s)")

        except Exception as error:
            logger.error(
                f"Project - Error listing projects: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _fetch_env_vars(self, project: "VercelProject"):
        """Fetch environment variables for a single project."""
        try:
            try:
                env_data = self._paginate(
                    f"/v9/projects/{project.id}/env",
                    "envs",
                    self._team_params(project.team_id),
                    raise_on_denied=True,
                )
            except (VercelAPIError, VercelRateLimitError) as error:
                # variables already read can still prove a violation
                project.environment_variables_fetched = False
                env_data = getattr(error, "partial_items", [])
                logger.error(
                    f"Project - Incomplete env vars for {project.name}: {error}"
                )

            env_vars = []
            for env in env_data:
                env_vars.append(
                    VercelEnvironmentVariable(
                        id=env.get("id", ""),
                        key=env.get("key", ""),
                        type=env.get("type", "plain"),
                        target=env.get("target", []),
                        project_id=project.id,
                        project_name=project.name,
                        git_branch=env.get("gitBranch"),
                        created_at=(
                            datetime.fromtimestamp(
                                env["createdAt"] / 1000, tz=timezone.utc
                            )
                            if env.get("createdAt")
                            else None
                        ),
                    )
                )

            project.environment_variables = env_vars
            logger.debug(
                f"Project - Fetched {len(env_vars)} env vars for project {project.name}"
            )

        except Exception as error:
            project.environment_variables_fetched = False
            logger.error(
                f"Project - Error fetching env vars for {project.name}: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class DeploymentProtectionConfig(BaseModel):
    """Per-environment deployment protection settings."""

    level: str = "none"
    method: Optional[str] = None


class VercelEnvironmentVariable(BaseModel):
    """Vercel project environment variable."""

    id: str
    key: str
    type: str = "plain"  # "encrypted" | "plain" | "secret" | "system"
    target: list[str] = Field(default_factory=list)
    project_id: str = ""
    project_name: Optional[str] = None
    git_branch: Optional[str] = None
    created_at: Optional[datetime] = None


class VercelProject(BaseModel):
    """Vercel project representation used across checks."""

    id: str
    name: str
    team_id: Optional[str] = None
    billing_plan: Optional[str] = None
    framework: Optional[str] = None
    node_version: Optional[str] = None
    auto_expose_system_envs: bool = False
    directory_listing: bool = False
    skew_protection: bool = False
    deployment_protection: Optional[DeploymentProtectionConfig] = None
    production_deployment_protection: Optional[DeploymentProtectionConfig] = None
    password_protection: Optional[dict] = None
    git_fork_protection: bool = True
    git_repository: Optional[dict] = None
    secure_compute: Optional[dict] = None
    firewall_enabled: Optional[bool] = None
    firewall_config_version: Optional[str] = None
    managed_rules: Optional[dict] = None
    bot_id_enabled: Optional[bool] = None
    environment_variables: list[VercelEnvironmentVariable] = Field(default_factory=list)
    environment_variables_fetched: bool = True
