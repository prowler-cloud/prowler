#!/usr/bin/env bash
# Creates the identity Prowler scans Azure and/or Microsoft 365 with, in the cloud and tenant the
# Azure CLI is signed in to. Dry run unless --apply; every change goes through run(). See --help.
set -euo pipefail

# Well-known application IDs. These are the same in every Microsoft cloud.
# Permission IDs are NOT the same in every cloud, so they are looked up by name.
GRAPH_APP_ID="00000003-0000-0000-c000-000000000000"    # Microsoft Graph
EXCHANGE_APP_ID="00000002-0000-0ff1-ce00-000000000000" # Office 365 Exchange Online

# Microsoft Graph application permissions (all read-only), as documented in
# docs/user-guide/providers/{azure,microsoft365}/authentication.mdx. Delete one to leave it out.
AZURE_GRAPH_PERMISSIONS=(AuditLog.Read.All Directory.Read.All Policy.Read.All)
M365_GRAPH_PERMISSIONS=(
  AccessReview.Read.All AuditLog.Read.All Directory.Read.All
  OnPremDirectorySynchronization.Read.All Policy.Read.All RoleManagementPolicy.Read.Directory
  SecurityIdentitiesHealth.Read.All SecurityIdentitiesSensors.Read.All
  SharePointTenantSettings.Read.All ThreatHunting.Read.All
  DeviceManagementServiceConfig.Read.All DeviceManagementConfiguration.Read.All
  DeviceManagementManagedDevices.Read.All
)

# Needed only by the Microsoft 365 checks that run through PowerShell. Exchange.ManageAsApp only
# lets the app sign in to Exchange Online; the directory role, Global Reader, bounds what it can do.
EXCHANGE_PERMISSION="Exchange.ManageAsApp"
DIRECTORY_ROLE="Global Reader"

# Azure RBAC roles. The custom role matches permissions/prowler-azure-custom-role.json.
BUILTIN_ROLE="Reader"
CUSTOM_ROLE="ProwlerRole"
# The built-in Reader role has the same ID in every tenant and cloud.
READER_ROLE_ID="acdd72a7-3385-48ef-bd42-f606fba81ae7"
CUSTOM_ROLE_DESCRIPTION="Role used for checks that require read-only access to Azure resources and are not covered by the Reader role."
CUSTOM_ROLE_ACTIONS=(Microsoft.Web/sites/host/listkeys/action Microsoft.Web/sites/config/list/Action)

# Roles the person running the script needs, checked before any change. Built-in role IDs are the
# same in every tenant and cloud. Entra ID roles grant no Azure RBAC permission, and the reverse.
OWNER_ROLE_ID="8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
USER_ACCESS_ADMIN_ROLE_ID="18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
RBAC_ADMIN_ROLE_ID="f58310d9-a9f6-439a-9e8d-f62e7b41a168" # Role Based Access Control Administrator
GLOBAL_ADMIN_TEMPLATE_ID="62e90394-69f5-4237-9190-012177145e10"
PRIVILEGED_ROLE_ADMIN_TEMPLATE_ID="e8611ab8-c189-46e8-94e1-60213ab1f814"

CREDENTIAL_NAME="prowler-scan"
SECRET_DAYS=180

# Options
APPLY=0
DO_AZURE=0
DO_M365=0
GRAPH_ONLY=0
SKIP_CUSTOM_ROLE=0
CLIENT_SECRET=0
USE_EXISTING_APP=0
EXPECTED_APP_ID=""
UNINSTALL=0
CERTIFICATE=""
CERTIFICATE_END_DATE=""
APP_NAME="Prowler Scan"
SUBSCRIPTIONS=()
MANAGEMENT_GROUP=""

# State
APP_ID="<appId>"
APP_IS_NEW=0
SP_ID="<servicePrincipalObjectId>"
SP_IS_NEW=1
ROLE_IS_NEW=0
EXISTING_GRANTS="" # "resourceId appRoleId" lines the service principal already holds
WANTED_GRANTS=""   # the same, for the permissions this run asks for
COMMANDS=0
WARNINGS=()
OUT=""
NEEDS=""

usage() {
  cat <<'EOF'
Usage: prowler-azure-m365-scan-identity.sh [--azure] [--m365] [options] [--apply]
       prowler-azure-m365-scan-identity.sh --uninstall [--azure --subscription ID... | --azure --management-group ID] [--app-name NAME] [--apply]

Creates the app registration Prowler scans with, in the tenant and cloud your
Azure CLI is signed in to. Every role and permission it gets is read-only.
With ProwlerRole (Azure) it can also read Function App keys and App Service
app settings: these may contain secrets that allow changes to those apps. Use
--skip-custom-role to leave that out.
Without --apply nothing is changed: the commands are only printed (dry run).

What to set up (at least one, both allowed):
  --azure                  Azure: Reader and ProwlerRole on the given scope, plus
                           3 Microsoft Graph read permissions for the Entra ID checks.
  --m365                   Microsoft 365: 13 Microsoft Graph read permissions, plus
                           Exchange.ManageAsApp and Global Reader (privileged role:
                           reads every setting in Microsoft Entra ID and Microsoft
                           365; cannot change anything) for the PowerShell checks.

Azure scope (required with --azure; subscriptions or one management group):
  --subscription ID        Subscription to scan. Repeat for several.
  --management-group ID    Management group whose subscriptions will be scanned.
  --skip-custom-role       Do not create or assign ProwlerRole (4 App Service
                           function checks will not run).

Microsoft 365:
  --graph-only             Skip Exchange.ManageAsApp and Global Reader (the
                           checks that run through PowerShell will not run).

Identity:
  --app-name NAME          App registration display name. Default: "Prowler Scan".
  --use-existing-app       Allow adding these permissions to an app registration
                           that already has this name, for example one created
                           by an earlier run of this script.
  --app-id ID              With --use-existing-app: stop unless that app registration
                           has this application (client) ID.
  --certificate FILE       Add this PUBLIC certificate (PEM, .cer/.pem) as a
                           credential. The private key never leaves your machine.
  --client-secret          Create a client secret, valid for 180 days, and print
                           it ONCE on the terminal.

  --uninstall              Remove what the script created instead: the Azure role
                           assignments on the scope given with --azure, then the
                           app registration with its service principal, credentials,
                           permissions and Global Reader assignment. Stops if the app
                           has anything this script did not add: permissions, consent,
                           credentials (including federated and service principal
                           ones), sign-in settings (audience, redirect or identifier
                           URIs), an exposed API, app roles, directory roles other
                           than Global Reader, group or administrative unit
                           memberships, an Azure role other than Reader and
                           ProwlerRole on the scope, or any Azure role assignment
                           (Reader too) below the scope or anywhere else the
                           signed-in account can read. Without --azure, Azure role
                           assignments are neither checked nor removed.
                           It cannot tell who added the roles it accepts: after
                           --use-existing-app on an app that other workloads use,
                           remove what the script added by hand instead.
                           Takes no --m365: the app is removed either way.
                           Leaves the ProwlerRole definition, which others may use.

  --apply                  Run the commands. Without it this is a dry run.
  -h, --help               Show this help.

Roles the person running it needs:
  Microsoft Entra ID       Privileged Role Administrator (or Global Administrator),
                           to grant application permissions and assign Global Reader.
                           Also Application Developer (or Cloud Application
                           Administrator) if users cannot register applications.
  Azure (--azure)          Owner or User Access Administrator on each scope, also
                           with --skip-custom-role (to assign Reader), where Role
                           Based Access Control Administrator is enough. Entra ID
                           roles, Global Administrator included, do not grant it.
Before changing anything (and in a dry run) the script checks that the
signed-in user holds these roles, directly, through a group or inherited from
a parent scope, and stops if one is missing. It does not check whether users can
register applications, nor the two roles that case needs. Roles eligible through
PIM must be activated first; then run 'az account clear && az login'.
EOF
}

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
warn() {
  printf 'WARNING: %s\n' "$*" >&2
  WARNINGS+=("$*")
}

# True when the list $1 (one item per line) contains the line $2, ignoring case. No pipe into
# grep -q: it exits at the first match, and with pipefail a long list would then count as no match.
has() { grep -qixF -- "$2" <<<"$1"; }

# One action per line, lower case, sorted: to compare two lists of actions.
normalize() { tr -s '[:space:]' '\n' | tr '[:upper:]' '[:lower:]' | grep . | sort; }

# True when a role definition grants exactly the custom role's actions and excludes none.
# $1: line 1 every action it grants, line 2 every action it excludes.
custom_role_ok() {
  [ "$(printf '%s\n' "$1" | sed -n 1p | normalize)" = "$(printf '%s\n' "${CUSTOM_ROLE_ACTIONS[@]}" | normalize)" ] &&
    [ -z "$(printf '%s\n' "$1" | sed -n 2p | tr -d '[:space:]')" ]
}

# Prints one line per item of a Microsoft Graph collection, following every @odata.nextLink:
# a page may hold only part of the results. $2 is the JMESPath of each line, applied to the item.
# $3 names the next-page link: Azure Resource Manager collections call it nextLink.
# $4, when given, is a JMESPath condition: only the items that meet it are printed.
graph_list() {
  local url="$1" next="${3:-\"@odata.nextLink\"}" page
  while [ -n "$url" ]; do
    page=$(az rest --method get --url "$url" --query "[$next || '', value[${4:+?$4}].$2] | []" -o tsv) || return 1
    printf '%s\n' "$page" | sed 1d
    url=$(printf '%s\n' "$page" | sed -n 1p)
  done
}

# True when a line of $1 ("roleDefinitionId|" plus "conditional" or nothing) ends in /$2, ignoring case.
has_role() { grep -qi "/$2\$" <<<"$1"; }

# One line per item, without empty or repeated lines, joined with ", ".
join_lines() { { grep . || true; } | sort -u | paste -sd ',' - | sed 's/,/, /g'; }

# The Access control (IAM) page of an Azure scope, where "Check access > View my access" shows
# the signed-in user's roles on it.
iam_link() { printf '%s/#@%s/resource%s/users' "$PORTAL_URL" "$TENANT_ID" "$1"; }

# The subscription or management group an Azure scope belongs to: "" when it is neither.
scope_root() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    /subscriptions/*) printf '%s' "$1" | cut -d/ -f1-3 ;;
    /providers/microsoft.management/managementgroups/*) printf '%s' "$1" | cut -d/ -f1-5 ;;
  esac
}

# Prints the ID of every Azure role assignment of the principal $1 that the signed-in
# account can read, at any scope, following every Azure Resource Graph page (sorted, so pages
# neither repeat nor skip a row). Resource Graph lags: a new assignment can take a minute or more to show.
role_assignments_anywhere() {
  local token="" options page
  while :; do
    options="\"\$top\":1000${token:+,\"\$skipToken\":\"$token\"}"
    page=$(az rest --method post --url "$ARM_URL/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01" \
      --body "{\"query\":\"authorizationresources | where type =~ 'microsoft.authorization/roleassignments' and tostring(properties.principalId) =~ '$1' | project id | order by id asc\",\"options\":{$options}}" \
      --query "[\"\$skipToken\" || '', data[].id] | []" -o tsv) || return 1
    printf '%s\n' "$page" | sed 1d
    token=$(printf '%s\n' "$page" | sed -n 1p)
    [ -n "$token" ] || return 0
  done
}

# Prints a command, then runs it only with --apply. Output is kept in $OUT.
# This is the only place where the script changes anything.
run() {
  local arg line=""
  for arg in "$@"; do
    case "$arg" in
      *[!A-Za-z0-9_./:=@,+-]* | "") line="$line '$arg'" ;;
      *) line="$line $arg" ;;
    esac
  done
  printf '    $%s\n' "$line"
  COMMANDS=$((COMMANDS + 1))
  OUT=""
  [ "$APPLY" -eq 1 ] || return 0
  # The command's errors are kept to explain the failure, and shown either way.
  local status=0
  OUT=$("$@" 2>"$ERR_FILE") || status=$?
  cat "$ERR_FILE" >&2
  [ "$status" -eq 0 ] || command_failed
}

# Explains why the command run() just ran failed, from its errors in $ERR_FILE, and stops.
command_failed() {
  local error scope scopes="" rerun=""
  error=$(cat "$ERR_FILE")
  # Without this, the next run stops at the app registration this run created.
  if [ "$APP_IS_NEW" -eq 1 ] && [ "$APP_ID" != "<appId>" ]; then
    rerun=" This run created the app registration \"$APP_NAME\" (application ID $APP_ID): add --use-existing-app --app-id $APP_ID when you run the script again."
  fi
  case "$error" in
    *AuthorizationFailed*)
      # Azure Resource Manager refused. The scope it names may be a role definition or assignment
      # inside the subscription or management group: the access to check is on the latter.
      scope=$(printf '%s\n' "$error" | sed -n "s/.*over scope '\([^']*\)'.*/\1/p" | sed -n 1p)
      scope=$(scope_root "$scope")
      if [ -n "$scope" ]; then
        scopes="$scope"
      else
        scopes=$(printf '%s\n' ${SCOPES[@]+"${SCOPES[@]}"})
      fi
      local links=""
      while read -r scope <&3; do
        [ -z "$scope" ] || links="$links
  $scope: $(iam_link "$scope")"
      done 3<<<"$scopes"
      die "Azure refused the command above. Your account ($SIGNED_IN_AS) needs $AZURE_ROLES_NEEDED on $(printf '%s' "$scopes" | join_lines): either it does not have the role, or its role assignment has a condition that does not allow this. Entra ID roles such as Global Administrator do not grant Azure permissions.
Ask an Owner of this subscription or management group to run the script, or to grant you User Access Administrator on it without that condition. A role eligible through PIM must be activated first; then run 'az account clear && az login'.
To see your roles, open the Access control (IAM) page and select \"Check access\" > \"View my access\":$links${rerun:+
${rerun# }}"
      ;;
    *RoleDefinitionWithSameNameExists*)
      die "A custom role named $CUSTOM_ROLE already exists elsewhere in this tenant, and it cannot be assigned on $(printf '%s\n' ${SCOPES[@]+"${SCOPES[@]}"} | join_lines). Add these scopes to that role's assignable scopes (az role definition update), or run the script with --skip-custom-role.$rerun"
      ;;
  esac
  die "The command above failed. $NEEDS If it refers to something created a moment ago, wait a minute and run the script again: it is safe to re-run.$rerun"
}

# ---------------------------------------------------------------- arguments
need_value() { [ "$#" -ge 2 ] && [ -n "$2" ] || die "$1 needs a value. See --help."; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --azure) DO_AZURE=1 ;;
    --m365) DO_M365=1 ;;
    --graph-only) GRAPH_ONLY=1 ;;
    --skip-custom-role) SKIP_CUSTOM_ROLE=1 ;;
    --client-secret) CLIENT_SECRET=1 ;;
    --use-existing-app) USE_EXISTING_APP=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --apply) APPLY=1 ;;
    --subscription)
      need_value "$@"
      has "$(printf '%s\n' ${SUBSCRIPTIONS[@]+"${SUBSCRIPTIONS[@]}"})" "$2" || SUBSCRIPTIONS+=("$2")
      shift
      ;;
    --management-group) need_value "$@"; MANAGEMENT_GROUP="$2"; shift ;;
    --app-name) need_value "$@"; APP_NAME="$2"; shift ;;
    --app-id) need_value "$@"; EXPECTED_APP_ID="$2"; shift ;;
    --certificate) need_value "$@"; CERTIFICATE="$2"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "Unknown option: $1. See --help." ;;
  esac
  shift
done

if [ "$UNINSTALL" -eq 1 ]; then
  [ "$CLIENT_SECRET" -eq 0 ] && [ -z "$CERTIFICATE" ] && [ "$GRAPH_ONLY" -eq 0 ] &&
    [ "$SKIP_CUSTOM_ROLE" -eq 0 ] && [ "$USE_EXISTING_APP" -eq 0 ] && [ -z "$EXPECTED_APP_ID" ] && [ "$DO_M365" -eq 0 ] ||
    die "--uninstall only takes --azure with its scope, --app-name and --apply."
else
  [ "$DO_AZURE" -eq 1 ] || [ "$DO_M365" -eq 1 ] || die "Choose --azure, --m365 or both. See --help."
fi
case "$APP_NAME" in
  *[!A-Za-z0-9\ ._-]*) die "--app-name may only contain letters, digits, spaces, dots, dashes and underscores." ;;
  *[A-Za-z0-9]*) ;;
  *) die "--app-name needs at least one letter or digit." ;;
esac
[ "$CLIENT_SECRET" -eq 0 ] || [ -z "$CERTIFICATE" ] || die "Use --client-secret or --certificate, not both."
[ "$GRAPH_ONLY" -eq 0 ] || [ "$DO_M365" -eq 1 ] || die "--graph-only only applies with --m365."
if [ -n "$CERTIFICATE" ]; then
  [ -r "$CERTIFICATE" ] || die "Cannot read the certificate file: $CERTIFICATE"
  grep -q -e "BEGIN CERTIFICATE" "$CERTIFICATE" || die "$CERTIFICATE is not a PEM certificate."
  ! grep -q -e "PRIVATE KEY" "$CERTIFICATE" || die "$CERTIFICATE contains a private key. Pass the public certificate only."
  command -v openssl >/dev/null 2>&1 || die "--certificate needs openssl, to read the certificate's expiry date."
  # Without --end-date the Azure CLI caps the credential at one year, whatever the certificate says.
  cert_end=$(openssl x509 -in "$CERTIFICATE" -noout -enddate | cut -d= -f2) && [ -n "$cert_end" ] ||
    die "Could not read the expiry date of $CERTIFICATE. Is it a PEM certificate?"
  # BSD date (macOS) first, GNU date (Linux, Cloud Shell) second.
  CERTIFICATE_END_DATE=$(date -u -j -f "%b %e %T %Y %Z" "$cert_end" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "$cert_end" +%Y-%m-%dT%H:%M:%SZ)
fi

SCOPES=()
GUID='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
if [ -n "$EXPECTED_APP_ID" ]; then
  [ "$USE_EXISTING_APP" -eq 1 ] || die "--app-id only applies with --use-existing-app."
  [[ "$EXPECTED_APP_ID" =~ $GUID ]] || die "Not a valid application ID: $EXPECTED_APP_ID"
fi
# The Azure roles that are enough on each scope, as "roleDefinitionId|name". Assigning Reader alone
# only takes the right to assign roles; creating the custom role takes one of the first two.
AZURE_ROLES=("$OWNER_ROLE_ID|Owner" "$USER_ACCESS_ADMIN_ROLE_ID|User Access Administrator")
AZURE_ROLES_NEEDED="Owner or User Access Administrator"
AZURE_ROLES_USE="create $CUSTOM_ROLE and assign roles"
if [ "$SKIP_CUSTOM_ROLE" -eq 1 ]; then
  AZURE_ROLES+=("$RBAC_ADMIN_ROLE_ID|Role Based Access Control Administrator")
  AZURE_ROLES_NEEDED="Owner, User Access Administrator or Role Based Access Control Administrator"
  AZURE_ROLES_USE="assign $BUILTIN_ROLE"
fi
if [ "$DO_AZURE" -eq 1 ]; then
  if [ -n "$MANAGEMENT_GROUP" ]; then
    [ "${#SUBSCRIPTIONS[@]}" -eq 0 ] || die "Use --subscription or --management-group, not both."
    # Azure allows letters, digits, - _ . ( ) in a management group ID, up to 90 characters.
    case "$MANAGEMENT_GROUP" in
      *[!A-Za-z0-9_.\(\)-]* | *..* | *.) die "Not a valid management group ID: $MANAGEMENT_GROUP" ;;
    esac
    [ "${#MANAGEMENT_GROUP}" -le 90 ] || die "Not a valid management group ID: $MANAGEMENT_GROUP"
    SCOPES=("/providers/Microsoft.Management/managementGroups/$MANAGEMENT_GROUP")
  else
    [ "${#SUBSCRIPTIONS[@]}" -gt 0 ] || die "--azure needs --subscription ID (repeatable) or --management-group ID."
    for sub in "${SUBSCRIPTIONS[@]}"; do
      [[ "$sub" =~ $GUID ]] || die "Not a valid subscription ID: $sub"
      SCOPES+=("/subscriptions/$sub")
    done
  fi
elif [ "${#SUBSCRIPTIONS[@]}" -gt 0 ] || [ -n "$MANAGEMENT_GROUP" ] || [ "$SKIP_CUSTOM_ROLE" -eq 1 ]; then
  die "--subscription, --management-group and --skip-custom-role only apply with --azure."
fi

# The errors of the last command run() ran, to explain why it failed.
ERR_FILE=$(mktemp)
trap 'rm -f "$ERR_FILE"' EXIT

# ---------------------------------------------------------------- sign-in (read-only)
command -v az >/dev/null 2>&1 || die "The Azure CLI (az) is not installed or not in PATH."
account=$(az account show --query "[tenantId, user.name, user.type]" -o tsv) ||
  die "The Azure CLI could not read the signed-in account (its own error is above). Run 'az login', or 'az login --allow-no-subscriptions' for a tenant without Azure subscriptions. For a cloud other than Azure commercial, run 'az cloud set' first."
cloud=$(az cloud show --query "[name, endpoints.microsoftGraphResourceId, endpoints.resourceManager, endpoints.portal]" -o tsv)
TENANT_ID=$(printf '%s\n' "$account" | sed -n 1p)
SIGNED_IN_AS=$(printf '%s\n' "$account" | sed -n 2p)
SIGNED_IN_TYPE=$(printf '%s\n' "$account" | sed -n 3p)
CLOUD=$(printf '%s\n' "$cloud" | sed -n 1p)
GRAPH_URL=$(printf '%s\n' "$cloud" | sed -n 2p)
GRAPH_URL="${GRAPH_URL%/}"
ARM_URL=$(printf '%s\n' "$cloud" | sed -n 3p)
ARM_URL="${ARM_URL%/}"
PORTAL_URL=$(printf '%s\n' "$cloud" | sed -n 4p)
PORTAL_URL="${PORTAL_URL%/}"
# Older Azure CLI versions do not know the portal of each cloud.
case "$PORTAL_URL" in
  https://*) ;;
  *) PORTAL_URL="https://portal.azure.com" ;;
esac
case "$GRAPH_URL" in
  https://*) ;;
  *) die "The cloud '$CLOUD' has no Microsoft Graph endpoint registered in the Azure CLI (see 'az cloud show')." ;;
esac

say "Cloud:            $CLOUD"
say "Microsoft Graph:  $GRAPH_URL"
say "Tenant:           $TENANT_ID"
say "Signed in as:     $SIGNED_IN_AS"
if [ "$APPLY" -eq 1 ]; then
  say "Mode:             APPLY (the commands marked with \$ are run)"
else
  say "Mode:             DRY RUN (nothing is changed; pass --apply to run the commands)"
fi

# ---------------------------------------------------------------- Azure scopes (read-only)
# Checked before anything is created, so a wrong ID stops the script early.
if [ -n "$MANAGEMENT_GROUP" ]; then
  az account management-group show --name "$MANAGEMENT_GROUP" -o none ||
    die "Management group $MANAGEMENT_GROUP does not exist in this tenant, or the signed-in account cannot read it (the Azure CLI error is above)."
elif [ "$DO_AZURE" -eq 1 ]; then
  for sub in "${SUBSCRIPTIONS[@]}"; do
    sub_tenant=$(az account show --subscription "$sub" --query tenantId -o tsv) ||
      die "Subscription $sub was not found for the signed-in account (the Azure CLI error is above)."
    [ "$sub_tenant" = "$TENANT_ID" ] || die "Subscription $sub belongs to tenant $sub_tenant, not to the signed-in tenant $TENANT_ID."
  done
fi

# ---------------------------------------------------------------- roles of the signed-in user (read-only)
# Checked before anything is created, in a dry run too: a run that stops halfway leaves an app
# registration with permissions but no Azure roles. Active roles only: one eligible through PIM
# shows up once activated and the Azure CLI signed in again.
if [ "$UNINSTALL" -eq 0 ]; then
  say ""
  say "== Roles of the signed-in account (checked before any change)"
  if [ "$SIGNED_IN_TYPE" != "user" ]; then
    warn "Signed in as a ${SIGNED_IN_TYPE:-non-user account}, not a user, so its roles were not checked before starting. It needs the roles listed under --help."
  else
    missing_roles=0
    missing_azure=0
    USER_ID=$(az ad signed-in-user show --query id -o tsv) ||
      die "Could not read the signed-in user from Microsoft Entra ID (the Azure CLI error is above)."

    # Microsoft Entra ID: directory roles, directly or through a group. Matched by template ID,
    # the same in every tenant and cloud. Roles are picked out here, not with an OData cast in the
    # URL: a cast needs ConsistencyLevel: eventual, whose index can miss a role just activated.
    directory_roles=$(graph_list "$GRAPH_URL/v1.0/me/transitiveMemberOf" "join('|', [roleTemplateId, displayName])" "" "\"@odata.type\"=='#microsoft.graph.directoryRole'") ||
      die "Could not read the Microsoft Entra ID roles of $SIGNED_IN_AS (the Azure CLI error is above)."
    held=$(printf '%s\n' "$directory_roles" | cut -s -d'|' -f2 | join_lines)
    enough=$(printf '%s\n' "$directory_roles" | { grep -i -e "^$GLOBAL_ADMIN_TEMPLATE_ID|" -e "^$PRIVILEGED_ROLE_ADMIN_TEMPLATE_ID|" || true; } | cut -d'|' -f2 | join_lines)
    if [ -n "$enough" ]; then
      say "  [ok]      Microsoft Entra ID: $enough"
    else
      missing_roles=1
      say "  [missing] Microsoft Entra ID: Privileged Role Administrator or Global Administrator, to grant the Microsoft Graph permissions."
      say "            Has: ${held:-no active directory role}"
    fi

    # Azure RBAC: role assignments that apply on each scope, directly, through a group or
    # inherited from a parent scope (atScope). Needed with --skip-custom-role too, to assign Reader.
    # Each line is "roleDefinitionId|", ending in "conditional" when the assignment has a condition.
    for scope in ${SCOPES[@]+"${SCOPES[@]}"}; do
      held=""
      enough=""
      conditional=0
      assignments=$(graph_list "$ARM_URL$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=atScope() and assignedTo('$USER_ID')" "join('|', [properties.roleDefinitionId, properties.condition && 'conditional' || ''])" nextLink) ||
        die "Could not read the Azure role assignments of $SIGNED_IN_AS on $scope (the Azure CLI error is above). Nothing was changed: run the script again once that error is solved."
      # An assignment without a condition is preferred over one that has it.
      for condition in "" conditional; do
        for role in "${AZURE_ROLES[@]}"; do
          if [ -z "$enough" ] && has_role "$assignments" "${role%%|*}|$condition"; then
            enough="${role#*|}"
            [ -z "$condition" ] || conditional=1
          fi
        done
      done
      if [ -z "$enough" ]; then
        # Names of the roles held, to show what is there instead.
        held=$(
          printf '%s\n' "$assignments" | cut -d'|' -f1 | sort -u | while read -r role_id; do
            [ -n "$role_id" ] || continue
            az rest --method get --url "$ARM_URL$role_id?api-version=2022-04-01" --query properties.roleName -o tsv 2>/dev/null || printf '%s\n' "${role_id##*/}"
          done | join_lines
        )
        held="${held:-no Azure role}"
      fi
      if [ -n "$enough" ]; then
        say "  [ok]      Azure on $scope: $enough"
        [ "$conditional" -eq 0 ] ||
          warn "The $enough assignment on $scope has a condition, which may not allow assigning the roles the script needs. If a role assignment fails, review the condition: $(iam_link "$scope")"
      else
        missing_roles=1
        missing_azure=1
        say "  [missing] Azure on $scope: $AZURE_ROLES_NEEDED, to $AZURE_ROLES_USE."
        say "            Has:   $held"
        say "            Check: $(iam_link "$scope") (\"Check access\" > \"View my access\")"
      fi
    done

    if [ "$missing_roles" -eq 1 ]; then
      advice=""
      [ "$missing_azure" -eq 0 ] ||
        advice=" Entra ID roles, Global Administrator included, do not grant Azure permissions: Azure needs $AZURE_ROLES_NEEDED on each scope, to $AZURE_ROLES_USE."
      die "The signed-in account ($SIGNED_IN_AS) is missing the roles marked [missing] above, so the script stopped before changing anything.$advice
A role eligible through Privileged Identity Management (PIM) must be activated first; then run 'az account clear && az login' and run the script again. Otherwise, ask someone who holds these roles to run it."
    fi
  fi
fi

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  say ""
  say "== Remove app registration \"$APP_NAME\""
  found=$(az ad app list --filter "displayName eq '$APP_NAME'" --query "[].appId" -o tsv)
  case "$(printf '%s' "$found" | grep -c . || true)" in
    0)
      say "  Nothing to remove: no app registration is named \"$APP_NAME\" in this tenant."
      # Azure keeps role assignments after their principal is deleted, and they can no longer be
      # found by app name, so --azure cannot remove them now.
      say "Warning: if this app was deleted earlier, its Azure role assignments were not removed with it. They show as \"Identity not found\" on the scope: remove them in the portal."
      exit 0
      ;;
    1) APP_ID="$found" ;;
    *) die "More than one app registration is named \"$APP_NAME\". Remove the right one by hand (see the Prowler docs)." ;;
  esac
  say "  App registration $APP_ID"
  # Only an app that looks like one this script created: no permission, consent or credential
  # beyond the script's own. Anything else may serve another workload, so it is left alone.
  refuse() { die "The app registration \"$APP_NAME\" $1 this script did not add. It may serve another workload: remove what Prowler needs by hand (see the Prowler docs)."; }
  # "resourceAppId permissionId" lines for every application permission the script grants.
  allowed=""
  for api in "$GRAPH_APP_ID" "$EXCHANGE_APP_ID"; do
    api_sp=$(az ad sp list --filter "appId eq '$api'" --query "[0].id" -o tsv)
    [ -n "$api_sp" ] || continue
    roles=$(az ad sp show --id "$api_sp" --query "appRoles[?contains(allowedMemberTypes,'Application')].[value,id]" -o tsv)
    for name in "${M365_GRAPH_PERMISSIONS[@]}" "$EXCHANGE_PERMISSION"; do
      id=$(printf '%s\n' "$roles" | awk -v name="$name" '$1 == name { print $2 }')
      [ -z "$id" ] || allowed="$allowed$api $id
$api_sp $id
"
    done
  done
  declared=$(az ad app show --id "$APP_ID" --query "requiredResourceAccess[].[resourceAppId, join(',', resourceAccess[].join(':', [id, type]))]" -o tsv)
  while IFS=$'\t' read -r api entries <&3; do
    [ -n "$api" ] || continue
    for entry in $(printf '%s' "$entries" | tr ',' ' '); do
      if [ "${entry#*:}" != "Role" ] || ! has "$allowed" "$api ${entry%%:*}"; then
        refuse "has permissions"
      fi
    done
  done 3<<<"$declared"
  # Setup adds at most one credential, named $CREDENTIAL_NAME.
  credentials=$(az ad app show --id "$APP_ID" --query "[length([passwordCredentials, keyCredentials][] | [?displayName!='$CREDENTIAL_NAME']), length([passwordCredentials, keyCredentials][] | [?displayName=='$CREDENTIAL_NAME'])]" -o tsv | tr '\n\t' '  ')
  [ "$credentials" = "0 0 " ] || [ "$credentials" = "0 1 " ] || refuse "has credentials"
  # The shape setup creates: single tenant, no sign-in or API surface of its own.
  surface=$(az ad app show --id "$APP_ID" --query "[signInAudience, length(web.redirectUris || \`[]\`), length(spa.redirectUris || \`[]\`), length(publicClient.redirectUris || \`[]\`), length(identifierUris || \`[]\`), length(appRoles || \`[]\`), length(api.oauth2PermissionScopes || \`[]\`)]" -o tsv | tr '\n\t' '  ' | tr -s ' ')
  [ "$surface" = "AzureADMyOrg 0 0 0 0 0 0 " ] || refuse "has a sign-in audience, redirect URIs, an exposed API or app roles"
  federated=$(az ad app federated-credential list --id "$APP_ID" --query "length(@)" -o tsv)
  [ "$federated" -eq 0 ] || refuse "has $federated federated credential(s)"

  SP_ID=$(az ad sp list --filter "appId eq '$APP_ID'" --query "[0].id" -o tsv)
  if [ -n "$SP_ID" ]; then
    sp_credentials=$(az ad sp show --id "$SP_ID" --query "length([passwordCredentials, keyCredentials][])" -o tsv)
    [ "$sp_credentials" -eq 0 ] || refuse "has $sp_credentials service principal credential(s)"
    granted=$(graph_list "$GRAPH_URL/v1.0/servicePrincipals/$SP_ID/appRoleAssignments?\$top=999" "join(' ', [resourceId, appRoleId])") || exit 1
    while read -r grant <&3; do
      [ -z "$grant" ] || has "$allowed" "$grant" || refuse "holds consented permissions"
    done 3<<<"$granted"
    delegated=$(graph_list "$GRAPH_URL/v1.0/servicePrincipals/$SP_ID/oauth2PermissionGrants" "id") || exit 1
    delegated=$(printf '%s' "$delegated" | grep -c . || true)
    [ "$delegated" -eq 0 ] || refuse "holds $delegated delegated permission grant(s)"
    reader_id=$(az rest --method get --url "$GRAPH_URL/v1.0/roleManagement/directory/roleDefinitions?\$filter=displayName eq '$DIRECTORY_ROLE'" --query "value[?isBuiltIn].id | [0]" -o tsv)
    directory=$(graph_list "$GRAPH_URL/v1.0/roleManagement/directory/roleAssignments?\$filter=principalId eq '$SP_ID'" "roleDefinitionId") || exit 1
    directory=$(printf '%s\n' "$directory" | grep -v -x -F -e "$reader_id" -e "" | grep -c . || true)
    [ "$directory" -eq 0 ] || refuse "holds $directory directory role(s)"
    # Setup adds the service principal to no group or administrative unit; deleting it would
    # silently end any such membership. Directory roles are checked above.
    memberships=$(graph_list "$GRAPH_URL/v1.0/servicePrincipals/$SP_ID/memberOf" "\"@odata.type\"") || exit 1
    memberships=$(printf '%s\n' "$memberships" | grep -v -x -F -e "#microsoft.graph.directoryRole" -e "" | grep -c . || true)
    [ "$memberships" -eq 0 ] || refuse "is a member of $memberships group(s) or administrative unit(s)"
  fi
  # Setup assigns only the built-in Reader (matched by its fixed ID) and the custom role. Every
  # scope is checked before anything is removed, so a refusal leaves everything in place.
  removals=""
  if [ "$DO_AZURE" -eq 1 ] && [ -n "$SP_ID" ]; then
    for scope in "${SCOPES[@]}"; do
      assignments=$(az role assignment list --assignee-object-id "$SP_ID" --scope "$scope" --query "[].[id, roleDefinitionId, roleDefinitionName]" -o tsv)
      while IFS=$'\t' read -r assignment_id role_id role_name <&3; do
        [ -n "$assignment_id" ] || continue
        case "$role_id" in
          */"$READER_ROLE_ID") ;;
          *)
            [ "$role_name" = "$CUSTOM_ROLE" ] || refuse "holds the Azure role $role_name on $scope, which"
            # A role with this name that was later given more actions is not the one setup assigned.
            definition=$(az role definition list --name "${role_id##*/}" --scope "$scope" \
              --query "[0].[join(' ', permissions[].[actions, dataActions][][]), join(' ', permissions[].[notActions, notDataActions][][])]" -o tsv)
            custom_role_ok "$definition" || refuse "holds a $CUSTOM_ROLE on $scope with permissions"
            ;;
        esac
        removals="$removals$assignment_id	$role_name	$scope
"
      done 3<<<"$assignments"
    done
    # The list above leaves out assignments below each scope (a child subscription, resource
    # group or resource). Azure Resource Graph returns the service principal's assignments that
    # the signed-in account can read, wherever they are; any of them that is not removed above,
    # whatever its role, stops the uninstall. It lags behind: one it still returns
    # after a deletion (a retry after a partial uninstall) is skipped once Azure says it is gone.
    elsewhere=$(role_assignments_anywhere "$SP_ID") || exit 1
    while read -r assignment_id <&3; do
      # An assignment's ID is its scope followed by /providers/Microsoft.Authorization/roleAssignments/<ID>.
      scope=$(printf '%s' "$assignment_id" | sed 's|/providers/Microsoft.Authorization/roleAssignments/[^/]*$||I')
      [ -n "$scope" ] || scope="/"
      [ -z "$assignment_id" ] || has "$(printf '%s' "$removals" | cut -f1)" "$assignment_id" && continue
      if ! error=$(az rest --method get --url "$ARM_URL$assignment_id?api-version=2022-04-01" -o none 2>&1); then
        case "$error" in *RoleAssignmentNotFound*|*NotFound*) continue ;; esac
        die "Could not read the Azure role assignment $assignment_id: $error"
      fi
      # A run with --subscription may have left out another subscription setup used.
      reason="The app"
      if [ -z "$MANAGEMENT_GROUP" ]; then
        case "$(printf '%s' "$scope" | tr '[:upper:]' '[:lower:]')" in
          /subscriptions/*/*) ;;
          /subscriptions/*) reason="If setup used that subscription, pass it too with --subscription. Otherwise the app" ;;
        esac
      fi
      die "The app registration \"$APP_NAME\" holds an Azure role on $scope. $reason may serve another workload: remove what Prowler needs by hand (see the Prowler docs)."
    done 3<<<"$elsewhere"
  fi
  if [ "$DO_AZURE" -eq 1 ] && [ -z "$SP_ID" ]; then
    warn "The app has no service principal, so its Azure role assignments cannot be looked up. Any left from an earlier one show as \"Identity not found\" on the scope: remove them in the portal."
  elif [ "$DO_AZURE" -eq 1 ]; then
    say ""
    say "== Azure role assignments"
    NEEDS="Removing role assignments needs Owner or User Access Administrator on the scope."
    [ -n "$removals" ] || say "  [none]   on ${SCOPES[*]}"
    while IFS=$'\t' read -r assignment_id role_name scope <&3; do
      [ -n "$assignment_id" ] || continue
      say "  [remove] $role_name on $scope"
      run az role assignment delete --ids "$assignment_id"
    done 3<<<"$removals"
  else
    warn "Azure role assignments were not looked up: pass --azure with the --subscription or --management-group used at setup to remove them with the app. Once the app is deleted they can no longer be looked up and show as \"Identity not found\" on the scope: remove them in the portal."
  fi

  say ""
  say "== App registration"
  NEEDS="Deleting an app registration needs ownership of it or the Cloud Application Administrator role."
  say "  [delete] App registration $APP_ID, with its service principal, credentials, permissions and directory roles."
  run az ad app delete --id "$APP_ID"
  say "  It stays in \"Deleted applications\" in Microsoft Entra ID for 30 days, where it can be restored or deleted permanently."
  say "  The custom role $CUSTOM_ROLE is kept: other identities may use it. Remove it with 'az role definition delete --name $CUSTOM_ROLE --scope <scope>' when nothing does."

  say ""
  for warning in ${WARNINGS[@]+"${WARNINGS[@]}"}; do
    say "Warning: $warning"
  done
  if [ "$APPLY" -eq 0 ]; then
    say "Dry run: nothing was changed. --apply would run the $COMMANDS command(s) marked with \$ above."
  else
    say "Done: $COMMANDS command(s) were run."
  fi
  exit 0
fi

# ---------------------------------------------------------------- app registration
say ""
say "== App registration \"$APP_NAME\""
NEEDS="Creating an app registration needs the Application Developer role, or a tenant that lets users register applications."
found=$(az ad app list --filter "displayName eq '$APP_NAME'" --query "[].appId" -o tsv)
case "$(printf '%s' "$found" | grep -c . || true)" in
  0)
    [ -z "$EXPECTED_APP_ID" ] || die "No app registration is named \"$APP_NAME\", so none has the application ID $EXPECTED_APP_ID given with --app-id. Nothing was changed."
    say "  [create] App registration, single tenant, no redirect URI, no permissions yet."
    # A plain Graph POST always creates; "az ad app create" would update an app that took the name meanwhile.
    run az rest --method post --url "$GRAPH_URL/v1.0/applications" \
      --body "{\"displayName\":\"$APP_NAME\",\"signInAudience\":\"AzureADMyOrg\"}" --query appId -o tsv
    [ -z "$OUT" ] || APP_ID="$OUT"
    APP_IS_NEW=1
    ;;
  1)
    # An existing app: whoever owns it or holds one of its credentials gains what is granted below.
    APP_ID="$found"
    say "  [exists] App registration $APP_ID"
    [ -z "$EXPECTED_APP_ID" ] || has "$APP_ID" "$EXPECTED_APP_ID" ||
      die "The app registration \"$APP_NAME\" has the application ID $APP_ID, not $EXPECTED_APP_ID given with --app-id: it is a different app. Nothing was changed. Review it, or pick another --app-name."
    app=$(az ad app show --id "$APP_ID" --query "[signInAudience, length(passwordCredentials), length(keyCredentials)]" -o tsv)
    audience=$(printf '%s\n' "$app" | sed -n 1p)
    credentials=$(($(printf '%s\n' "$app" | sed -n 2p) + $(printf '%s\n' "$app" | sed -n 3p)))
    owners=$(az ad app owner list --id "$APP_ID" --query "length(@)" -o tsv)
    [ "$audience" = "AzureADMyOrg" ] || die "The app registration \"$APP_NAME\" accepts sign-ins from outside this tenant (signInAudience: $audience). Use a single-tenant app: pick another --app-name."
    warn "The app registration \"$APP_NAME\" already exists: $owners owner(s) and $credentials existing credential(s) will also gain this access."
    [ "$USE_EXISTING_APP" -eq 1 ] || die "Stopped before changing an app registration this run did not create. If it is the one an earlier run of this script created, or you reviewed it, run again with --use-existing-app --app-id $APP_ID. Otherwise pick a unique --app-name."
    ;;
  *) die "More than one app registration is named \"$APP_NAME\". Remove the duplicates or pick another --app-name." ;;
esac

if [ "$APP_ID" != "<appId>" ]; then
  found=$(az ad sp list --filter "appId eq '$APP_ID'" --query "[0].id" -o tsv)
  if [ -n "$found" ]; then
    SP_ID="$found"
    SP_IS_NEW=0
    say "  [exists] Service principal $SP_ID"
    EXISTING_GRANTS=$(az rest --method get --url "$GRAPH_URL/v1.0/servicePrincipals/$SP_ID/appRoleAssignments?\$top=999" --query "value[].[resourceId, appRoleId]" -o tsv | tr '\t' ' ')
  fi
fi
if [ "$SP_IS_NEW" -eq 1 ]; then
  say "  [create] Service principal (the app's identity in this tenant)."
  run az ad sp create --id "$APP_ID" --query id -o tsv
  [ -z "$OUT" ] || SP_ID="$OUT"
fi

# ---------------------------------------------------------------- application permissions
# grant_app_roles API_APP_ID API_LABEL PERMISSION_NAME...
# Lists each permission on the app registration and grants it (admin consent).
grant_app_roles() {
  local api="$1" label="$2" api_sp roles declared="" name id
  local to_declare=() to_grant=()
  shift 2

  api_sp=$(az ad sp list --filter "appId eq '$api'" --query "[0].id" -o tsv)
  if [ -z "$api_sp" ]; then
    warn "$label is not available in this tenant, so this was skipped: $*"
    return 0
  fi
  roles=$(az ad sp show --id "$api_sp" --query "appRoles[?contains(allowedMemberTypes,'Application')].[value,id]" -o tsv)
  # A new app may not be readable yet (Entra replication) and declares nothing anyway.
  if [ "$APP_ID" != "<appId>" ] && [ "$APP_IS_NEW" -eq 0 ]; then
    declared=$(az ad app show --id "$APP_ID" --query "requiredResourceAccess[?resourceAppId=='$api'].resourceAccess[].id" -o tsv)
  fi

  for name in "$@"; do
    id=$(printf '%s\n' "$roles" | awk -v name="$name" '$1 == name { print $2 }')
    if [ -z "$id" ]; then
      warn "$label has no application permission named $name in this cloud, so it was skipped."
      continue
    fi
    WANTED_GRANTS="$WANTED_GRANTS$api_sp $id
"
    has "$declared" "$id" || to_declare+=("$id=Role")
    if has "$EXISTING_GRANTS" "$api_sp $id"; then
      say "  [exists] $label: $name"
    else
      say "  [grant]  $label: $name ($id)"
      to_grant+=("$id")
    fi
  done

  if [ "${#to_declare[@]}" -gt 0 ]; then
    say "  List the permissions above on the app registration (\"API permissions\" page):"
    run az ad app permission add --id "$APP_ID" --api "$api" --api-permissions "${to_declare[@]}" --only-show-errors
  fi
  if [ "${#to_grant[@]}" -gt 0 ]; then
    say "  Grant them to the service principal (this is the admin consent):"
    for id in "${to_grant[@]}"; do
      run az rest --method post --url "$GRAPH_URL/v1.0/servicePrincipals/$SP_ID/appRoleAssignments" \
        --body "{\"principalId\":\"$SP_ID\",\"resourceId\":\"$api_sp\",\"appRoleId\":\"$id\"}" -o none
    done
  fi
}

say ""
say "== Microsoft Graph application permissions (read-only)"
NEEDS="Granting application permissions needs the Privileged Role Administrator or Global Administrator role in Microsoft Entra ID."
if [ "$DO_M365" -eq 1 ]; then
  # The Microsoft 365 list already contains the three Azure permissions.
  grant_app_roles "$GRAPH_APP_ID" "Microsoft Graph" "${M365_GRAPH_PERMISSIONS[@]}"
else
  grant_app_roles "$GRAPH_APP_ID" "Microsoft Graph" "${AZURE_GRAPH_PERMISSIONS[@]}"
fi

if [ "$DO_M365" -eq 1 ] && [ "$GRAPH_ONLY" -eq 0 ]; then
  say ""
  say "== Microsoft 365 checks that run through PowerShell"
  grant_app_roles "$EXCHANGE_APP_ID" "Office 365 Exchange Online" "$EXCHANGE_PERMISSION"

  NEEDS="Assigning a directory role needs the Privileged Role Administrator or Global Administrator role in Microsoft Entra ID."
  # Built-in role only, never a custom role that happens to have the same name.
  role_id=$(az rest --method get --url "$GRAPH_URL/v1.0/roleManagement/directory/roleDefinitions?\$filter=displayName eq '$DIRECTORY_ROLE'" --query "value[?isBuiltIn].id | [0]" -o tsv)
  [ -n "$role_id" ] || die "This tenant has no built-in directory role named \"$DIRECTORY_ROLE\"."
  assigned=0
  if [ "$SP_IS_NEW" -eq 0 ]; then
    assigned=$(az rest --method get --url "$GRAPH_URL/v1.0/roleManagement/directory/roleAssignments?\$filter=principalId eq '$SP_ID' and roleDefinitionId eq '$role_id'" --query "length(value)" -o tsv)
  fi
  if [ "$assigned" -gt 0 ]; then
    say "  [exists] Directory role: $DIRECTORY_ROLE"
  else
    say "  [assign] Directory role: $DIRECTORY_ROLE (privileged role: reads every setting in Microsoft Entra ID and Microsoft 365; cannot change anything)"
    run az rest --method post --url "$GRAPH_URL/v1.0/roleManagement/directory/roleAssignments" \
      --body "{\"principalId\":\"$SP_ID\",\"roleDefinitionId\":\"$role_id\",\"directoryScopeId\":\"/\"}" -o none
  fi
fi

# Anything the service principal already holds beyond what this run asks for.
extra=$(printf '%s\n' "$EXISTING_GRANTS" | grep -vixF -e "$WANTED_GRANTS" | grep . || true)
if [ -n "$extra" ]; then
  warn "The service principal already holds $(printf '%s\n' "$extra" | grep -c .) application permission(s) that this run did not ask for (resource ID, permission ID): $(printf '%s' "$extra" | tr '\n' ';'). Review them."
fi

# ---------------------------------------------------------------- Azure roles
# assign_role ROLE_NAME ROLE_NAME_OR_ID SCOPE
assign_role() {
  local assigned=0
  # A role or service principal created by this run cannot have assignments yet.
  if [ "$SP_IS_NEW" -eq 0 ] && { [ "$1" != "$CUSTOM_ROLE" ] || [ "$ROLE_IS_NEW" -eq 0 ]; }; then
    assigned=$(az role assignment list --assignee-object-id "$SP_ID" --role "$2" --scope "$3" --query "length(@)" -o tsv)
  fi
  if [ "$assigned" -gt 0 ]; then
    say "  [exists] $1 on $3"
  else
    say "  [assign] $1 on $3"
    run az role assignment create --role "$2" --assignee-object-id "$SP_ID" \
      --assignee-principal-type ServicePrincipal --scope "$3" -o none
  fi
}

if [ "$DO_AZURE" -eq 1 ]; then
  say ""
  say "== Azure roles"
  NEEDS="Assigning roles needs $AZURE_ROLES_NEEDED on the scope."

  custom_role_id=""
  if [ "$SKIP_CUSTOM_ROLE" -eq 0 ]; then
    missing=""
    for scope in "${SCOPES[@]}"; do
      # Line 1: the role's ID. Line 2: every action it grants. Line 3: every action it excludes.
      role=$(az role definition list --name "$CUSTOM_ROLE" --custom-role-only true --scope "$scope" \
        --query "[0].[name, join(' ', permissions[].[actions, dataActions][][]), join(' ', permissions[].[notActions, notDataActions][][])]" -o tsv)
      if [ -z "$role" ]; then
        missing="$missing $scope"
        continue
      fi
      custom_role_id=$(printf '%s\n' "$role" | sed -n 1p)
      # Never assign a role called ProwlerRole that grants something else.
      custom_role_ok "$(printf '%s\n' "$role" | sed 1d)" ||
        die "A custom role named $CUSTOM_ROLE exists on $scope but its permissions are not the ones in permissions/prowler-azure-custom-role.json. Review it before continuing."
      say "  [exists] Custom role $CUSTOM_ROLE, assignable on $scope"
    done
    if [ -n "$missing" ] && [ -n "$custom_role_id" ]; then
      die "The custom role $CUSTOM_ROLE exists but cannot be assigned on:$missing. Add those scopes to its assignable scopes (az role definition update) and run the script again."
    fi
    if [ -z "$custom_role_id" ]; then
      scopes_json=$(printf '"%s",' "${SCOPES[@]}")
      actions_json=$(printf '"%s",' "${CUSTOM_ROLE_ACTIONS[@]}")
      say "  [create] Custom role $CUSTOM_ROLE: reads Function App host keys and App Service app settings and connection strings (may contain secrets that allow changes to those apps)."
      NEEDS="Creating a custom role needs Owner or User Access Administrator on the scope."
      run az role definition create --query name -o tsv --role-definition \
        "{\"Name\":\"$CUSTOM_ROLE\",\"IsCustom\":true,\"Description\":\"$CUSTOM_ROLE_DESCRIPTION\",\"AssignableScopes\":[${scopes_json%,}],\"Actions\":[${actions_json%,}]}"
      custom_role_id="${OUT:-$CUSTOM_ROLE}"
      ROLE_IS_NEW=1
      NEEDS="Assigning roles needs $AZURE_ROLES_NEEDED on the scope."
    fi
  fi

  for scope in "${SCOPES[@]}"; do
    assign_role "$BUILTIN_ROLE" "$BUILTIN_ROLE" "$scope"
    # The Azure CLI resolves a bare role ID against the default subscription: qualify it for a
    # subscription scope, and pass the name for a management group, which it resolves at that scope.
    role_ref="$CUSTOM_ROLE"
    case "$scope" in
      /subscriptions/*)
        [ "$custom_role_id" = "$CUSTOM_ROLE" ] ||
          role_ref="$scope/providers/Microsoft.Authorization/roleDefinitions/$custom_role_id"
        ;;
    esac
    [ "$SKIP_CUSTOM_ROLE" -eq 1 ] || assign_role "$CUSTOM_ROLE" "$role_ref" "$scope"
  done
fi

# ---------------------------------------------------------------- credential
if [ -n "$CERTIFICATE" ] || [ "$CLIENT_SECRET" -eq 1 ]; then
  say ""
  say "== Credential"
  NEEDS="Adding a credential needs ownership of the app registration or the Cloud Application Administrator role."
  expires=""
  if [ "$APP_ID" != "<appId>" ] && [ "$APP_IS_NEW" -eq 0 ]; then
    expires=$(az ad app show --id "$APP_ID" --query "[passwordCredentials, keyCredentials][] | [?displayName=='$CREDENTIAL_NAME'].endDateTime | [0]" -o tsv)
  fi
  if [ -n "$expires" ]; then
    if [ "$expires" \< "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]; then
      say "  [exists] A credential named \"$CREDENTIAL_NAME\" that EXPIRED on $expires. Nothing was added."
    else
      say "  [exists] A credential named \"$CREDENTIAL_NAME\", valid until $expires. Nothing was added."
    fi
    say "           A client secret cannot be shown again. To replace the credential,"
    say "           delete it (az ad app credential delete) and run the script again."
  elif [ -n "$CERTIFICATE" ]; then
    say "  [add]    Public certificate $CERTIFICATE, valid until $CERTIFICATE_END_DATE (existing credentials are kept)."
    run az ad app credential reset --id "$APP_ID" --append --display-name "$CREDENTIAL_NAME" --cert "@$CERTIFICATE" --end-date "$CERTIFICATE_END_DATE" -o none
  else
    # BSD date (macOS) first, GNU date (Linux, Cloud Shell) second.
    end_date=$(date -u -v+"$SECRET_DAYS"d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "+$SECRET_DAYS days" +%Y-%m-%dT%H:%M:%SZ)
    say "  [add]    Client secret valid for $SECRET_DAYS days, until $end_date (existing credentials are kept)."
    run az ad app credential reset --id "$APP_ID" --append --display-name "$CREDENTIAL_NAME" --end-date "$end_date" --query password -o tsv
    if [ -n "$OUT" ]; then
      say ""
      say "  Client secret (shown only this once and stored nowhere; copy it now):"
      say "    $OUT"
      OUT=""
    fi
  fi
fi

# ---------------------------------------------------------------- summary
say ""
say "Values to enter in Prowler:"
say "  Tenant ID:  $TENANT_ID"
if [ "$APP_ID" = "<appId>" ]; then
  say "  Client ID:  (assigned when the app registration is created)"
else
  say "  Client ID:  $APP_ID"
fi
if [ -z "$CERTIFICATE" ] && [ "$CLIENT_SECRET" -eq 0 ]; then
  say "  Credential: not changed. If the app has none, run again with --certificate FILE or --client-secret."
fi

say ""
if [ "${#WARNINGS[@]}" -gt 0 ]; then
  say "Warnings (read them: something was skipped or needs a review):"
  for warning in "${WARNINGS[@]}"; do
    say "  - $warning"
  done
  outcome=" ${#WARNINGS[@]} warning(s) are listed above."
else
  outcome=""
fi
if [ "$APPLY" -eq 0 ] && [ "$COMMANDS" -eq 0 ]; then
  say "Dry run: everything already exists. --apply would change nothing.$outcome"
elif [ "$APPLY" -eq 0 ]; then
  say "Dry run: nothing was changed. --apply would run the $COMMANDS command(s) marked with \$ above.$outcome"
elif [ "$COMMANDS" -eq 0 ]; then
  say "Nothing to do: everything already exists. No changes were made.$outcome"
elif [ -n "$outcome" ]; then
  say "Finished, but not everything was set up: $COMMANDS command(s) were run.$outcome"
else
  say "Done: $COMMANDS command(s) were run."
fi
