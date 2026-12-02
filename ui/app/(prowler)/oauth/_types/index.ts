export interface OAuthTenant {
  id: string;
  name: string;
}

export interface OAuthAuthorizationRequest {
  client_name: string;
  client_id: string;
  redirect_host: string;
  tenants: OAuthTenant[];
}

export interface OAuthConnection {
  id: string;
  client_name: string;
  client_id: string;
  tenant_name: string;
  inserted_at: string;
  last_used_at: string | null;
}

export interface ActionResult {
  error?: string;
  redirectTo?: string;
}
