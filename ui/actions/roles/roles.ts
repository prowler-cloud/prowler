"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";

import { apiBaseUrl, getAuthHeaders } from "@/lib";
import { handleApiError, handleApiResponse } from "@/lib/server-actions-helper";
import { isCloud } from "@/lib/shared/env";
import type { Role } from "@/types/components";

export const getRoles = async ({
  page = 1,
  query = "",
  sort = "",
  filters = {},
  pageSize = 10,
}) => {
  const headers = await getAuthHeaders({ contentType: false });

  if (isNaN(Number(page)) || page < 1) redirect("/roles");

  const url = new URL(`${apiBaseUrl}/roles`);

  if (page) url.searchParams.append("page[number]", page.toString());
  if (pageSize) url.searchParams.append("page[size]", pageSize.toString());
  if (query) url.searchParams.append("filter[search]", query);
  if (sort) url.searchParams.append("sort", sort);

  // Handle multiple filters
  Object.entries(filters).forEach(([key, value]) => {
    if (key !== "filter[search]") {
      url.searchParams.append(key, String(value));
    }
  });

  try {
    const response = await fetch(url.toString(), {
      headers,
    });

    return handleApiResponse(response);
  } catch (error) {
    console.error("Error fetching roles:", error);
    return undefined;
  }
};

/**
 * Fetches every role by iterating through all the pages.
 * Used to populate the role selectors without the pagination cap that
 * `getRoles` applies for the roles table.
 * If a later page fails, returns the roles already loaded so the selectors
 * stay usable. A failure on the first page behaves as in `getRoles`.
 */
export const getAllRoles = async (): Promise<{ data: Role[] } | undefined> => {
  const pageSize = 100; // Largest page the API allows
  const allRoles: Role[] = [];
  let totalPages = 1;

  for (let page = 1; page <= totalPages; page++) {
    try {
      const response = await getRoles({ page, pageSize });

      if (!response?.data) {
        if (page === 1) return undefined;
        console.error(`Error fetching all roles: page ${page} has no data`);
        break;
      }

      allRoles.push(...response.data);
      totalPages = response.meta?.pagination?.pages ?? 1;
    } catch (error) {
      if (page === 1) throw error;
      console.error(`Error fetching all roles: page ${page} failed`, error);
      break;
    }
  }

  return { data: allRoles };
};

export const getRoleInfoById = async (roleId: string) => {
  const headers = await getAuthHeaders({ contentType: false });
  const url = new URL(`${apiBaseUrl}/roles/${roleId}`);

  try {
    const response = await fetch(url.toString(), {
      method: "GET",
      headers,
    });

    return handleApiResponse(response);
  } catch (error) {
    handleApiError(error);
  }
};

export const getRolesByIds = async (roleIds: string[]) => {
  if (!roleIds || roleIds.length === 0) {
    return { data: [] };
  }

  const headers = await getAuthHeaders({ contentType: false });
  const url = new URL(`${apiBaseUrl}/roles`);

  // Add filter for role IDs
  url.searchParams.append("filter[id__in]", roleIds.join(","));
  // Request all results on a single page with reasonable size
  url.searchParams.append("page[size]", "100");

  try {
    const response = await fetch(url.toString(), {
      method: "GET",
      headers,
    });

    return handleApiResponse(response);
  } catch (error) {
    console.error("Error fetching roles by IDs:", error);
    return { data: [] };
  }
};

export const addRole = async (formData: FormData) => {
  const headers = await getAuthHeaders({ contentType: true });

  const name = formData.get("name") as string;
  const groups = formData.getAll("groups[]") as string[];

  const payload: any = {
    data: {
      type: "roles",
      attributes: {
        name,
        manage_users: formData.get("manage_users") === "true",
        manage_providers: formData.get("manage_providers") === "true",
        manage_scans: formData.get("manage_scans") === "true",
        manage_account: formData.get("manage_account") === "true",
        manage_integrations: formData.get("manage_integrations") === "true",
        unlimited_visibility: formData.get("unlimited_visibility") === "true",
      },
      relationships: {},
    },
  };

  // Conditionally include Prowler Cloud permissions.
  if (isCloud()) {
    payload.data.attributes.manage_billing =
      formData.get("manage_billing") === "true";
    payload.data.attributes.manage_alerts =
      formData.get("manage_alerts") === "true";
    payload.data.attributes.manage_lighthouse_ai_configuration =
      formData.get("manage_lighthouse_ai_configuration") === "true";
    payload.data.attributes.manage_registry =
      formData.get("manage_registry") === "true";
    payload.data.attributes.manage_prowler_realtime =
      formData.get("manage_prowler_realtime") === "true";
  }

  // Add provider groups relationships only if there are items
  if (groups.length > 0) {
    payload.data.relationships.provider_groups = {
      data: groups.map((groupId: string) => ({
        type: "provider-groups",
        id: groupId,
      })),
    };
  }

  const body = JSON.stringify(payload);

  try {
    const url = new URL(`${apiBaseUrl}/roles`);
    const response = await fetch(url.toString(), {
      method: "POST",
      headers,
      body,
    });

    return handleApiResponse(response, "/roles", false);
  } catch (error) {
    handleApiError(error);
  }
};

export const updateRole = async (formData: FormData, roleId: string) => {
  const headers = await getAuthHeaders({ contentType: true });

  const name = formData.get("name") as string;
  const groups = formData.getAll("groups[]") as string[];

  const payload: any = {
    data: {
      type: "roles",
      id: roleId,
      attributes: {
        ...(name && { name }), // Include name only if provided
        manage_users: formData.get("manage_users") === "true",
        manage_providers: formData.get("manage_providers") === "true",
        manage_account: formData.get("manage_account") === "true",
        manage_scans: formData.get("manage_scans") === "true",
        manage_integrations: formData.get("manage_integrations") === "true",
        unlimited_visibility: formData.get("unlimited_visibility") === "true",
      },
      relationships: {},
    },
  };

  // Conditionally include Prowler Cloud permissions.
  if (isCloud()) {
    payload.data.attributes.manage_billing =
      formData.get("manage_billing") === "true";
    payload.data.attributes.manage_alerts =
      formData.get("manage_alerts") === "true";
    payload.data.attributes.manage_lighthouse_ai_configuration =
      formData.get("manage_lighthouse_ai_configuration") === "true";
    payload.data.attributes.manage_registry =
      formData.get("manage_registry") === "true";
    payload.data.attributes.manage_prowler_realtime =
      formData.get("manage_prowler_realtime") === "true";
  }

  // Add provider groups relationships only if there are items
  if (groups.length > 0) {
    payload.data.relationships.provider_groups = {
      data: groups.map((groupId: string) => ({
        type: "provider-groups",
        id: groupId,
      })),
    };
  }

  const body = JSON.stringify(payload);

  try {
    const url = new URL(`${apiBaseUrl}/roles/${roleId}`);
    const response = await fetch(url.toString(), {
      method: "PATCH",
      headers,
      body,
    });

    return handleApiResponse(response, "/roles", false);
  } catch (error) {
    handleApiError(error);
  }
};

export const deleteRole = async (roleId: string) => {
  const headers = await getAuthHeaders({ contentType: false });

  const url = new URL(`${apiBaseUrl}/roles/${roleId}`);
  try {
    const response = await fetch(url.toString(), {
      method: "DELETE",
      headers,
    });

    if (!response.ok) {
      try {
        const errorData = await response.json();
        throw new Error(errorData?.message || "Failed to delete the role");
      } catch {
        throw new Error("Failed to delete the role");
      }
    }

    let data = null;
    if (response.status !== 204) {
      data = await response.json();
    }

    revalidatePath("/roles");
    return data || { success: true };
  } catch (error) {
    handleApiError(error);
  }
};
