"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import {
  ActionResult,
  OAuthAuthorizationRequest,
  OAuthConnection,
} from "@/app/(prowler)/oauth/_types";
import { apiBaseUrl, getAuthHeaders } from "@/lib";

const REQUEST_TYPE = "oauth-authorization-requests";
const EXPIRED =
  "This sign-in request expired. Start again from the app you are connecting.";

const requestIdSchema = z.string().min(1).max(100);

const requestUrl = (requestId: string, action = "") =>
  `${apiBaseUrl}/${REQUEST_TYPE}/${encodeURIComponent(requestId)}${action}`;

// null means the request expired; other failures throw to the route's error boundary
export const getAuthorizationRequest = async (
  requestId: string,
): Promise<OAuthAuthorizationRequest | null> => {
  if (!requestIdSchema.safeParse(requestId).success) return null;
  const response = await fetch(requestUrl(requestId), {
    headers: await getAuthHeaders(),
    cache: "no-store",
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(`Could not load the sign-in request (${response.status})`);
  }
  const { data } = (await response.json()) as {
    data: { attributes: OAuthAuthorizationRequest };
  };
  return data.attributes;
};

const decisionSchema = z.object({
  requestId: requestIdSchema,
  approve: z.boolean(),
  tenantId: z.uuid().optional(),
});

export const decideAuthorization = async (
  input: z.infer<typeof decisionSchema>,
): Promise<ActionResult> => {
  const parsed = decisionSchema.safeParse(input);
  if (!parsed.success || (parsed.data.approve && !parsed.data.tenantId)) {
    return { error: "Pick an organization to connect." };
  }
  const { requestId, approve, tenantId } = parsed.data;

  try {
    const response = await fetch(
      requestUrl(requestId, approve ? "/approve" : "/deny"),
      {
        method: "POST",
        headers: await getAuthHeaders({ contentType: true }),
        body: approve
          ? JSON.stringify({
              data: { type: REQUEST_TYPE, attributes: { tenant_id: tenantId } },
            })
          : undefined,
      },
    );
    if (response.status === 404) return { error: EXPIRED };
    if (!response.ok) return { error: "Something went wrong. Try again." };
    const { data } = (await response.json()) as {
      data: { attributes: { redirect_to: string } };
    };
    return { redirectTo: data.attributes.redirect_to };
  } catch (error) {
    console.error("Error deciding the app authorization:", error);
    return { error: "Something went wrong. Try again." };
  }
};

// null means the list could not be loaded, so the card never shows a false "none"
export const getOAuthConnections = async (): Promise<
  OAuthConnection[] | null
> => {
  try {
    const response = await fetch(
      `${apiBaseUrl}/oauth-connections?page[size]=100`,
      { headers: await getAuthHeaders(), cache: "no-store" },
    );
    if (!response.ok) return null;
    const { data } = (await response.json()) as {
      data: { id: string; attributes: Omit<OAuthConnection, "id"> }[];
    };
    return data.map(({ id, attributes }) => ({ id, ...attributes }));
  } catch (error) {
    console.error("Error fetching connected apps:", error);
    return null;
  }
};

export const revokeOAuthConnection = async (
  connectionId: string,
): Promise<ActionResult> => {
  if (!z.uuid().safeParse(connectionId).success) {
    return { error: "Unknown connection." };
  }
  try {
    const response = await fetch(
      `${apiBaseUrl}/oauth-connections/${encodeURIComponent(connectionId)}`,
      { method: "DELETE", headers: await getAuthHeaders() },
    );
    if (!response.ok) return { error: "Could not revoke the connection." };
    revalidatePath("/profile");
    return {};
  } catch (error) {
    console.error("Error revoking the connected app:", error);
    return { error: "Could not revoke the connection." };
  }
};
