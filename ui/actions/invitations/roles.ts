"use server";

import { getAllRoles } from "@/actions/roles";
import type { InvitationRoleOption } from "@/types/invitations";

// Roles an invitation can grant; empty when the read fails so a caller can
// fall back (skip, disable) rather than block.
export const getInvitationRoles = async (): Promise<InvitationRoleOption[]> => {
  const rolesData = await getAllRoles();
  const roles: unknown = rolesData?.data;
  if (!Array.isArray(roles)) return [];
  return roles.flatMap((role) =>
    typeof role?.id === "string" && typeof role?.attributes?.name === "string"
      ? [{ id: role.id, name: role.attributes.name }]
      : [],
  );
};
