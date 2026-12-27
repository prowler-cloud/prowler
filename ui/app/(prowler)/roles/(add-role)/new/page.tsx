import React from "react";

import { getAllProviderGroups } from "@/actions/manage-groups/manage-groups";
import { AddRoleForm } from "@/components/roles/workflow/forms/add-role-form";
import { ProviderGroup } from "@/types";

export default async function AddRolePage() {
  const groupsResponse = await getAllProviderGroups();

  const groupsData =
    groupsResponse?.data?.map((group: ProviderGroup) => ({
      id: group.id,
      name: group.attributes.name,
    })) || [];

  return <AddRoleForm groups={groupsData} />;
}
