import React from "react";

import {
  getAllProviderGroups,
  getProviderGroups,
} from "@/actions/manage-groups/manage-groups";
import { AddRoleForm } from "@/components/roles/workflow/forms/add-role-form";
import { ProviderGroup } from "@/types";

export default async function AddRolePage() {
  // Offer at least the first groups when the full list cannot be loaded
  const groupsResponse =
    (await getAllProviderGroups()) ??
    (await getProviderGroups({ pageSize: 100 }));

  const groupsData =
    groupsResponse?.data?.map((group: ProviderGroup) => ({
      id: group.id,
      name: group.attributes.name,
    })) || [];

  return <AddRoleForm groups={groupsData} />;
}
