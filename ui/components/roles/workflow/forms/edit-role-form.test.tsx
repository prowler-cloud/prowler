import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { updateRole } from "@/actions/roles/roles";

import { EditRoleForm } from "./edit-role-form";

const routerMocks = vi.hoisted(() => ({
  push: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => routerMocks,
}));

vi.mock("@/actions/roles/roles", () => ({
  updateRole: vi.fn(),
}));

vi.mock("@/lib", () => ({
  cn: (...classes: Array<string | false | null | undefined>) =>
    classes.filter(Boolean).join(" "),
  getErrorMessage: (error: unknown) => String(error),
  permissionFormFields: [
    {
      field: "manage_users",
      label: "Invite and Manage Users",
      description:
        "Allows inviting new users and managing existing user details",
    },
    {
      field: "manage_account",
      label: "Manage Account",
      description: "Provides access to account settings and RBAC configuration",
    },
    {
      field: "unlimited_visibility",
      label: "Unlimited Visibility",
      description:
        "Provides complete visibility across all the providers and its related resources",
    },
    {
      field: "manage_providers",
      label: "Manage Providers",
      description:
        "Allows configuration and management of provider connections",
    },
    {
      field: "manage_integrations",
      label: "Manage Integrations",
      description:
        "Allows configuration and management of third-party integrations",
    },
    {
      field: "manage_scans",
      label: "Manage Scans",
      description: "Allows launching and configuring scans security scans",
    },
    {
      field: "manage_alerts",
      label: "Manage Alerts",
      description: "Allows creating and managing custom alerts",
    },
    {
      field: "manage_lighthouse_ai_configuration",
      label: "Manage Lighthouse AI",
      description:
        "Allows configuring Lighthouse AI, including its provider credentials, default model and business context",
    },
    {
      field: "manage_registry",
      label: "Manage Registry",
      description: "Allows managing tenant Registry credentials and artifacts",
    },
    {
      field: "manage_prowler_realtime",
      label: "Manage Realtime",
      description:
        "Allows setting up Prowler Realtime Detection and Remediation, including its policies, alerts and fixes",
    },
    {
      field: "manage_billing",
      label: "Manage Billing",
      description: "Provides access to billing settings and invoices",
    },
  ],
}));

vi.mock("@/components/shadcn/select/enhanced-multi-select", () => ({
  EnhancedMultiSelect: ({
    onValueChange,
  }: {
    onValueChange: (values: string[]) => void;
  }) => (
    <button
      type="button"
      data-testid="group-select"
      onClick={() => onValueChange([])}
    >
      Clear groups
    </button>
  ),
}));

vi.mock("@/components/ui", () => ({
  useToast: () => ({ toast: vi.fn() }),
}));

beforeAll(() => {
  class ResizeObserverMock {
    observe() {}
    unobserve() {}
    disconnect() {}
  }

  globalThis.ResizeObserver = ResizeObserverMock;
  window.ResizeObserver = ResizeObserverMock;
});

const roleData = ({
  manageProviders = false,
  manageRegistry = false,
  manageRealtime = false,
  unlimitedVisibility = false,
  groupIds = [],
}: {
  manageProviders?: boolean;
  manageRegistry?: boolean;
  manageRealtime?: boolean;
  unlimitedVisibility?: boolean;
  groupIds?: string[];
} = {}) => ({
  data: {
    attributes: {
      name: "Existing role",
      manage_users: false,
      manage_account: false,
      manage_providers: manageProviders,
      manage_integrations: false,
      manage_registry: manageRegistry,
      manage_prowler_realtime: manageRealtime,
      manage_scans: false,
      unlimited_visibility: unlimitedVisibility,
      groups: [],
    },
    relationships: {
      provider_groups: {
        data: groupIds.map((id) => ({ id, type: "provider-groups" })),
      },
    },
  },
});

const renderEditRoleForm = (options?: Parameters<typeof roleData>[0]) =>
  render(
    <EditRoleForm roleId="role-1" roleData={roleData(options)} groups={[]} />,
  );

const submittedFormData = () => {
  const formData = vi.mocked(updateRole).mock.calls.at(-1)?.[0];
  if (!formData) throw new Error("updateRole was not called");
  return formData;
};

describe("EditRoleForm", () => {
  afterEach(() => {
    routerMocks.push.mockClear();
    vi.mocked(updateRole).mockClear();
    vi.unstubAllEnvs();
  });

  it("retains manage_prowler_realtime when updating a role in Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const user = userEvent.setup();
    renderEditRoleForm({ manageRealtime: true });

    // When
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().get("manage_prowler_realtime")).toBe("true");
  });

  it("revokes manage_prowler_realtime when unchecked in Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const user = userEvent.setup();
    renderEditRoleForm({ manageRealtime: true });

    // When
    await user.click(screen.getByRole("checkbox", { name: "Manage Realtime" }));
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().get("manage_prowler_realtime")).toBe("false");
  });

  it("retains manage_registry when updating a role in Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const user = userEvent.setup();
    renderEditRoleForm({ manageRegistry: true });

    // When
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().get("manage_registry")).toBe("true");
  });

  it("submits manage_lighthouse_ai_configuration when granted in Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(
      screen.getByRole("checkbox", { name: "Manage Lighthouse AI" }),
    );
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().get("manage_lighthouse_ai_configuration")).toBe(
      "true",
    );
    expect(vi.mocked(updateRole).mock.calls.at(-1)?.[1]).toBe("role-1");
  });

  it("submits manage_lighthouse_ai_configuration as false when not granted in Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().get("manage_lighthouse_ai_configuration")).toBe(
      "false",
    );
  });

  it("omits manage_lighthouse_ai_configuration from the submission outside Prowler Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().has("manage_lighthouse_ai_configuration")).toBe(
      false,
    );
    expect(submittedFormData().has("manage_registry")).toBe(false);
  });

  it("submits an empty group list when every group is deselected", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm({ groupIds: ["group-1"] });

    // When
    await user.click(screen.getByRole("button", { name: "Clear groups" }));
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().getAll("groups[]")).toEqual([""]);
  });

  it("does not submit the groups when they did not change", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm({ groupIds: ["group-1"] });

    // When
    await user.click(screen.getByRole("button", { name: "Update Role" }));

    // Then
    expect(submittedFormData().has("groups[]")).toBe(false);
  });

  it("shows the subtle Unlimited Visibility description inside Visibility", () => {
    // Given / When
    renderEditRoleForm();

    // Then
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(
      screen.getByText(
        "Checking the box below grants visibility into every provider: resources, findings, scans, and compliance results, regardless of the provider groups selected.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/required to use the Jira integration/i),
    ).toHaveProperty("tagName", "STRONG");
    expect(
      screen.getByRole("link", { name: /learn more about provider groups/i }),
    ).toHaveAttribute(
      "href",
      "https://docs.prowler.com/user-guide/tutorials/prowler-app-rbac#provider-groups",
    );
    expect(
      screen.queryByText(
        /manage providers enables unlimited visibility in this form because provider administration needs organization-wide provider-group context/i,
      ),
    ).not.toBeInTheDocument();

    const visibilityHeading = screen.getByText("Visibility");
    const unlimitedVisibilityCheckbox = screen.getByRole("checkbox", {
      name: "Enable Unlimited Visibility for this role",
    });

    expect(
      visibilityHeading.compareDocumentPosition(unlimitedVisibilityCheckbox) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("keeps the Visibility section and hides only groups when Unlimited Visibility is enabled", async () => {
    // Given
    const user = userEvent.setup();
    render(
      <EditRoleForm
        roleId="role-1"
        roleData={roleData()}
        groups={[{ id: "group-1", name: "Production" }]}
      />,
    );

    // When
    await user.click(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    );

    // Then
    expect(screen.getByText("Visibility")).toBeInTheDocument();
    expect(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    ).toBeChecked();
    expect(
      screen.getByText(/checking the box below grants visibility/i),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("group-select")).not.toBeInTheDocument();
    expect(
      screen.queryByText(/select the groups this role will have access to/i),
    ).not.toBeInTheDocument();
  });

  it("does not force Unlimited Visibility when Manage Providers is selected", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    );

    // Then
    expect(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    ).not.toBeChecked();
    expect(
      screen.queryByText(
        /Manage Providers is selected, so Unlimited Visibility stays enabled in this form/i,
      ),
    ).not.toBeInTheDocument();
  });

  it("does not force Unlimited Visibility when granting all admin permissions", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(
      screen.getByRole("checkbox", { name: "Grant all admin permissions" }),
    );

    // Then
    expect(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    ).not.toBeChecked();
  });

  it("keeps Unlimited Visibility user-controlled when Manage Providers is selected", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    );
    await user.click(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    );
    await user.click(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    );

    // Then
    expect(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    ).not.toBeChecked();
    expect(screen.getByTestId("group-select")).toBeInTheDocument();
  });

  it("keeps explicitly enabled Unlimited Visibility when all admin permissions are toggled off", async () => {
    // Given
    const user = userEvent.setup();
    renderEditRoleForm();

    // When
    await user.click(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    );
    await user.click(
      screen.getByRole("checkbox", { name: "Grant all admin permissions" }),
    );
    await user.click(
      screen.getByRole("checkbox", { name: "Grant all admin permissions" }),
    );

    // Then
    expect(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    ).not.toBeChecked();
    expect(
      screen.getByRole("checkbox", {
        name: "Enable Unlimited Visibility for this role",
      }),
    ).toBeChecked();
  });

  it("does not show extra Manage Providers guidance", () => {
    // Given / When
    renderEditRoleForm({ manageProviders: true, unlimitedVisibility: true });

    // Then
    expect(
      screen.queryByText(
        /Manage Providers is selected, so Unlimited Visibility stays enabled in this form/i,
      ),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/remove this automatic visibility grant/i),
    ).not.toBeInTheDocument();
  });

  it("keeps existing inconsistent Manage Providers and Unlimited Visibility values on initial render", () => {
    // Given / When
    renderEditRoleForm({ manageProviders: true, unlimitedVisibility: false });

    // Then
    expect(
      screen.getByRole("checkbox", { name: "Manage Providers" }),
    ).toBeChecked();
    const unlimitedVisibilityCheckbox = screen.getByRole("checkbox", {
      name: "Enable Unlimited Visibility for this role",
    });
    expect(unlimitedVisibilityCheckbox).not.toBeChecked();
    expect(unlimitedVisibilityCheckbox).toBeEnabled();
  });
});
