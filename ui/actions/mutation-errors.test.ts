import { beforeEach, describe, expect, it, vi } from "vitest";

const { fetchMock } = vi.hoisted(() => ({ fetchMock: vi.fn() }));

vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({ redirect: vi.fn() }));
vi.mock("@sentry/nextjs", () => ({
  captureException: vi.fn(),
  captureMessage: vi.fn(),
}));
vi.mock("@/auth.config", () => ({ auth: vi.fn() }));
vi.mock("@/lib", () => ({
  apiBaseUrl: "https://api.example.com/api/v1",
  getAuthHeaders: vi.fn().mockResolvedValue({}),
  getErrorMessage: (error: unknown) =>
    error instanceof Error ? error.message : String(error),
}));

import { revokeInvite, updateInvite } from "./invitations/invitation";
import {
  createProviderGroup,
  updateProviderGroup,
} from "./manage-groups/manage-groups";
import { deleteCredentials, deleteProvider } from "./providers/providers";
import { addRole, deleteRole, updateRole } from "./roles/roles";
import { deleteUser, updateUser, updateUserRole } from "./users/users";

const ID = "22222222-2222-4222-8222-222222222222";

const formDataOf = (values: Record<string, string>) => {
  const formData = new FormData();
  Object.entries(values).forEach(([key, value]) => formData.set(key, value));
  return formData;
};

const MUTATIONS: [string, () => Promise<{ error?: string } | undefined>][] = [
  ["addRole", () => addRole(formDataOf({ name: "Auditor" }))],
  ["updateRole", () => updateRole(formDataOf({ name: "Auditor" }), ID)],
  ["deleteRole", () => deleteRole(ID)],
  ["updateInvite", () => updateInvite(formDataOf({ invitationId: ID }))],
  ["revokeInvite", () => revokeInvite(formDataOf({ invitationId: ID }))],
  ["deleteProvider", () => deleteProvider(formDataOf({ providerId: ID }))],
  ["deleteCredentials", () => deleteCredentials(ID)],
  ["updateUser", () => updateUser(formDataOf({ userId: ID, name: "Jane" }))],
  [
    "updateUserRole",
    () => updateUserRole(formDataOf({ userId: ID, roleId: ID })),
  ],
  ["deleteUser", () => deleteUser(formDataOf({ userId: ID }))],
  [
    "createProviderGroup",
    () => createProviderGroup(formDataOf({ name: "Production" })),
  ],
  [
    "updateProviderGroup",
    () => updateProviderGroup(ID, formDataOf({ name: "Production" })),
  ],
];

describe("failed mutations", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  it.each(MUTATIONS)(
    "%s returns the reason given by the API",
    async (_, run) => {
      // Given
      fetchMock.mockResolvedValue(
        new Response(
          JSON.stringify({ errors: [{ detail: "The API said no." }] }),
          { status: 400 },
        ),
      );

      // When
      const result = await run();

      // Then
      expect(fetchMock).toHaveBeenCalledOnce();
      expect(result?.error).toBe("The API said no.");
    },
  );

  it.each(MUTATIONS)(
    "%s returns an error on a server failure",
    async (_, run) => {
      // Given
      fetchMock.mockResolvedValue(
        new Response("<html></html>", {
          status: 502,
          headers: { "content-type": "text/html" },
        }),
      );

      // When
      const result = await run();

      // Then
      expect(result?.error).toEqual(expect.any(String));
    },
  );

  it.each(MUTATIONS)(
    "%s returns an error when the API is down",
    async (_, run) => {
      // Given
      fetchMock.mockRejectedValue(new Error("fetch failed"));

      // When
      const result = await run();

      // Then
      expect(result?.error).toBe("fetch failed");
    },
  );
});
