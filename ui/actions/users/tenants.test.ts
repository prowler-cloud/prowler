import { beforeEach, describe, expect, it, vi } from "vitest";

const { fetchMock, updateSessionTokensMock } = vi.hoisted(() => ({
  fetchMock: vi.fn(),
  updateSessionTokensMock: vi.fn(),
}));

vi.mock("next/cache", () => ({
  revalidatePath: vi.fn(),
}));

vi.mock("@/auth.config", () => ({
  signOut: vi.fn(),
  updateSessionTokens: updateSessionTokensMock,
}));

vi.mock("@/lib/helper", () => ({
  apiBaseUrl: "https://api.example.com/api/v1",
  getAuthHeaders: vi.fn().mockResolvedValue({
    Authorization: "Bearer current-access-token",
  }),
}));

vi.mock("@/lib/server-actions-helper", () => ({
  handleApiError: (error: unknown) => ({
    error: error instanceof Error ? error.message : "Unknown error",
  }),
  handleApiResponse: vi.fn(),
}));

import { switchTenant, switchThenDeleteTenant } from "./tenants";

const CURRENT_TENANT_ID = "019b1234-5678-7abc-9def-0123456789ab";
const TARGET_TENANT_ID = "019b1234-5678-7abc-9def-0123456789ac";

const switchResponse = () =>
  new Response(
    JSON.stringify({
      data: {
        attributes: {
          access: "switched-access-token",
          refresh: "switched-refresh-token",
        },
      },
    }),
    { status: 200 },
  );

const formDataWith = (values: Record<string, string>) => {
  const formData = new FormData();
  for (const [key, value] of Object.entries(values)) {
    formData.set(key, value);
  }
  return formData;
};

describe("tenants actions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal("fetch", fetchMock);
    updateSessionTokensMock.mockResolvedValue({
      expires: "2026-12-31T23:59:59.999Z",
    });
  });

  describe("switchTenant", () => {
    it("should store the new tokens in the session and return none to the caller", async () => {
      // Given
      fetchMock.mockResolvedValue(switchResponse());

      // When
      const result = await switchTenant(
        null,
        formDataWith({ tenantId: TARGET_TENANT_ID }),
      );

      // Then
      expect(updateSessionTokensMock).toHaveBeenCalledWith({
        accessToken: "switched-access-token",
        refreshToken: "switched-refresh-token",
      });
      expect(result).toEqual({ success: true });
    });

    it("should return an error when the session rejects the new tokens", async () => {
      // Given
      fetchMock.mockResolvedValue(switchResponse());
      updateSessionTokensMock.mockResolvedValue({ error: "TenantSwitchError" });

      // When
      const result = await switchTenant(
        null,
        formDataWith({ tenantId: TARGET_TENANT_ID }),
      );

      // Then
      expect(result).toEqual({
        error: "Unable to switch organization. Please try again.",
      });
    });
  });

  describe("switchThenDeleteTenant", () => {
    it("should move the session before deleting the old tenant", async () => {
      // Given
      fetchMock
        .mockResolvedValueOnce(switchResponse())
        .mockResolvedValueOnce(new Response(null, { status: 204 }));

      // When
      const result = await switchThenDeleteTenant(
        null,
        formDataWith({
          tenantId: CURRENT_TENANT_ID,
          targetTenantId: TARGET_TENANT_ID,
        }),
      );

      // Then
      expect(updateSessionTokensMock).toHaveBeenCalledWith({
        accessToken: "switched-access-token",
        refreshToken: "switched-refresh-token",
      });
      expect(updateSessionTokensMock.mock.invocationCallOrder[0]).toBeLessThan(
        fetchMock.mock.invocationCallOrder[1],
      );
      expect(fetchMock).toHaveBeenLastCalledWith(
        `https://api.example.com/api/v1/tenants/${CURRENT_TENANT_ID}`,
        expect.objectContaining({
          method: "DELETE",
          headers: expect.objectContaining({
            Authorization: "Bearer switched-access-token",
          }),
        }),
      );
      expect(result).toEqual({ success: true });
    });

    it("should report a switched session without tokens when the delete fails", async () => {
      // Given
      fetchMock
        .mockResolvedValueOnce(switchResponse())
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify({ errors: [{ detail: "Tenant has active scans" }] }),
            { status: 409 },
          ),
        );

      // When
      const result = await switchThenDeleteTenant(
        null,
        formDataWith({
          tenantId: CURRENT_TENANT_ID,
          targetTenantId: TARGET_TENANT_ID,
        }),
      );

      // Then
      expect(result).toEqual({
        error: "Tenant has active scans",
        switched: true,
      });
    });

    it("should not delete the tenant when the session rejects the new tokens", async () => {
      // Given
      fetchMock.mockResolvedValueOnce(switchResponse());
      updateSessionTokensMock.mockResolvedValue({ error: "TenantSwitchError" });

      // When
      const result = await switchThenDeleteTenant(
        null,
        formDataWith({
          tenantId: CURRENT_TENANT_ID,
          targetTenantId: TARGET_TENANT_ID,
        }),
      );

      // Then
      expect(fetchMock).toHaveBeenCalledOnce();
      expect(result).toEqual({
        error: "Unable to switch organization. Please try again.",
      });
    });
  });
});
