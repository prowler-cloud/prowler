import { describe, expect, it, vi } from "vitest";

// The real helpers load through @/lib, which pulls in the NextAuth config
vi.mock("@/auth.config", () => ({ auth: vi.fn() }));

import { buildGCPSecret } from "./build-credentials";
import { ProviderCredentialFields } from "./provider-credential-fields";

const gcpFormData = (values: Record<string, string>) => {
  const formData = new FormData();
  Object.entries(values).forEach(([key, value]) => formData.set(key, value));
  return formData;
};

const GCP_STATIC_VALUES = {
  [ProviderCredentialFields.CLIENT_ID]: "client-id",
  [ProviderCredentialFields.CLIENT_SECRET]: "client-secret",
  [ProviderCredentialFields.REFRESH_TOKEN]: "refresh-token",
};

describe("buildGCPSecret", () => {
  it("sends the service account to impersonate with static credentials", () => {
    const secret = buildGCPSecret(
      gcpFormData({
        ...GCP_STATIC_VALUES,
        [ProviderCredentialFields.IMPERSONATE_SERVICE_ACCOUNT]:
          "prowler@my-project.iam.gserviceaccount.com",
      }),
      false,
    );

    expect(secret).toEqual({
      ...GCP_STATIC_VALUES,
      impersonate_service_account: "prowler@my-project.iam.gserviceaccount.com",
    });
  });

  it("trims spaces around the service account", () => {
    const secret = buildGCPSecret(
      gcpFormData({
        ...GCP_STATIC_VALUES,
        [ProviderCredentialFields.IMPERSONATE_SERVICE_ACCOUNT]:
          "  prowler@my-project.iam.gserviceaccount.com ",
      }),
      false,
    );

    expect(secret).toEqual({
      ...GCP_STATIC_VALUES,
      impersonate_service_account: "prowler@my-project.iam.gserviceaccount.com",
    });
  });

  it("leaves the service account out when it is empty", () => {
    const secret = buildGCPSecret(
      gcpFormData({
        ...GCP_STATIC_VALUES,
        [ProviderCredentialFields.IMPERSONATE_SERVICE_ACCOUNT]: "",
      }),
      false,
    );

    expect(secret).toEqual(GCP_STATIC_VALUES);
  });
});
