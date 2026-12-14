import { Control } from "react-hook-form";

import { WizardInputField } from "@/components/providers/workflow/forms/fields";
import { ProviderCredentialFields } from "@/lib/provider-credentials/provider-credential-fields";
import { GCPDefaultCredentials } from "@/types";

export const GCPDefaultCredentialsForm = ({
  control,
}: {
  control: Control<GCPDefaultCredentials>;
}) => {
  return (
    <>
      <div className="flex flex-col">
        <div className="text-md text-text-neutral-primary leading-9 font-bold">
          Connect via Credentials
        </div>
        <div className="text-text-neutral-tertiary text-sm">
          Please provide the information for your GCP credentials.
        </div>
      </div>
      <WizardInputField
        control={control}
        name="client_id"
        type="text"
        label="Client ID"
        labelPlacement="inside"
        placeholder="Enter the Client ID"
        variant="bordered"
        isRequired
      />
      <WizardInputField
        control={control}
        name="client_secret"
        type="password"
        label="Client Secret"
        labelPlacement="inside"
        placeholder="Enter the Client Secret"
        variant="bordered"
        isRequired
      />
      <WizardInputField
        control={control}
        name="refresh_token"
        type="password"
        label="Refresh Token"
        labelPlacement="inside"
        placeholder="Enter the Refresh Token"
        variant="bordered"
        isRequired
      />
      <WizardInputField
        control={control}
        name={ProviderCredentialFields.IMPERSONATE_SERVICE_ACCOUNT}
        type="email"
        label="Service Account to Impersonate (optional)"
        labelPlacement="inside"
        placeholder="prowler@my-project.iam.gserviceaccount.com"
        variant="bordered"
        isRequired={false}
      />
      <div className="text-text-neutral-tertiary text-xs">
        Leave empty to scan with these credentials directly. To impersonate a
        service account, these credentials need the Service Account Token
        Creator role on it.
      </div>
    </>
  );
};
