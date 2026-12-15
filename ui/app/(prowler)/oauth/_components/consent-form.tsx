"use client";

import { AlertTriangle } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";

import { decideAuthorization } from "@/app/(prowler)/oauth/_actions";
import { isLoopbackHost } from "@/app/(prowler)/oauth/_lib/loopback";
import { OAuthAuthorizationRequest } from "@/app/(prowler)/oauth/_types";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Field,
  FieldLabel,
  LabeledField,
} from "@/components/shadcn";
import { Alert, AlertDescription } from "@/components/shadcn/alert";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/shadcn/select/select";

// A CIMD client names itself; the host of its client_id shows who published it
const hostOf = (url: string) => (URL.canParse(url) ? new URL(url).host : url);

interface ConsentFormProps {
  requestId: string;
  consentRequest: OAuthAuthorizationRequest;
}

export const ConsentForm = ({
  requestId,
  consentRequest,
}: ConsentFormProps) => {
  const { client_name, client_id, redirect_host, tenants } = consentRequest;
  const [tenantId, setTenantId] = useState(tenants[0]?.id ?? "");
  const [error, setError] = useState<string>();
  const [isPending, startTransition] = useTransition();
  const router = useRouter();

  const decide = (approve: boolean) =>
    startTransition(async () => {
      const result = await decideAuthorization({
        requestId,
        approve,
        tenantId: approve ? tenantId : undefined,
      });
      if (result.redirectTo) {
        // Back to the app, which finishes the sign-in
        window.location.assign(result.redirectTo);
        return;
      }
      setError(result.error);
      // An expired request re-renders as the expired card, without the buttons
      router.refresh();
    });

  return (
    <Card variant="base" className="mx-auto w-full max-w-xl">
      <CardHeader>
        <CardTitle>Connect {client_name} to Prowler</CardTitle>
        <CardDescription>
          {client_name}, published by{" "}
          <span className="font-medium">{hostOf(client_id)}</span>, will act as
          you in Prowler. After you allow it, you go back to{" "}
          <span className="font-medium">{redirect_host}</span>.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {isLoopbackHost(redirect_host) && (
          <Alert variant="warning">
            <AlertTriangle />
            <AlertDescription>
              {redirect_host} is an address on your own computer, so Prowler
              cannot verify which app receives this sign-in. Allow it only if
              you started this sign-in yourself.
            </AlertDescription>
          </Alert>
        )}
        {tenants.length > 1 ? (
          <Field>
            <FieldLabel htmlFor="mcp-consent-organization">
              Organization
            </FieldLabel>
            <Select value={tenantId} onValueChange={setTenantId}>
              <SelectTrigger
                id="mcp-consent-organization"
                aria-label="Organization"
              >
                <SelectValue placeholder="Pick an organization" />
              </SelectTrigger>
              <SelectContent>
                {tenants.map((tenant) => (
                  <SelectItem key={tenant.id} value={tenant.id}>
                    {tenant.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
        ) : (
          <LabeledField label="Organization">{tenants[0]?.name}</LabeledField>
        )}

        <LabeledField label="It can">
          Act as you, only in this organization: read findings, resources, scans
          and compliance, and make changes such as mute rules, scans and
          providers. Your role still applies.
        </LabeledField>

        {error && (
          <Alert variant="error">
            <AlertTriangle />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
      </CardContent>
      <CardFooter className="justify-end gap-3">
        <Button
          variant="outline"
          disabled={isPending}
          onClick={() => decide(false)}
        >
          Deny
        </Button>
        <Button disabled={isPending || !tenantId} onClick={() => decide(true)}>
          Allow
        </Button>
      </CardFooter>
    </Card>
  );
};
