import { KeyRound } from "lucide-react";
import { notFound } from "next/navigation";

import { getAuthorizationRequest } from "@/app/(prowler)/oauth/_actions";
import { ConsentForm } from "@/app/(prowler)/oauth/_components";
import {
  Card,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/shadcn";
import { ContentLayout } from "@/components/shadcn/content-layout";
import { isCloud } from "@/lib/shared/env";
import { SearchParamsProps } from "@/types";

export default async function OAuthConsentPage({
  searchParams,
}: {
  searchParams: Promise<SearchParamsProps>;
}) {
  if (!isCloud()) notFound();

  const { request } = await searchParams;
  const requestId = typeof request === "string" ? request : "";
  const consentRequest = requestId
    ? await getAuthorizationRequest(requestId)
    : null;

  return (
    <ContentLayout title="Connect an app" icon={<KeyRound />}>
      {consentRequest ? (
        <ConsentForm requestId={requestId} consentRequest={consentRequest} />
      ) : (
        <Card variant="base" className="mx-auto w-full max-w-xl">
          <CardHeader>
            <CardTitle>This connection request expired</CardTitle>
            <CardDescription>
              Start again from the app you are connecting to Prowler.
            </CardDescription>
          </CardHeader>
        </Card>
      )}
    </ContentLayout>
  );
}
