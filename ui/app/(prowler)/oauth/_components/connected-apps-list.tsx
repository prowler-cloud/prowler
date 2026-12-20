"use client";

import { AlertTriangle, Trash2Icon } from "lucide-react";
import { useState } from "react";

import { revokeOAuthConnection } from "@/app/(prowler)/oauth/_actions";
import { OAuthConnection } from "@/app/(prowler)/oauth/_types";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/shadcn";
import { Alert, AlertDescription } from "@/components/shadcn/alert";
import { ModalButtons } from "@/components/shadcn/custom/custom-modal-buttons";
import { DateWithTime } from "@/components/shadcn/entities";
import { Modal } from "@/components/shadcn/modal";

export const ConnectedAppsList = ({
  connections,
}: {
  connections: OAuthConnection[] | null;
}) => {
  const [revoking, setRevoking] = useState<OAuthConnection | null>(null);
  const [error, setError] = useState<string>();
  const [isLoading, setIsLoading] = useState(false);

  const revoke = async () => {
    if (!revoking) return;
    setIsLoading(true);
    try {
      const result = await revokeOAuthConnection(revoking.id);
      setError(result.error);
      if (!result.error) setRevoking(null);
    } catch {
      setError("Could not revoke the connection.");
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <Card variant="inner" padding="none" className="gap-4 p-4 md:p-5">
      <CardHeader>
        <CardTitle>Connected apps</CardTitle>
        <CardDescription>
          Apps you signed in to with your Prowler account.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {connections === null && (
          <Alert variant="error">
            <AlertTriangle />
            <AlertDescription>
              Could not load connected apps. Reload the page to try again.
            </AlertDescription>
          </Alert>
        )}
        {connections?.length === 0 && (
          <span className="text-text-neutral-tertiary text-sm">
            No apps connected.
          </span>
        )}
        {connections?.map((connection) => (
          <div
            key={connection.id}
            className="border-border-neutral-secondary flex items-center justify-between gap-4 rounded-lg border p-3"
          >
            <div className="flex min-w-0 flex-col gap-1">
              <span className="truncate text-sm font-medium">
                {connection.client_name}
              </span>
              <span className="text-text-neutral-tertiary flex flex-wrap items-center gap-2 text-xs">
                {connection.tenant_name}
                <span className="flex items-center gap-1">
                  Connected
                  <DateWithTime
                    inline
                    showTime={false}
                    dateTime={connection.inserted_at}
                  />
                </span>
              </span>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setError(undefined);
                setRevoking(connection);
              }}
            >
              Revoke
            </Button>
          </div>
        ))}
      </CardContent>
      <Modal
        open={revoking !== null}
        onOpenChange={(open) => !open && !isLoading && setRevoking(null)}
        title="Revoke connection"
        description={`${revoking?.client_name ?? "The app"} loses access to ${revoking?.tenant_name ?? "this organization"} within 5 minutes. To use it again, connect it again from the app.`}
      >
        {error && (
          <Alert variant="error">
            <AlertTriangle />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        <ModalButtons
          onCancel={() => !isLoading && setRevoking(null)}
          onSubmit={revoke}
          isLoading={isLoading}
          submitText="Revoke"
          submitColor="danger"
          submitIcon={<Trash2Icon size={24} />}
        />
      </Modal>
    </Card>
  );
};
