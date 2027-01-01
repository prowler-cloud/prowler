import {
  Separator,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn";
import { DateWithTime, EntityInfo } from "@/components/shadcn/entities";
import { ProviderType } from "@/types";

interface ComplianceScanInfoProps {
  scan: {
    providerInfo: {
      provider: ProviderType;
      alias?: string;
      uid?: string;
    };
    attributes: {
      name?: string;
      completed_at: string | null;
    };
  };
}

export const ComplianceScanInfo = ({ scan }: ComplianceScanInfoProps) => {
  return (
    <div className="flex w-full min-w-0 flex-col gap-2 sm:flex-row sm:items-center">
      <div className="flex min-w-0 items-center overflow-hidden sm:basis-1/2">
        <EntityInfo
          cloudProvider={scan.providerInfo.provider}
          entityAlias={scan.providerInfo.alias}
          entityId={scan.providerInfo.uid}
          showCopyAction={false}
        />
      </div>
      <Separator
        orientation="vertical"
        className="hidden h-8 shrink-0 sm:block"
      />
      <div className="flex min-w-0 flex-col items-start overflow-hidden sm:basis-1/2">
        <Tooltip>
          <TooltipTrigger asChild>
            <p className="text-text-neutral-tertiary truncate text-xs">
              {scan.attributes.name || "- -"}
            </p>
          </TooltipTrigger>
          <TooltipContent side="top">
            {scan.attributes.name || "- -"}
          </TooltipContent>
        </Tooltip>
        <DateWithTime inline dateTime={scan.attributes.completed_at} />
      </div>
    </div>
  );
};
