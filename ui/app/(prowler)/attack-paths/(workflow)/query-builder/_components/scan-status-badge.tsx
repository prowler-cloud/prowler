"use client";

import { Loader2 } from "lucide-react";
import type { ComponentProps } from "react";

import { Badge } from "@/components/shadcn/badge/badge";
import { cn } from "@/lib/utils";
import type { ScanState } from "@/types/attack-paths";
import { SCAN_STATES } from "@/types/attack-paths";

interface BadgeConfig {
  label: string;
  variant?: ComponentProps<typeof Badge>["variant"];
  className?: string;
}

const BADGE_CONFIG: Record<ScanState, BadgeConfig> = {
  [SCAN_STATES.SCHEDULED]: {
    className: "bg-bg-neutral-tertiary text-text-neutral-primary",
    label: "Scheduled",
  },
  [SCAN_STATES.AVAILABLE]: {
    className: "bg-bg-neutral-tertiary text-text-neutral-primary",
    label: "Queued",
  },
  [SCAN_STATES.EXECUTING]: {
    variant: "info",
    label: "In Progress",
  },
  [SCAN_STATES.COMPLETED]: {
    variant: "success",
    label: "Completed",
  },
  [SCAN_STATES.FAILED]: {
    variant: "error",
    label: "Failed",
  },
};

interface ScanStatusBadgeProps {
  status: ScanState;
  progress?: number;
}

export const ScanStatusBadge = ({
  status,
  progress = 0,
}: ScanStatusBadgeProps) => {
  const config = BADGE_CONFIG[status];

  const label =
    status === SCAN_STATES.EXECUTING
      ? `${config.label} (${progress}%)`
      : config.label;

  return (
    <Badge variant={config.variant} className={cn(config.className, "gap-2")}>
      {status === SCAN_STATES.EXECUTING && (
        <Loader2 size={14} className="animate-spin" />
      )}
      <span>{label}</span>
    </Badge>
  );
};
