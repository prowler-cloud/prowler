"use client";

import { Home } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";

import { LighthouseIcon } from "@/components/icons/Icons";
import { NavigationButton } from "@/components/shadcn/navigation-button";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";
import { PremiumTag } from "@/components/shared/premium-badge";
import { PREMIUM_BADGE_TOOLTIP } from "@/lib/cloud-upgrade";
import {
  isLighthouseChatRoute,
  LIGHTHOUSE_ROUTE,
} from "@/lib/lighthouse-routes";
import { cn } from "@/lib/utils";
import { useCloudUpgradeStore } from "@/store";
import {
  CLOUD_UPGRADE_FEATURE,
  CLOUD_UPGRADE_SURFACE,
} from "@/types/cloud-upgrade";

import {
  useAppSidebarMode,
  useHydratedAppSidebarMode,
} from "./app-sidebar-mode-store";
import {
  APP_SIDEBAR_MODE,
  type AppSidebarMode,
  type AppSidebarSelectionHandler,
} from "./types";

interface AppSidebarModeToggleProps {
  chatEnabled: boolean;
  onSelect?: AppSidebarSelectionHandler;
}

const MODES = [
  {
    value: APP_SIDEBAR_MODE.BROWSE,
    label: "Home",
    icon: Home,
  },
  {
    value: APP_SIDEBAR_MODE.CHAT,
    label: "Chat",
    icon: LighthouseIcon,
  },
] as const;

export function AppSidebarModeToggle({
  chatEnabled,
  onSelect,
}: AppSidebarModeToggleProps) {
  const router = useRouter();
  const pathname = usePathname();
  const mode = useHydratedAppSidebarMode();
  const setMode = useAppSidebarMode((state) => state.setMode);
  const openCloudUpgrade = useCloudUpgradeStore(
    (state) => state.openCloudUpgrade,
  );

  const selectMode = (nextMode: AppSidebarMode) => {
    const isChatUpsell = nextMode === APP_SIDEBAR_MODE.CHAT && !chatEnabled;

    if (isChatUpsell) {
      openCloudUpgrade(
        CLOUD_UPGRADE_FEATURE.LIGHTHOUSE_AI,
        onSelect?.() ?? undefined,
        CLOUD_UPGRADE_SURFACE.SIDEBAR,
      );
      return;
    }

    setMode(nextMode);
    onSelect?.();

    if (
      nextMode === APP_SIDEBAR_MODE.CHAT &&
      !isLighthouseChatRoute(pathname)
    ) {
      router.push(LIGHTHOUSE_ROUTE.CHAT);
    }
  };

  return (
    <div
      role="group"
      aria-label="Sidebar view"
      className={cn(
        "border-border-sidebar-toggle bg-bg-sidebar-toggle grid gap-1 rounded-xl border p-1",
        // The Premium tag needs more than half of the row.
        chatEnabled ? "grid-cols-2" : "grid-cols-[1fr_auto]",
      )}
    >
      {MODES.map((item) => {
        const Icon = item.icon;
        const isActive = item.value === mode;
        const isCloudUpsell =
          item.value === APP_SIDEBAR_MODE.CHAT && !chatEnabled;
        const button = (
          <NavigationButton
            key={item.value}
            variant="toggle"
            active={isActive}
            aria-label={item.label}
            aria-pressed={isActive}
            onClick={() => selectMode(item.value)}
          >
            <Icon aria-hidden="true" className="size-4 shrink-0" />
            <span>{item.label}</span>
            {isCloudUpsell && <PremiumTag compact />}
          </NavigationButton>
        );

        if (!isCloudUpsell) return button;

        return (
          <Tooltip key={item.value} delayDuration={100}>
            <TooltipTrigger asChild>{button}</TooltipTrigger>
            <TooltipContent side="right">
              Managed Lighthouse AI. {PREMIUM_BADGE_TOOLTIP}
            </TooltipContent>
          </Tooltip>
        );
      })}
    </div>
  );
}
