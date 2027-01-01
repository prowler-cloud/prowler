"use client";

import { useControllableState } from "@radix-ui/react-use-controllable-state";
import { BrainIcon, ChevronDownIcon, DotIcon } from "lucide-react";
import type { ComponentProps, ComponentType, ReactNode } from "react";
import { createContext, useContext } from "react";

import { Badge } from "@/components/shadcn/badge/badge";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/shadcn/collapsible";
import { cn } from "@/lib/utils";

type ChainOfThoughtContextValue = {
  isOpen: boolean;
  setIsOpen: (open: boolean) => void;
};

const ChainOfThoughtContext = createContext<ChainOfThoughtContextValue | null>(
  null,
);

const useChainOfThought = () => {
  const context = useContext(ChainOfThoughtContext);
  if (!context) {
    throw new Error(
      "ChainOfThought components must be used within ChainOfThought",
    );
  }
  return context;
};

export type ChainOfThoughtProps = ComponentProps<"div"> & {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
};

export function ChainOfThought({
  className,
  open,
  defaultOpen = false,
  onOpenChange,
  children,
  ...props
}: ChainOfThoughtProps) {
  const [isOpen, setIsOpen] = useControllableState({
    prop: open,
    defaultProp: defaultOpen,
    onChange: onOpenChange,
  });

  const chainOfThoughtContext = { isOpen, setIsOpen };

  // One Collapsible root wraps both header and content so CollapsibleTrigger and
  // CollapsibleContent share Radix's ARIA/id wiring; the context only carries
  // `isOpen` for presentational bits like the header chevron.
  return (
    <ChainOfThoughtContext.Provider value={chainOfThoughtContext}>
      <Collapsible
        open={isOpen}
        onOpenChange={setIsOpen}
        className={cn("not-prose w-full space-y-4", className)}
        {...props}
      >
        {children}
      </Collapsible>
    </ChainOfThoughtContext.Provider>
  );
}

export type ChainOfThoughtHeaderProps = ComponentProps<
  typeof CollapsibleTrigger
>;

export function ChainOfThoughtHeader({
  className,
  children,
  ...props
}: ChainOfThoughtHeaderProps) {
  const { isOpen } = useChainOfThought();

  return (
    <CollapsibleTrigger
      className={cn(
        "text-text-neutral-tertiary hover:text-foreground flex w-full items-center gap-2 text-sm transition-colors",
        className,
      )}
      {...props}
    >
      <BrainIcon className="size-4" />
      <span className="flex-1 text-left">{children ?? "Chain of Thought"}</span>
      <ChevronDownIcon
        className={cn(
          "size-4 transition-transform",
          isOpen ? "rotate-180" : "rotate-0",
        )}
      />
    </CollapsibleTrigger>
  );
}

export const CHAIN_OF_THOUGHT_STATUS = {
  COMPLETE: "complete",
  ACTIVE: "active",
  PENDING: "pending",
} as const;

export type ChainOfThoughtStatus =
  (typeof CHAIN_OF_THOUGHT_STATUS)[keyof typeof CHAIN_OF_THOUGHT_STATUS];

export type ChainOfThoughtStepProps = ComponentProps<"div"> & {
  // Any className-driven icon fits (lucide icons, the shadcn Spinner, …).
  icon?: ComponentType<{ className?: string }>;
  label: ReactNode;
  description?: ReactNode;
  status?: ChainOfThoughtStatus;
};

export function ChainOfThoughtStep({
  className,
  icon: Icon = DotIcon,
  label,
  description,
  status = CHAIN_OF_THOUGHT_STATUS.COMPLETE,
  children,
  ...props
}: ChainOfThoughtStepProps) {
  const statusStyles = {
    complete: "text-text-neutral-tertiary",
    active: "text-foreground",
    pending: "text-text-neutral-tertiary/50",
  };

  return (
    <div
      className={cn(
        "flex gap-2 text-sm",
        statusStyles[status],
        "fade-in-0 slide-in-from-top-2 animate-in",
        className,
      )}
      {...props}
    >
      <div className="relative mt-0.5">
        <Icon className="size-4" />
        <div className="bg-border absolute top-7 bottom-0 left-1/2 -mx-px w-px" />
      </div>
      <div className="flex-1 space-y-2 overflow-hidden">
        <div>{label}</div>
        {description && (
          <div className="text-text-neutral-tertiary text-xs">
            {description}
          </div>
        )}
        {children}
      </div>
    </div>
  );
}

export type ChainOfThoughtSearchResultsProps = ComponentProps<"div">;

export function ChainOfThoughtSearchResults({
  className,
  ...props
}: ChainOfThoughtSearchResultsProps) {
  return (
    <div
      className={cn("flex flex-wrap items-center gap-2", className)}
      {...props}
    />
  );
}

export type ChainOfThoughtSearchResultProps = ComponentProps<typeof Badge>;

export function ChainOfThoughtSearchResult({
  className,
  children,
  ...props
}: ChainOfThoughtSearchResultProps) {
  return (
    <Badge
      className={cn("gap-1 px-2 py-0.5 text-xs font-normal", className)}
      variant="secondary"
      {...props}
    >
      {children}
    </Badge>
  );
}

export type ChainOfThoughtContentProps = ComponentProps<
  typeof CollapsibleContent
>;

export function ChainOfThoughtContent({
  className,
  children,
  ...props
}: ChainOfThoughtContentProps) {
  return (
    <CollapsibleContent
      className={cn(
        "mt-2 space-y-3",
        "data-[state=closed]:fade-out-0 data-[state=closed]:slide-out-to-top-2 data-[state=open]:slide-in-from-top-2 text-popover-foreground data-[state=closed]:animate-out data-[state=open]:animate-in outline-none",
        className,
      )}
      {...props}
    >
      {children}
    </CollapsibleContent>
  );
}

export type ChainOfThoughtImageProps = ComponentProps<"div"> & {
  caption?: string;
};

export function ChainOfThoughtImage({
  className,
  children,
  caption,
  ...props
}: ChainOfThoughtImageProps) {
  return (
    <div className={cn("mt-2 space-y-2", className)} {...props}>
      <div className="bg-bg-neutral-tertiary relative flex max-h-[22rem] items-center justify-center overflow-hidden rounded-lg p-3">
        {children}
      </div>
      {caption && (
        <p className="text-text-neutral-tertiary text-xs">{caption}</p>
      )}
    </div>
  );
}
