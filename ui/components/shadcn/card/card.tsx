import { cva, type VariantProps } from "class-variance-authority";

import { cn } from "@/lib/utils";

export const CardVariant = {
  default: "default",
  fail: "fail",
  pass: "pass",
  warning: "warning",
  info: "info",
} as const;

export type CardVariant = (typeof CardVariant)[keyof typeof CardVariant];

const cardVariants = cva("flex flex-col gap-6 rounded-xl border", {
  variants: {
    variant: {
      default: "",
      base: "border-border-neutral-secondary bg-bg-neutral-secondary px-[18px] pt-3 pb-4",
      inner:
        "rounded-[12px] backdrop-blur-[46px] border-border-neutral-tertiary bg-bg-neutral-tertiary",
      danger: "border-border-error bg-bg-fail-secondary gap-1 rounded-[12px]",
      success: "border-bg-pass bg-bg-pass-secondary gap-1 rounded-[12px]",
      warning: "border-bg-warning bg-bg-warning-secondary gap-1 rounded-[12px]",
      // Blue-green animated gradient ring (Lighthouse accent); border-0 —
      // the ring pseudo draws the edge in place of the real border.
      lighthouse: "gradient-border-lighthouse bg-bg-neutral-primary border-0",
    },
    padding: {
      default: "",
      sm: "px-3 py-2",
      md: "px-4 py-3",
      lg: "px-5 py-4",
      xl: "p-8",
      none: "p-0",
    },
    interactive: {
      true: "cursor-pointer transition-shadow hover:shadow-md",
      false: "",
    },
  },
  compoundVariants: [
    {
      variant: "inner",
      padding: "default",
      className: "px-4 py-3", // md padding by default for inner
    },
    {
      variant: "danger",
      padding: "default",
      className: "px-4 py-3", // md padding by default for danger
    },
    {
      variant: "success",
      padding: "default",
      className: "px-4 py-3", // md padding by default for success
    },
    {
      variant: "warning",
      padding: "default",
      className: "px-4 py-3", // md padding by default for warning
    },
  ],
  defaultVariants: {
    variant: "default",
    padding: "default",
    interactive: false,
  },
});

interface CardProps
  extends React.ComponentProps<"div">,
    VariantProps<typeof cardVariants> {}

function Card({
  className,
  variant,
  padding,
  interactive,
  ...props
}: CardProps) {
  return (
    <div
      data-slot="card"
      className={cn(cardVariants({ variant, padding, interactive }), className)}
      {...props}
    />
  );
}

function CardHeader({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-header"
      className={cn(
        "@container/card-header grid auto-rows-min grid-rows-[auto_auto] items-start has-data-[slot=card-action]:grid-cols-[1fr_auto] [.border-b]:pb-6",
        className,
      )}
      {...props}
    />
  );
}

function CardTitle({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-title"
      className={cn("mt-2 text-[18px] leading-none", className)}
      {...props}
    />
  );
}

function CardDescription({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-description"
      className={cn("text-text-neutral-tertiary text-sm", className)}
      {...props}
    />
  );
}

function CardAction({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-action"
      className={cn(
        "col-start-2 row-span-2 row-start-1 self-start justify-self-end",
        className,
      )}
      {...props}
    />
  );
}

function CardContent({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div data-slot="card-content" className={cn("", className)} {...props} />
  );
}

function CardFooter({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-footer"
      className={cn("flex items-center px-6 [.border-t]:pt-6", className)}
      {...props}
    />
  );
}

export {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  cardVariants,
};
export type { CardProps };
