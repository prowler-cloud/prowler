"use client";

import {
  ChevronFirst,
  ChevronLast,
  ChevronLeft,
  ChevronRight,
  Lock,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/shadcn/select/select";
import { getPaginationInfo } from "@/lib";
import { cn } from "@/lib/utils";
import { MetaDataProps } from "@/types";

/**
 * Preview lock: the table only shows `visibleRowCount` rows, so every control
 * reports pages by that count and hands the click to `onLockedInteraction`
 * (an upgrade prompt) instead of paging.
 */
export interface DataTablePaginationLock {
  visibleRowCount: number;
  onLockedInteraction: () => void;
}

interface DataTablePaginationProps {
  metadata?: MetaDataProps;
  disableScroll?: boolean;
  /** Prefix for URL params to avoid conflicts (e.g., "findings" -> "findingsPage") */
  paramPrefix?: string;
  lock?: DataTablePaginationLock;

  /*
   * Controlled mode: Use these props to manage pagination via React state
   * instead of URL params. Useful for tables in drawers/modals to avoid
   * triggering page re-renders when paginating.
   */
  controlledPage?: number;
  controlledPageSize?: number;
  onPageChange?: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
}

const NAV_BUTTON_STYLES = {
  base: "flex items-center justify-center rounded-full p-3 transition-colors",
  enabled:
    "text-text-neutral-secondary hover:bg-bg-neutral-tertiary hover:text-text-neutral-primary",
  disabled: "text-text-neutral-tertiary cursor-not-allowed pointer-events-none",
} as const;

const PAGE_SIZE_TRIGGER_CLASS_NAME =
  "bg-bg-neutral-tertiary border-border-neutral-tertiary !h-auto !w-auto !min-w-0 !gap-1 !rounded-full !px-[19px] !py-[9px] !text-xs !font-medium backdrop-blur-[46px]";

const LOCKED_NAV_CONTROLS = [
  { label: "Go to first page", Icon: ChevronFirst },
  { label: "Go to previous page", Icon: ChevronLeft },
  { label: "Go to next page", Icon: ChevronRight },
  { label: "Go to last page", Icon: ChevronLast },
] as const;

export function DataTablePagination({
  metadata,
  disableScroll = false,
  paramPrefix = "",
  lock,
  controlledPage,
  controlledPageSize,
  onPageChange,
  onPageSizeChange,
}: DataTablePaginationProps) {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const router = useRouter();

  // Determine if we're in controlled mode
  const isControlled = controlledPage !== undefined && onPageChange;

  // Determine param names based on prefix
  const pageParam = paramPrefix ? `${paramPrefix}Page` : "page";
  const pageSizeParam = paramPrefix ? `${paramPrefix}PageSize` : "pageSize";

  // Derived, not stored, so it survives back/forward and filter resets
  const selectedPageSize = isControlled
    ? String(controlledPageSize ?? 10)
    : (searchParams.get(pageSizeParam) ?? "10");

  if (!metadata) return null;

  const {
    currentPage: metaCurrentPage,
    totalPages: metaTotalPages,
    totalEntries,
    itemsPerPageOptions,
  } = getPaginationInfo(metadata);
  // A locked table shows fewer rows than it fetched: count pages by what the
  // user actually sees so "Page 1 of N" stays honest.
  const totalPages = lock
    ? Math.ceil(totalEntries / lock.visibleRowCount)
    : metaTotalPages;

  // Gated separately: a large page size collapses the table to one page, and the
  // selector is the only way back to a smaller one.
  const smallestPageSize = itemsPerPageOptions.length
    ? Math.min(...itemsPerPageOptions)
    : 10;
  const showPageSizeSelector = totalEntries > smallestPageSize;
  const showPageNavigation = totalPages > 1;

  // No wrapper when empty: it would add a stray gap to DataTable's flex column
  if (!showPageSizeSelector && !showPageNavigation) return null;

  // For controlled mode, use controlled values; for prefixed, read from URL; otherwise use metadata
  const currentPage = lock
    ? 1
    : isControlled
      ? controlledPage
      : paramPrefix
        ? parseInt(searchParams.get(pageParam) || "1", 10)
        : metaCurrentPage;

  const createPageUrl = (pageNumber: number | string) => {
    const params = new URLSearchParams(searchParams);

    // Preserve all important parameters
    const scanId = searchParams.get("scanId");
    const id = searchParams.get("id");
    const version = searchParams.get("version");

    if (+pageNumber > totalPages) {
      return `${pathname}?${params.toString()}`;
    }

    params.set(pageParam, pageNumber.toString());

    // Ensure that scanId, id and version are preserved
    if (scanId) params.set("scanId", scanId);
    if (id) params.set("id", id);
    if (version) params.set("version", version);

    return `${pathname}?${params.toString()}`;
  };

  // Handle page navigation for controlled mode
  const handlePageChange = (pageNumber: number) => {
    if (isControlled) {
      onPageChange(pageNumber);
    } else {
      const url = createPageUrl(pageNumber);
      if (disableScroll) {
        router.push(url, { scroll: false });
      } else {
        router.push(url);
      }
    }
  };

  const isFirstPage = currentPage === 1;
  const isLastPage = currentPage === totalPages;

  return (
    <div className="flex w-full flex-wrap items-center justify-end gap-x-6 gap-y-3 py-1.5">
      {/* Rows per page selector */}
      {showPageSizeSelector && lock && (
        <div className="flex items-center gap-3">
          <span className="text-text-neutral-secondary text-xs font-medium whitespace-nowrap">
            Rows per page
          </span>
          <button
            type="button"
            className={cn(
              "flex items-center rounded-full border",
              PAGE_SIZE_TRIGGER_CLASS_NAME,
            )}
            onClick={lock.onLockedInteraction}
          >
            {lock.visibleRowCount}
            <Lock aria-hidden="true" className="size-3" />
          </button>
        </div>
      )}
      {showPageSizeSelector && !lock && (
        <div className="flex items-center gap-3">
          <span className="text-text-neutral-secondary text-xs font-medium whitespace-nowrap">
            Rows per page
          </span>
          <Select
            value={selectedPageSize}
            onValueChange={(value) => {
              if (isControlled) {
                onPageSizeChange?.(parseInt(value, 10));
                onPageChange(1); // Reset to first page
                return;
              }

              const params = new URLSearchParams(searchParams);

              // Preserve all important parameters
              const scanId = searchParams.get("scanId");
              const id = searchParams.get("id");
              const version = searchParams.get("version");

              params.set(pageSizeParam, value);
              params.set(pageParam, "1");

              // Ensure that scanId, id and version are preserved
              if (scanId) params.set("scanId", scanId);
              if (id) params.set("id", id);
              if (version) params.set("version", version);

              // This pushes the URL without reloading the page
              if (disableScroll) {
                const url = `${pathname}?${params.toString()}`;
                router.push(url, { scroll: false });
              } else {
                router.push(`${pathname}?${params.toString()}`);
              }
            }}
          >
            <SelectTrigger
              iconSize="sm"
              className={PAGE_SIZE_TRIGGER_CLASS_NAME}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent side="top">
              {itemsPerPageOptions.map((pageSize) => (
                <SelectItem
                  key={pageSize}
                  value={`${pageSize}`}
                  className="cursor-pointer"
                >
                  {pageSize}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}
      {/* Page info and navigation */}
      {showPageNavigation && (
        <div className="flex min-w-0 flex-wrap items-center justify-end gap-3">
          <span className="text-text-neutral-secondary hidden text-xs font-medium sm:inline">
            Page {currentPage} of {totalPages}
          </span>
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-3">
            {lock ? (
              // Every arrow looks enabled on purpose: the click is the upsell.
              LOCKED_NAV_CONTROLS.map(({ label, Icon }) => (
                <button
                  key={label}
                  type="button"
                  aria-label={label}
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    NAV_BUTTON_STYLES.enabled,
                  )}
                  onClick={lock.onLockedInteraction}
                >
                  <Icon className="size-6" aria-hidden="true" />
                </button>
              ))
            ) : isControlled ? (
              <>
                <button
                  type="button"
                  aria-label="Go to first page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isFirstPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  disabled={isFirstPage}
                  onClick={() => handlePageChange(1)}
                >
                  <ChevronFirst className="size-6" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Go to previous page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isFirstPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  disabled={isFirstPage}
                  onClick={() => handlePageChange(currentPage - 1)}
                >
                  <ChevronLeft className="size-6" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Go to next page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isLastPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  disabled={isLastPage}
                  onClick={() => handlePageChange(currentPage + 1)}
                >
                  <ChevronRight className="size-6" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Go to last page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isLastPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  disabled={isLastPage}
                  onClick={() => handlePageChange(totalPages)}
                >
                  <ChevronLast className="size-6" aria-hidden="true" />
                </button>
              </>
            ) : (
              <>
                <Link
                  aria-label="Go to first page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isFirstPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  href={
                    isFirstPage
                      ? pathname + "?" + searchParams.toString()
                      : createPageUrl(1)
                  }
                  scroll={!disableScroll}
                  aria-disabled={isFirstPage}
                  onClick={(e) => isFirstPage && e.preventDefault()}
                >
                  <ChevronFirst className="size-6" aria-hidden="true" />
                </Link>
                <Link
                  aria-label="Go to previous page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isFirstPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  href={
                    isFirstPage
                      ? pathname + "?" + searchParams.toString()
                      : createPageUrl(currentPage - 1)
                  }
                  scroll={!disableScroll}
                  aria-disabled={isFirstPage}
                  onClick={(e) => isFirstPage && e.preventDefault()}
                >
                  <ChevronLeft className="size-6" aria-hidden="true" />
                </Link>
                <Link
                  aria-label="Go to next page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isLastPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  href={
                    isLastPage
                      ? pathname + "?" + searchParams.toString()
                      : createPageUrl(currentPage + 1)
                  }
                  scroll={!disableScroll}
                  aria-disabled={isLastPage}
                  onClick={(e) => isLastPage && e.preventDefault()}
                >
                  <ChevronRight className="size-6" aria-hidden="true" />
                </Link>
                <Link
                  aria-label="Go to last page"
                  className={cn(
                    NAV_BUTTON_STYLES.base,
                    isLastPage
                      ? NAV_BUTTON_STYLES.disabled
                      : NAV_BUTTON_STYLES.enabled,
                  )}
                  href={
                    isLastPage
                      ? pathname + "?" + searchParams.toString()
                      : createPageUrl(totalPages)
                  }
                  scroll={!disableScroll}
                  aria-disabled={isLastPage}
                  onClick={(e) => isLastPage && e.preventDefault()}
                >
                  <ChevronLast className="size-6" aria-hidden="true" />
                </Link>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
