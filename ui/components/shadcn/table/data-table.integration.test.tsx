import type { ColumnDef } from "@tanstack/react-table";
import { describe, expect, it } from "vitest";
import { page } from "vitest/browser";

import { render } from "@/__tests__/render-browser";

import { DataTable } from "./data-table";

const columns: ColumnDef<Record<string, string>>[] = [
  "Provider",
  "Resource",
  "Service",
  "Region",
].map((header) => ({
  id: header,
  header: () => <div className="w-60">{header}</div>,
}));

describe("DataTable empty state", () => {
  it("shows the message inside a container narrower than the table", async () => {
    // Given / When
    await render(
      <div data-testid="frame" className="w-80">
        <DataTable columns={columns} data={[]} />
      </div>,
    );

    // Then
    const message = page.getByText("No results.");
    await expect.element(message).toBeVisible();
    const frame = page.getByTestId("frame").element().getBoundingClientRect();
    const { left, right } = message.element().getBoundingClientRect();
    expect(left).toBeGreaterThanOrEqual(frame.left);
    expect(right).toBeLessThanOrEqual(frame.right);
  });
});
