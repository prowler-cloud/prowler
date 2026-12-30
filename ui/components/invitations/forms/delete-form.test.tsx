import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { revokeInvite } from "@/actions/invitations/invitation";

import { DeleteForm } from "./delete-form";

const mockToast = vi.fn();
vi.mock("@/components/shadcn", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useToast: () => ({ toast: mockToast }),
}));

vi.mock("@/actions/invitations/invitation", () => ({ revokeInvite: vi.fn() }));

describe("DeleteForm", () => {
  const setIsOpen = vi.fn();

  beforeEach(() => {
    render(<DeleteForm invitationId="item-1" setIsOpen={setIsOpen} />);
  });

  it("shows the error instead of a success message when the API rejects it", async () => {
    // Given
    vi.mocked(revokeInvite).mockResolvedValue({ error: "The API said no." });

    // When
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));

    // Then
    await waitFor(() => expect(mockToast).toHaveBeenCalledOnce());
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        variant: "destructive",
        description: "The API said no.",
      }),
    );
  });

  it("confirms the removal when the API accepts it", async () => {
    // Given
    vi.mocked(revokeInvite).mockResolvedValue({ success: true, status: 204 });

    // When
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));

    // Then
    await waitFor(() => expect(mockToast).toHaveBeenCalledOnce());
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Success!" }),
    );
    expect(setIsOpen).toHaveBeenCalledWith(false);
  });
});
