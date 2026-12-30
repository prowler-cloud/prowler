import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { updateUser, updateUserRole } from "@/actions/users/users";

import { EditForm } from "./edit-form";

const mockToast = vi.fn();
vi.mock("@/components/shadcn", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useToast: () => ({ toast: mockToast }),
}));

vi.mock("@/actions/users/users", () => ({
  updateUser: vi.fn(),
  updateUserRole: vi.fn(),
}));

describe("EditForm", () => {
  const setIsOpen = vi.fn();

  beforeEach(() => {
    render(
      <EditForm
        userId="user-1"
        userName="Jane Doe"
        userEmail="jane@example.com"
        userCompanyName="Example"
        roles={[{ id: "role-1", name: "Auditor" }]}
        setIsOpen={setIsOpen}
      />,
    );
  });

  it("keeps the form open and shows the error when the update fails", async () => {
    // Given
    vi.mocked(updateUser).mockResolvedValue({ error: "The API said no." });

    // When
    await userEvent.click(screen.getByRole("button", { name: /save/i }));

    // Then
    await waitFor(() => expect(mockToast).toHaveBeenCalledOnce());
    expect(mockToast).toHaveBeenCalledWith(
      expect.objectContaining({
        variant: "destructive",
        description: "The API said no.",
      }),
    );
    expect(setIsOpen).not.toHaveBeenCalled();
  });

  it("updates a user without a role without touching the role", async () => {
    // Given
    vi.mocked(updateUser).mockResolvedValue({ data: { id: "user-1" } });

    // When
    await userEvent.click(screen.getByRole("button", { name: /save/i }));

    // Then
    await waitFor(() => expect(setIsOpen).toHaveBeenCalledWith(false));
    expect(updateUserRole).not.toHaveBeenCalled();
  });
});
