import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ThreatScore } from "./threat-score";
import { ThreatScoreSkeleton } from "./threat-score.skeleton";

describe("ThreatScore", () => {
  it("keeps the skeleton width aligned with the loaded card", () => {
    // Given
    const { container, rerender } = render(<ThreatScoreSkeleton />);
    const skeletonCard = container.querySelector('[data-slot="card"]');
    const skeletonClassName = skeletonCard?.className;

    // When
    rerender(<ThreatScore score={75} />);
    const loadedCard = screen
      .getByText("Prowler ThreatScore")
      .closest('[data-slot="card"]');

    // Then
    expect(skeletonClassName).toBeDefined();
    expect(loadedCard?.className.split(" ").sort()).toEqual(
      skeletonClassName?.split(" ").sort(),
    );
  });

  it.each([
    { scoreDelta: 3.1, trend: "improved", icon: "lucide-thumbs-up" },
    { scoreDelta: -3.1, trend: "decreased", icon: "lucide-thumbs-down" },
  ])("shows $icon when the score has $trend", ({ scoreDelta, trend, icon }) => {
    // Given / When
    const { container } = render(
      <ThreatScore score={75} scoreDelta={scoreDelta} />,
    );

    // Then
    expect(
      screen.getByText(`Prowler ThreatScore has ${trend} by 3.1%`),
    ).toBeInTheDocument();
    expect(container.querySelector(`.${icon}`)).toBeInTheDocument();
  });
});
