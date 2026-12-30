/**
 * Test harness for <AttackPathsPage /> browser-mode tests.
 *
 * Selectors + flows only. Mounting and MSW setup live in the test file.
 */

import { vi } from "vitest";

import { BrowserHarness } from "@/__tests__/browser-harness";
import { isProwlerFindingNode } from "@/lib/attack-paths";

import type { PageFixture } from "./attack-paths-page.fixtures";

export class AttackPathPageHarness extends BrowserHarness<PageFixture> {
  private static readonly FLOW_SEL = ".react-flow";
  private static readonly NODE_SEL = ".react-flow__node";
  private static readonly EDGE_SEL = ".react-flow__edge";
  private static readonly VIEWPORT_SEL = ".react-flow__viewport";
  private static readonly MINIMAP_SEL = ".react-flow__minimap";
  private static readonly BACKGROUND_SEL = ".react-flow__background";
  // Matches the graph's auto-fit duration; a pause this long means no fit is mid-flight.
  private static readonly FIT_ANIMATION_MS = 300;

  private static isFindingElement(el: Element): boolean {
    return (
      el.classList.contains("react-flow__node-finding") ||
      el.getAttribute("data-nodetype") === "finding"
    );
  }

  private static isResourceElement(el: Element): boolean {
    return (
      el.classList.contains("react-flow__node-resource") ||
      el.getAttribute("data-nodetype") === "resource"
    );
  }

  private static isInternetElement(el: Element): boolean {
    return (
      el.classList.contains("react-flow__node-internet") ||
      el.getAttribute("data-nodetype") === "internet"
    );
  }

  // --- Collections ---

  get nodes(): HTMLElement[] {
    return Array.from(
      this.container.querySelectorAll<HTMLElement>(
        AttackPathPageHarness.NODE_SEL,
      ),
    );
  }

  get edges(): HTMLElement[] {
    return Array.from(
      this.container.querySelectorAll<HTMLElement>(
        AttackPathPageHarness.EDGE_SEL,
      ),
    );
  }

  get findingNodes(): HTMLElement[] {
    return this.nodes.filter(AttackPathPageHarness.isFindingElement);
  }

  get resourceNodes(): HTMLElement[] {
    return this.nodes.filter(AttackPathPageHarness.isResourceElement);
  }

  get internetNodes(): HTMLElement[] {
    return this.nodes.filter(AttackPathPageHarness.isInternetElement);
  }

  get findingEdges(): HTMLElement[] {
    return this.edges.filter((e) => e.classList.contains("finding-edge"));
  }

  get resourceEdges(): HTMLElement[] {
    return this.edges.filter((e) => e.classList.contains("resource-edge"));
  }

  get highlightedEdges(): HTMLElement[] {
    return this.edges.filter((e) => e.classList.contains("highlighted"));
  }

  get renderedNodeIds(): string[] {
    return this.nodes.map((el) => el.getAttribute("data-id") ?? "");
  }

  get renderedEdgeIds(): string[] {
    return this.edges.map((el) => el.getAttribute("data-id") ?? "");
  }

  /**
   * Parsed `translate(x, y)` from each rendered node's transform style.
   * Useful for asserting layout actually placed nodes (non-zero, distinct, …).
   */
  get nodePositions(): Array<{ x: number; y: number }> {
    return this.nodes.map((el) => {
      const match = /translate\(\s*([-\d.]+)px?\s*,\s*([-\d.]+)px?\s*\)/.exec(
        el.style.transform,
      );
      return match
        ? { x: Number(match[1]), y: Number(match[2]) }
        : { x: 0, y: 0 };
    });
  }

  get nodePositionsById(): Record<string, { x: number; y: number }> {
    return Object.fromEntries(
      this.nodes.map((el) => {
        const id = el.getAttribute("data-id") ?? "";
        const match = /translate\(\s*([-\d.]+)px?\s*,\s*([-\d.]+)px?\s*\)/.exec(
          el.style.transform,
        );

        return [
          id,
          match ? { x: Number(match[1]), y: Number(match[2]) } : { x: 0, y: 0 },
        ];
      }),
    );
  }

  // --- Predicates ---

  get isInFilteredView(): boolean {
    return !!this.container.querySelector(
      '[aria-label="Return to full graph view"]',
    );
  }

  isNodeSelected(nodeId: string): boolean {
    const el = this.getNodeById(nodeId);
    return !!el && el.classList.contains("selected");
  }

  isEdgeHighlighted(edgeId: string): boolean {
    const el = this.getEdgeById(edgeId);
    return !!el && el.classList.contains("highlighted");
  }

  isNodeHidden(nodeId: string): boolean {
    return !this.getNodeById(nodeId);
  }

  // --- Lookups ---

  getNodeById(id: string): HTMLElement | null {
    return this.container.querySelector<HTMLElement>(
      `${AttackPathPageHarness.NODE_SEL}[data-id="${id}"]`,
    );
  }

  getEdgeById(id: string): HTMLElement | null {
    return this.container.querySelector<HTMLElement>(
      `${AttackPathPageHarness.EDGE_SEL}[data-id="${id}"]`,
    );
  }

  // --- Handles ---

  get toolbar() {
    const exportButton =
      this.q('button[aria-label="Export graph"]') ??
      this.q('button[aria-label="Export available soon"]');
    return {
      zoomInButton: this.q('button[aria-label="Zoom in"]'),
      zoomOutButton: this.q('button[aria-label="Zoom out"]'),
      fitButton: this.q('button[aria-label="Fit graph to view"]'),
      exportButton,
      isExportButtonEnabled:
        !!exportButton && !(exportButton as HTMLButtonElement).disabled,
      backToFullViewButton: this.q(
        'button[aria-label="Return to full graph view"]',
      ),
      fullscreenButton: this.q('button[aria-label="Fullscreen"]'),
    };
  }

  // --- Page-level surface (alerts, raw text) ---

  /** Wait for a `[role="alert"]` to appear and return its text. */
  async emptyStateMessage(timeoutMs = 2000): Promise<string> {
    const alert = await this.waitFor(
      () => this.container.querySelector<HTMLElement>('[role="alert"]'),
      timeoutMs,
    );
    return alert.textContent ?? "";
  }

  get minimap(): HTMLElement | null {
    return this.q(AttackPathPageHarness.MINIMAP_SEL);
  }

  get background(): HTMLElement | null {
    return this.q(AttackPathPageHarness.BACKGROUND_SEL);
  }

  get viewport(): HTMLElement | null {
    return this.q(AttackPathPageHarness.VIEWPORT_SEL);
  }

  get queryBuilderCard(): HTMLElement | null {
    const executeButton = Array.from(
      this.container.querySelectorAll<HTMLButtonElement>("button"),
    ).find((button) => /Execut(e|ing) Query/.test(button.textContent ?? ""));
    return executeButton?.closest<HTMLElement>('[data-slot="card"]') ?? null;
  }

  /** Whether the query-parameters panel is shown. */
  showsQueryParameters(): boolean {
    return this.containsText(/Query Parameters/i);
  }

  /** Whether a query-parameter field label is shown (case-insensitive). */
  showsParameterLabel(label: string): boolean {
    return (this.container.textContent ?? "")
      .toLowerCase()
      .includes(label.toLowerCase());
  }

  /** Whether a query-parameter input is rendered, addressed by its name. */
  hasParameterInput(name: string): boolean {
    return this.inputByName(name) !== null;
  }

  /** Whether a graph node label is rendered on the page. */
  showsNodeLabel(label: string): boolean {
    return this.container.textContent?.includes(label) ?? false;
  }

  /** Wait until the query-builder card is present. */
  async waitForQueryBuilderCard(timeoutMs = 10000): Promise<HTMLElement> {
    return this.waitFor(() => this.queryBuilderCard, timeoutMs);
  }

  async fillInput(name: string, value: string): Promise<void> {
    const input = this.inputByName(name);
    if (!input) throw new Error(`fillInput: input "${name}" not found`);
    await this.user.fill(input, value);
  }

  /**
   * Inline `transform` of the React Flow viewport element. Compare transforms
   * only when the scenario guarantees different final camera positions; an
   * unchanged transform does not prove that a fit operation did not run.
   */
  get viewportTransform(): string {
    return this.viewport?.style.transform ?? "";
  }

  /** Wait until the React Flow viewport transform changes from `previous`. */
  async waitForViewportChange(
    previous: string,
    timeoutMs?: number,
  ): Promise<void> {
    await this.waitFor(
      () => this.viewportTransform !== previous,
      timeoutMs,
      "the viewport transform to change",
    );
  }

  /** Wait until the viewport stops moving and return its settled transform. */
  async waitForViewportSettled(): Promise<string> {
    return this.waitForStable(
      () => this.viewportTransform,
      AttackPathPageHarness.FIT_ANIMATION_MS,
      undefined,
      "the viewport to settle",
    );
  }

  /** Wait until every requested node is fully contained in the graph canvas. */
  async waitForNodesInViewport(
    nodeIds: string[],
    timeoutMs?: number,
  ): Promise<void> {
    const allInViewport = () => {
      const canvas = this.q(AttackPathPageHarness.FLOW_SEL);
      if (!canvas) return false;

      const canvasRect = canvas.getBoundingClientRect();
      return nodeIds.every((nodeId) => {
        const node = this.getNodeById(nodeId);
        if (!node) return false;

        const nodeRect = node.getBoundingClientRect();
        return (
          nodeRect.left >= canvasRect.left &&
          nodeRect.right <= canvasRect.right &&
          nodeRect.top >= canvasRect.top &&
          nodeRect.bottom <= canvasRect.bottom
        );
      });
    };
    await this.waitFor(
      allInViewport,
      timeoutMs,
      `nodes ${nodeIds.join(", ")} to be in the viewport`,
    );
  }

  /** Wait until exactly `count` edges are highlighted. */
  async waitForHighlightedEdges(
    count: number,
    timeoutMs = 2000,
  ): Promise<void> {
    await this.waitFor(() => this.highlightedEdges.length === count, timeoutMs);
  }

  /**
   * `stroke-width` of the minimap mask SVG. The mask cuts out the area
   * currently in view; the cut-out's border is what indicates the viewport
   * inside the minimap. A non-zero stroke-width means the indicator has a
   * visible border (rather than blending into the dark theme background).
   */
  get minimapMaskStrokeWidth(): number {
    const mask = this.minimap?.querySelector<SVGPathElement>(
      ".react-flow__minimap-mask",
    );
    if (!mask) return 0;
    const inline = mask.getAttribute("stroke-width");
    if (inline) return Number.parseFloat(inline);
    const computed = getComputedStyle(mask).strokeWidth;
    return Number.parseFloat(computed);
  }

  get fullscreenDialog(): HTMLElement | null {
    return document.querySelector<HTMLElement>('[role="dialog"]');
  }

  get nodeDetailsHeading(): HTMLElement | null {
    return (
      Array.from(
        document.querySelectorAll<HTMLElement>("[role='dialog'] h2"),
      ).find((heading) => /^Node Details$/i.test(heading.textContent ?? "")) ??
      null
    );
  }

  get hasNodeDetailsModal(): boolean {
    return !!this.nodeDetailsHeading;
  }

  get nodeActionHeading(): HTMLElement | null {
    return (
      Array.from(
        document.querySelectorAll<HTMLElement>("[role='dialog'] h2"),
      ).find((heading) =>
        /^Choose node action$/i.test(heading.textContent ?? ""),
      ) ?? null
    );
  }

  get hasNodeActionDialog(): boolean {
    return !!this.nodeActionHeading;
  }

  // --- Sync helpers ---

  /**
   * Wait until React Flow has rendered at least `expectedNodes` node elements
   * and `expectedEdges` edge elements. React Flow renders edges asynchronously
   * after nodes are measured via ResizeObserver, so tests that assert on edge
   * state must opt in to waiting for them — node-only waits race against the
   * edge measurement pass.
   */
  async waitForGraphStable(
    expectedNodes = 1,
    expectedEdges = 0,
    timeoutMs = 3000,
  ): Promise<void> {
    await vi.waitFor(
      () => {
        if (this.nodes.length < expectedNodes) {
          throw new Error(
            `expected ${expectedNodes} nodes, got ${this.nodes.length}`,
          );
        }
        if (this.edges.length < expectedEdges) {
          throw new Error(
            `expected ${expectedEdges} edges, got ${this.edges.length}`,
          );
        }
      },
      { timeout: timeoutMs, interval: 16 },
    );
  }

  // --- Action methods ---

  private async clickGraphElement(element: HTMLElement): Promise<void> {
    await this.closeFindingDrawerIfOpen();
    await this.user.click(element);
  }

  async closeFindingDrawerIfOpen(): Promise<void> {
    const drawer = Array.from(
      document.querySelectorAll<HTMLElement>('[role="dialog"]'),
    ).find((dialog) =>
      /resource finding details|finding overview/i.test(
        dialog.textContent ?? "",
      ),
    );

    if (!drawer) return;

    const closeButton = Array.from(
      drawer.querySelectorAll<HTMLButtonElement>("button"),
    ).find((button) => /^close$/i.test(button.textContent?.trim() ?? ""));

    if (closeButton) {
      await this.clickElement(closeButton);
      await this.waitForTransition();
    }
  }

  async selectQuery(queryId?: string): Promise<void> {
    await this.closeFindingDrawerIfOpen();

    const trigger = await this.waitFor<HTMLButtonElement>(
      () =>
        this.container.querySelector<HTMLButtonElement>(
          'button[role="combobox"]',
        ),
      10000,
      "the query selector trigger",
    );

    const targetId = queryId ?? this.fixture.queryId;
    const targetName = this.fixture.queries.find((q) => q.id === targetId)
      ?.attributes.name;

    // Id match is exact (`QuerySelector` emits `data-value`); the name fallback
    // is loose, since `textContent` also covers the option's description.
    const findOption = (): HTMLElement | null =>
      document.querySelector<HTMLElement>(
        `[role="option"][data-value="${targetId}"]`,
      ) ??
      Array.from(
        document.querySelectorAll<HTMLElement>('[role="option"]'),
      ).find((el) => targetName && el.textContent?.includes(targetName)) ??
      null;

    await this.user.click(trigger);

    // A re-render landing mid-gesture makes Radix drop the open state, leaving
    // the trigger focused and the listbox unmounted. Re-open from the keyboard,
    // which acts on the focused trigger — but only when no option mounted at
    // all, so a merely slow runner does not get a second gesture.
    let option = await this.waitForOrNull(
      findOption,
      2000,
      `option ${targetId}`,
    );
    if (!option && document.querySelector('[role="option"]') === null) {
      await this.user.keyboard("{Enter}");
      option = await this.waitForOrNull(findOption, 8000, `option ${targetId}`);
    }

    if (!option) {
      throw new Error(
        `selectQuery: no option matching id "${targetId}"` +
          (targetName
            ? ` or name "${targetName}"`
            : " (id not in the fixture)"),
      );
    }

    await this.user.click(option);
    await this.waitForTransition();
  }

  async executeQuery(options: { selectFirst?: boolean } = {}): Promise<void> {
    if (options.selectFirst !== false) {
      await this.selectQuery();
    }

    const button = await this.waitFor<HTMLButtonElement>(
      () =>
        Array.from(
          this.container.querySelectorAll<HTMLButtonElement>("button"),
        ).find(
          (b) =>
            !b.disabled &&
            /execute query/i.test(b.textContent ?? "") &&
            !/executing/i.test(b.textContent ?? ""),
        ),
      10000,
    );
    await this.user.click(button);
    await this.waitForGraphStable(1, 0, 10000);
  }

  async clickNode(nodeId: string): Promise<void> {
    const el = this.getNodeById(nodeId);
    if (!el) throw new Error(`clickNode: node "${nodeId}" not found`);
    await this.clickGraphElement(el);
    await this.waitForTransition();
  }

  async clickFirstFindingNode(): Promise<HTMLElement> {
    const [finding] = this.findingNodes;
    if (!finding) throw new Error("clickFirstFindingNode: no finding rendered");
    await this.clickGraphElement(finding);
    await this.waitForTransition();
    return finding;
  }

  async clickFirstResourceNode(): Promise<HTMLElement> {
    const [resource] = this.resourceNodes;
    if (!resource)
      throw new Error("clickFirstResourceNode: no resource rendered");
    await this.clickGraphElement(resource);
    await this.waitForTransition();
    return resource;
  }

  async clickFirstResourceNodeWithoutFindings(): Promise<HTMLElement> {
    const findingIds = new Set(
      (this.fixture.queryResult?.nodes ?? [])
        .filter((n) => isProwlerFindingNode(n.labels))
        .map((n) => n.id),
    );
    const resourceWithFindingIds = new Set<string>();
    for (const rel of this.fixture.queryResult?.relationships ?? []) {
      if (findingIds.has(rel.source)) resourceWithFindingIds.add(rel.target);
      if (findingIds.has(rel.target)) resourceWithFindingIds.add(rel.source);
    }
    const resource = this.resourceNodes.find((node) => {
      const id = node.getAttribute("data-id");
      return id && !resourceWithFindingIds.has(id);
    });
    if (!resource) {
      throw new Error(
        "clickFirstResourceNodeWithoutFindings: no resource without findings rendered",
      );
    }
    await this.clickGraphElement(resource);
    await this.waitForTransition();
    return resource;
  }

  /**
   * Dispatch same-tick clicks against the first finding node. This models the
   * duplicate-click race before the drawer overlay can intercept later pointer
   * actions, so it intentionally uses native DOM clicks instead of awaited
   * user-event pointer interactions.
   */
  async rapidlyClickFirstFindingNode(times = 2): Promise<HTMLElement> {
    const [finding] = this.findingNodes;
    if (!finding)
      throw new Error("rapidlyClickFirstFindingNode: no finding rendered");
    await this.closeFindingDrawerIfOpen();
    for (let i = 0; i < times; i++) {
      finding.click();
    }
    await this.waitForTransition();
    return finding;
  }

  async dblClickFirstResourceNode(): Promise<HTMLElement> {
    const [resource] = this.resourceNodes;
    if (!resource)
      throw new Error("dblClickFirstResourceNode: no resource rendered");
    await this.user.dblClick(resource);
    await this.waitForTransition();
    return resource;
  }

  /**
   * Click the React Flow background pane (anywhere not on a node/edge), used
   * to verify that empty-canvas clicks don't open the filtered view.
   */
  async clickEmptyCanvas(): Promise<void> {
    const pane = this.q(".react-flow__pane") ?? this.q(".react-flow__renderer");
    if (!pane) throw new Error("clickEmptyCanvas: pane not rendered");
    await this.user.click(pane);
    await this.waitForTransition();
  }

  /**
   * Click every resource connected to a finding, to reveal the hidden findings.
   * Restore the full view first: the previous expansion can move it off-screen.
   */
  async expandAllFindings(): Promise<void> {
    const findingIds = new Set(
      (this.fixture.queryResult?.nodes ?? [])
        .filter((n) => isProwlerFindingNode(n.labels))
        .map((n) => n.id),
    );
    const resourceWithFindingIds = new Set<string>();
    for (const rel of this.fixture.queryResult?.relationships ?? []) {
      if (findingIds.has(rel.source)) resourceWithFindingIds.add(rel.target);
      if (findingIds.has(rel.target)) resourceWithFindingIds.add(rel.source);
    }
    for (const id of Array.from(resourceWithFindingIds)) {
      const el = this.getNodeById(id);
      if (el) {
        await this.waitForViewportSettled();
        await this.fit();
        await this.waitForNodesInViewport([id]);
        const beforeExpansion = await this.waitForViewportSettled();
        await this.user.click(el);
        // Measuring new findings can delay the automatic fit. A quiet viewport
        // alone does not prove that this fit has started or finished.
        await this.waitForViewportChange(beforeExpansion);
        await this.waitForViewportSettled();
        await this.fit();
        await this.waitForNodesInViewport(this.renderedNodeIds);
        await this.waitForViewportSettled();
      }
    }
  }

  async hoverNode(nodeId: string): Promise<void> {
    const el = this.getNodeById(nodeId);
    if (!el) throw new Error(`hoverNode: node "${nodeId}" not found`);
    await this.user.hover(el);
    await this.waitForTransition(80);
  }

  async hoverFirstResourceNode(): Promise<HTMLElement> {
    const [resource] = this.resourceNodes;
    if (!resource)
      throw new Error("hoverFirstResourceNode: no resource rendered");
    await this.user.hover(resource);
    await this.waitForTransition(80);
    return resource;
  }

  async unhoverNodes(): Promise<void> {
    const canvas =
      this.q(".react-flow__pane") ?? this.q(".react-flow__renderer");
    if (canvas) await this.user.hover(canvas);
    await this.waitForTransition(80);
  }

  async zoomIn(): Promise<void> {
    const btn = this.toolbar.zoomInButton;
    if (!btn) throw new Error("zoomIn: toolbar not rendered");
    await this.user.click(btn);
  }

  async zoomOut(): Promise<void> {
    const btn = this.toolbar.zoomOutButton;
    if (!btn) throw new Error("zoomOut: toolbar not rendered");
    await this.user.click(btn);
  }

  async fit(): Promise<void> {
    const btn = this.toolbar.fitButton;
    if (!btn) throw new Error("fit: toolbar not rendered");
    await this.user.click(btn);
  }

  /**
   * Fit, and render the graph again before the fit is applied. Same-tick native
   * events, because awaited pointer actions let the fit finish first.
   */
  async fitWhilePointerLeavesNode(nodeId: string): Promise<void> {
    const node = this.getNodeById(nodeId);
    const btn = this.toolbar.fitButton;
    if (!node || !btn) {
      throw new Error("fitWhilePointerLeavesNode: node or toolbar missing");
    }
    node.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
    await this.waitForTransition(50);
    btn.click();
    node.dispatchEvent(new MouseEvent("mouseout", { bubbles: true }));
  }

  async exitFilteredView(): Promise<void> {
    await this.closeFindingDrawerIfOpen();

    const btn = this.toolbar.backToFullViewButton;
    if (!btn) throw new Error("exitFilteredView: not in filtered view");
    await this.clickElement(btn);
    await this.waitForTransition();
  }

  async openFullscreen(): Promise<void> {
    const btn = this.toolbar.fullscreenButton;
    if (!btn) throw new Error("openFullscreen: button not found");
    await this.user.click(btn);
    await this.waitFor(() => this.fullscreenDialog, 3000);
    await this.waitForTransition();
  }

  async closeFullscreen(): Promise<void> {
    const dialog = this.fullscreenDialog;
    if (!dialog) return;
    const close = dialog.querySelector<HTMLButtonElement>(
      'button[aria-label="Close"]',
    );
    if (close) await this.user.click(close);
    else await this.user.keyboard("{Escape}");
    await this.waitForTransition();
  }

  async exportAsPNG(target: "main" | "fullscreen" = "main"): Promise<void> {
    const scope =
      target === "fullscreen" ? this.fullscreenDialog : this.container;
    if (!scope) throw new Error("exportAsPNG: target scope missing");
    const btn = scope.querySelector<HTMLButtonElement>(
      'button[aria-label="Export graph"]',
    );
    if (!btn) throw new Error("exportAsPNG: export button disabled or missing");
    await this.user.click(btn);
    await this.waitForTransition(300);
  }

  /**
   * Trigger an export and capture the resulting download as a structured
   * record. Intercepts `HTMLAnchorElement.prototype.click` so the test
   * environment doesn't actually navigate, and parses width/height from the
   * PNG IHDR chunk so callers can assert on canvas size.
   */
  async captureExportPNG(
    target: "main" | "fullscreen" = "main",
    timeoutMs = 10000,
  ): Promise<{
    filename: string;
    href: string;
    mimeType: string;
    width: number;
    height: number;
  }> {
    const downloads: Array<{ href: string; download: string }> = [];
    const originalClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () {
      if (this.download) {
        downloads.push({ href: this.href, download: this.download });
        return;
      }
      originalClick.call(this);
    };

    try {
      await this.exportAsPNG(target);
      await this.waitFor(() => downloads.length > 0, timeoutMs);
    } finally {
      HTMLAnchorElement.prototype.click = originalClick;
    }

    const [download] = downloads;
    const [meta, base64 = ""] = download.href.split(",");
    const mimeType = /^data:([^;]+)/.exec(meta ?? "")?.[1] ?? "";

    // PNG IHDR chunk: bytes 16-19 = width (uint32 BE), 20-23 = height.
    const bytes = atob(base64);
    const u32BE = (offset: number) =>
      ((bytes.charCodeAt(offset) << 24) |
        (bytes.charCodeAt(offset + 1) << 16) |
        (bytes.charCodeAt(offset + 2) << 8) |
        bytes.charCodeAt(offset + 3)) >>>
      0;

    return {
      filename: download.download,
      href: download.href,
      mimeType,
      width: u32BE(16),
      height: u32BE(20),
    };
  }
}
