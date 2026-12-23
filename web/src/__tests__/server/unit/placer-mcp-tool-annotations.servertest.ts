import { describe, expect, it } from "vitest";
import { MCP_TOOLS } from "@/src/features/mcp/server/tools";

// placer-labs fork: under the MCP spec a tool without readOnlyHint or
// destructiveHint counts as possibly destructive, so clients ask before every
// call. Every tool must say what it does, except ones left unannotated on
// purpose so clients keep asking.
const UNANNOTATED_ON_PURPOSE = new Set([
  // Queues paid evaluations over many observations.
  "runBatchEvaluation",
]);

describe("MCP tool annotations", () => {
  const tools = MCP_TOOLS.map((t) => t.definition);

  it("every tool states readOnlyHint or destructiveHint", () => {
    const missing = tools
      .filter((t) => !UNANNOTATED_ON_PURPOSE.has(t.name))
      .filter(
        (t) =>
          t.annotations?.readOnlyHint === undefined &&
          t.annotations?.destructiveHint === undefined,
      )
      .map((t) => t.name);
    expect(missing).toEqual([]);
  });

  it("no read-only tool also claims to be destructive", () => {
    const contradictory = tools
      .filter(
        (t) =>
          t.annotations?.readOnlyHint === true &&
          t.annotations?.destructiveHint === true,
      )
      .map((t) => t.name);
    expect(contradictory).toEqual([]);
  });

  it("the allowlist names only real, still-unannotated tools", () => {
    for (const name of UNANNOTATED_ON_PURPOSE) {
      const tool = tools.find((t) => t.name === name);
      expect(tool, name).toBeDefined();
      expect(tool?.annotations?.destructiveHint, name).toBeUndefined();
    }
  });

  it("additive tools are not flagged destructive", () => {
    for (const name of [
      "createComment",
      "createModel",
      "createAnnotationQueue",
      "createAnnotationQueueItem",
      "createQueueAssignment",
      "batchCreateQueueItems",
      "createDatasetRunItem",
      "testEvaluator",
      "submitFeedback",
    ]) {
      const tool = tools.find((t) => t.name === name);
      expect(tool?.annotations, name).toMatchObject({
        readOnlyHint: false,
        destructiveHint: false,
      });
    }
  });
});
