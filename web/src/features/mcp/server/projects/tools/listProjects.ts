import { z } from "zod";

import { prisma } from "@langfuse/shared/src/db";
import { getOrganization } from "@/src/features/auth/policy/helpers";
import { authorizeProject } from "@/src/features/rbac/authorize";
import { __dangerouslySkipAuthz } from "@/src/features/public-api/server/enforceAuth";
import { defineTool } from "../../../core/define-tool";
import { runMcpTool } from "../../../core/run-mcp-tool";
import type { ServerContext } from "../../../types";
import { listAccessibleProjects } from "../../auth/oidc";

const listProjectsInput = z.object({}).strict();

export const LIST_PROJECTS_TOOL = "listProjects";

/** listProjectsTool lists the projects an API key or OIDC user can read, for picking a tool call's projectId. */
export const [listProjectsTool, handleListProjects] = defineTool({
  name: LIST_PROJECTS_TOOL,
  // Runs in no project: it authorizes project:read on each project it lists.
  action: __dangerouslySkipAuthz,
  description:
    "List the projects you can access, as id and name. Pass a project's id as `projectId` to run other tools in it.",
  baseSchema: listProjectsInput,
  inputSchema: listProjectsInput,
  handler: async (_input, context: ServerContext) =>
    runMcpTool({
      spanName: "mcp.projects.list",
      context,
      fn: () =>
        context.authMethod === "oidc"
          ? listOidcUserProjects(context)
          : listReadableProjects(context),
    }),
  annotations: { readOnlyHint: true },
});

/** listOidcUserProjects lists an OIDC user's projects across all their organizations, with their role in each. */
async function listOidcUserProjects(context: ServerContext) {
  const projects = context.userId
    ? await listAccessibleProjects(context.userId)
    : [];
  return {
    projects: projects.map(({ id, name, role }) => ({ id, name, role })),
  };
}

/** listReadableProjects loads the id and name of every readable, undeleted project. */
async function listReadableProjects(context: ServerContext) {
  const projects = await prisma.project.findMany({
    where: { id: { in: readableProjectIds(context) }, deletedAt: null },
    select: { id: true, name: true },
    orderBy: { name: "asc" },
  });
  return { projects };
}

/** readableProjectIds lists the projects of the key's organization it may read. */
function readableProjectIds(context: ServerContext): string[] {
  const projectIds = getOrganization(context.auth, context.orgId)?.projectIds;
  return (projectIds ?? []).filter((projectId) =>
    canReadProject(context, projectId),
  );
}

/** canReadProject reports whether the API key holds project:read on projectId. */
function canReadProject(context: ServerContext, projectId: string): boolean {
  return authorizeProject(context.auth, "project:read", projectId).success;
}
