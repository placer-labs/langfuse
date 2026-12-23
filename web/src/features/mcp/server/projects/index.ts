import type { McpFeatureModule } from "../tools";
import { handleListProjects, listProjectsTool } from "./tools/listProjects";

export const projectsFeature = {
  name: "projects",
  toolset: "projects",
  description: "List the projects the API key or OIDC user can access",
  // A project-bound key has nothing to choose between. OIDC users pick a
  // project per tool call, so they always get the tool.
  isEnabled: (context) => context.authMethod === "oidc" || !context.projectId,
  tools: [
    {
      definition: listProjectsTool,
      handler: handleListProjects,
    },
  ],
} as const satisfies McpFeatureModule;
