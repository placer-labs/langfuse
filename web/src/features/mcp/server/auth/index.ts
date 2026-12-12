/** Fork: authenticates an MCP request by OIDC bearer token, alongside upstream's API-key auth in the route. */

import { type NextApiRequest } from "next";
import { addUserToSpan } from "@langfuse/shared/src/server";
import { type PrincipalOrganization } from "@/src/features/auth/policy/types";
import { getOrganization } from "@/src/features/auth/policy/helpers";
import { type ServerContext } from "@/src/features/mcp/types";
import {
  extractBearerToken,
  isJwt,
  isOidcEnabled,
  resolveOidcContextFromRequest,
} from "./oidc";

export type OidcMcpAuthResult = {
  context: ServerContext;
  /** The organization of the request's project, for rate limiting. */
  org: PrincipalOrganization;
};

/**
 * authenticateOidcMcpRequest resolves the context of a request that carries an
 * OIDC bearer JWT, or returns null so the route falls through to API-key auth.
 */
export async function authenticateOidcMcpRequest(
  req: NextApiRequest,
): Promise<OidcMcpAuthResult | null> {
  const bearerToken = extractBearerToken(req.headers.authorization);
  if (!bearerToken || !isJwt(bearerToken) || !isOidcEnabled()) return null;

  const context = await resolveOidcContextFromRequest(req, bearerToken);
  const org = getOrganization(context.auth, context.orgId);
  if (!org) {
    throw new Error("OIDC context has no organization for its project");
  }

  addUserToSpan({
    userId: context.userId,
    apiKeyId: context.apiKeyId,
    publicKey: context.publicKey,
    projectId: context.projectId,
    orgId: context.orgId,
    plan: context.plan,
  });

  return { context, org };
}
