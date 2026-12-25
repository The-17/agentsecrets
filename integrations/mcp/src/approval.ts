/**
 * Out-of-band human approval for destructive tools, via MCP elicitation.
 *
 * A `confirm: true` argument is not proof of approval: a model supplies it
 * itself, and so can a poisoned page, issue, or tool result. Elicitation goes
 * through the MCP client UI instead. The server emits an elicit request; the
 * human answers in the client; the answer returns on the retried call in
 * `ctx.mcpReq.inputResponses`. The model cannot write to that channel, so
 * acceptance here is genuine human consent, not an argument the model forged.
 *
 * The approval is bound to the specific call: the elicitation names the tool,
 * and a fresh elicitation is required for every destructive call.
 */

import { z } from 'zod';
import { inputRequired, acceptedContent } from '@modelcontextprotocol/server';
import type { ServerContext } from '@modelcontextprotocol/server';

const approvalSchema = z.object({
  approve: z.boolean().describe('Set to true to confirm you want this irreversible action.'),
});

/** The schema presented to the human in the client's elicitation form. */
export type ApprovalSchema = typeof approvalSchema;

/** Per-tool approval prompt. Never includes a secret value or a response body. */
function messageFor(tool: string, usesCommand = false): string {
  if (usesCommand) {
    return 'Run a shell command on this device to produce a new secret value? Inspect the command carefully; approving executes it with your privileges.';
  }
  switch (tool) {
    case 'secrets_delete':
      return 'Permanently delete this secret from the project and local .env? This cannot be undone.';
    case 'secrets_set':
      return 'Create or overwrite a secret value? A human, not the agent, should supply the value.';
    case 'secrets_rotate':
      return 'Stage a new secret version for rotation? Promotion, rollback and abort stay human-only.';
    case 'project_delete':
      return 'Permanently delete this project, its secrets and its bindings? This cannot be undone.';
    case 'agent_delete':
      return 'Revoke every token for this agent and delete its registration? This cannot be undone.';
    case 'agent_token_issue':
      return 'Issue and pin a new durable workload token for this agent? This grants lasting access.';
    case 'agent_token_rotate':
      return 'Rotate this workload token? The old token family may be poisoned and stop working.';
    default:
      return `Confirm the irreversible action "${tool}".`;
  }
}

/**
 * Returns the elicit request for a destructive tool. The caller returns this to
 * the MCP client instead of running the handler. The human's answer arrives on
 * the retried call in `ctx.mcpReq.inputResponses`.
 */
export function approvalRequest(tool: string, usesCommand = false): ReturnType<typeof inputRequired> {
  return inputRequired({
    inputRequests: {
      confirm: inputRequired.elicit({
        message: messageFor(tool, usesCommand),
        requestedSchema: approvalSchema,
      }),
    },
  });
}

/**
 * True only when the human explicitly accepted the elicitation for this call.
 * A missing response, a declined response, a cancelled response, or a value
 * that fails schema validation all count as NOT approved (fail closed).
 */
export function isApproved(ctx: ServerContext): boolean {
  const responses = ctx.mcpReq?.inputResponses;
  const content = acceptedContent(responses, 'confirm', approvalSchema);
  return content?.approve === true;
}

/**
 * True when the human answered the elicitation on this call, whatever the
 * answer. Distinguishing "not asked yet" from "asked and not approved" is
 * what stops a decline from re-issuing the request in a retry loop.
 */
export function hasApprovalResponse(ctx: ServerContext): boolean {
  const responses = ctx.mcpReq?.inputResponses;
  return !!responses && Object.keys(responses).length > 0;
}

/** Refusal text for a tool whose elicitation was answered without approval. */
export function denialFor(tool: string): string {
  return `not approved: "${tool}" was declined, cancelled, or answered with an invalid form. Nothing was changed.`;
}
