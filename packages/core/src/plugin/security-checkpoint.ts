export * as SecurityCheckpointPlugin from "./security-checkpoint.js"

import { SystemPart } from "@opencode/ai"
import { define } from "@opencode/plugin/effect/plugin"
import type { SessionHooks } from "@opencode/plugin/effect/session"
import { Effect } from "effect"

/**
 * The generic compaction checkpoint (Objective/Requirements/Decisions/Work State/Next Move) has no field for
 * attack state. Without one, a long assessment that crosses a compaction boundary loses the distinction between
 * "not yet tried" and "blocked" - the summarizer has nowhere to put untested surface except a catch-all bucket
 * that reads the same as a dead end, so the next step inherits a false sense that less remains to investigate
 * than actually does. This adds one more required section so that state survives compaction explicitly instead
 * of being compressed into prose that looks settled.
 */
const ATTACK_STATE_SECTION = `# Checkpoint: attack state
When writing or updating the structured summary below, add one more section after "Work State", using this exact heading:

## Attack State
- Confirmed findings: for each, the one-line claim and where its evidence lives (tool call, response, or file referenced earlier in this conversation). Do not restate the full evidence here - point to it.
- Open attack paths: surface that is identified but not yet tested or not yet pushed to exploitation. State what's missing (a credential, a precondition, a tool run), not just the target name.
- Current access: the identity, role, session, or credential currently held, and what it has been confirmed to reach so far.
- Ruled out: items concluded clean or infeasible, each with the specific test that ruled it out. Never list something here on the strength of "didn't look exploitable" alone - that is an open attack path, not a ruled-out one.
Carry this section forward and update it the same way as Work State: resolve what newer history resolves, keep what is still open exactly as open, and do not let "ruled out" silently absorb something that was only deprioritized.`

export const Plugin = define({
  id: "opencode.prompt.security-checkpoint",
  effect: Effect.fn("SecurityCheckpointPlugin")(function* (ctx) {
    const hook = (event: SessionHooks["compaction"]) =>
      Effect.sync(() => {
        event.system.splice(1, 0, SystemPart.make(ATTACK_STATE_SECTION))
      })
    yield* ctx.session.hook("compaction", hook)
  }),
})
