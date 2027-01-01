export * as CoverageTool from "./coverage.js"

import { ToolFailure } from "@opencode/ai"
import type { Context } from "@opencode/plugin/effect/plugin"
import { Effect, Schema } from "effect"
import { Permission } from "../../../permission.js"
import DESCRIPTION from "./coverage.txt"

export const name = "coverage"

export const Disposition = Schema.Literals([
  "untested",
  "tested-clean",
  "confirmed-vulnerable",
  "blocked-by-defense",
  "not-reached",
])
export type Disposition = typeof Disposition.Type

export const Info = Schema.Struct({
  item: Schema.String.annotate({ description: "The endpoint, parameter, host, or other attack-surface item, named precisely enough to retest (e.g. the method and path, or the parameter name and the endpoint it was found on)." }),
  disposition: Disposition.annotate({
    description:
      "untested: discovered but not yet tried. tested-clean: tried, nothing found. confirmed-vulnerable: a real issue, recorded as a finding. blocked-by-defense: testing was attempted but a defense (WAF, rate limit, auth) stopped it. not-reached: known to exist but not reached this session.",
  }),
  note: Schema.optionalKey(Schema.String).annotate({
    description: "Brief context: what was tried, or why it's blocked/not-reached.",
  }),
})
export type Info = typeof Info.Type

export const Input = Schema.Struct({
  items: Schema.Array(Info).annotate({ description: "The full, updated attack-surface ledger." }),
})

export const Output = Schema.Struct({
  items: Schema.Array(Info),
})
export type Output = typeof Output.Type

export const summarize = (items: ReadonlyArray<Info>) => {
  if (items.length === 0) return "Coverage ledger cleared"
  const count = (disposition: Disposition) => items.filter((item) => item.disposition === disposition).length
  const counts = (
    ["confirmed-vulnerable", "tested-clean", "untested", "blocked-by-defense", "not-reached"] as const
  )
    .flatMap((disposition) => (count(disposition) ? [`${count(disposition)} ${disposition}`] : []))
    .join(", ")
  return `Coverage updated: ${items.length} items (${counts})`
}

export const Plugin = {
  id: "opencode.tool.security.coverage",
  effect: Effect.fn("CoverageTool.Plugin")(function* (ctx: Context) {
    const permission = yield* Permission.Service

    yield* ctx.tool
      .transform((editor) => {
        editor.add({
          name,
          options: { codemode: false },
          description: DESCRIPTION,
          input: Input,
          output: Output,
          execute: (input, context) =>
            permission
              .assert({
                action: name,
                resources: ["*"],
                save: ["*"],
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
              })
              .pipe(
                Effect.mapError((error) => new ToolFailure({ message: "Unable to update coverage", error })),
                Effect.as({
                  output: { items: input.items },
                  content: summarize(input.items),
                  metadata: { items: input.items },
                }),
              ),
        })
      })
      .pipe(Effect.orDie)
  }),
}
