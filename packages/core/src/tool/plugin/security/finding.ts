export * as FindingTool from "./finding.js"

import { ToolFailure } from "@opencode/ai"
import type { Context } from "@opencode/plugin/effect/plugin"
import { Effect, Schema } from "effect"
import { Permission } from "../../../permission.js"
import DESCRIPTION from "./finding.txt"

export const name = "finding"

export const Status = Schema.Literals(["hypothesis", "confirmed", "blocked"])
export type Status = typeof Status.Type

const Method = Schema.Literals(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])

export const Repro = Schema.Struct({
  method: Method.annotate({ description: "HTTP method of the exact request that reproduces this finding." }),
  url: Schema.String.annotate({ description: "Full URL of the exact request that reproduces this finding." }),
  headers: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)).annotate({
    description: "Request headers required to reproduce this (auth token, content-type, etc.).",
  }),
  body: Schema.optionalKey(Schema.String).annotate({ description: "Raw request body, if any." }),
})
export type Repro = typeof Repro.Type

export const Expected = Schema.Struct({
  status: Schema.optionalKey(Schema.Number).annotate({ description: "Expected HTTP status code of the reproduction." }),
  bodyContains: Schema.optionalKey(Schema.String).annotate({
    description: "Text the reproduction's response body must contain to confirm this finding.",
  }),
  bodyExcludes: Schema.optionalKey(Schema.String).annotate({
    description: "Text the reproduction's response body must NOT contain to confirm this finding.",
  }),
  minMillis: Schema.optionalKey(Schema.Number).annotate({
    description: "Minimum response time in milliseconds the reproduction must take (for timing-based findings).",
  }),
})
export type Expected = typeof Expected.Type

export const Info = Schema.Struct({
  id: Schema.String.annotate({ description: "Short stable identifier for this finding, e.g. idor-order-api." }),
  title: Schema.String.annotate({ description: "One-line description of the finding." }),
  class: Schema.String.annotate({ description: "Vulnerability class, e.g. IDOR, SSRF, SQLi, auth-bypass." }),
  status: Status.annotate({
    description:
      "hypothesis: suspected but not yet proven. confirmed: proven with a deterministic reproduction. blocked: investigated but could not be confirmed or exploited further (say why in evidence).",
  }),
  evidence: Schema.String.annotate({
    description: "Prose evidence: what was observed and why it proves the claim. Point to specific responses/output already seen in this conversation rather than restating it all.",
  }),
  repro: Schema.optionalKey(Repro).annotate({
    description: "Required when status is confirmed: the exact request that reproduces this finding, replayable without you.",
  }),
  expected: Schema.optionalKey(Expected).annotate({
    description: "Required when status is confirmed: at least one of status/bodyContains/bodyExcludes/minMillis that the reproduction must satisfy.",
  }),
  opensSurface: Schema.optionalKey(Schema.String).annotate({
    description:
      "If this finding grants new access (a credential, a role, a reachable internal resource, a different identity) - state exactly what it newly reaches. Leave unset if it doesn't grant anything beyond itself.",
  }),
})
export type Info = typeof Info.Type

export const Input = Schema.Struct({
  findings: Schema.Array(Info).annotate({ description: "The full, updated findings list." }),
})

export const Output = Schema.Struct({
  findings: Schema.Array(Info),
})
export type Output = typeof Output.Type

export const summarize = (findings: ReadonlyArray<Info>) => {
  if (findings.length === 0) return "Findings cleared"
  const count = (status: Status) => findings.filter((finding) => finding.status === status).length
  const counts = (["confirmed", "hypothesis", "blocked"] as const)
    .flatMap((status) => (count(status) ? [`${count(status)} ${status}`] : []))
    .join(", ")
  return `Findings updated: ${findings.length} total (${counts})`
}

export const Plugin = {
  id: "opencode.tool.security.finding",
  effect: Effect.fn("FindingTool.Plugin")(function* (ctx: Context) {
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
            Effect.gen(function* () {
              const incomplete = input.findings.find(
                (finding) => finding.status === "confirmed" && (!finding.repro || !finding.expected),
              )
              if (incomplete)
                return yield* Effect.fail(
                  new ToolFailure({
                    message: `Finding "${incomplete.id}" is marked confirmed but is missing repro and/or expected - both are required to confirm a finding. Add a deterministic reproduction, or set status to "hypothesis"/"blocked" until you have one.`,
                  }),
                )
              const empty = input.findings.find(
                (finding) =>
                  finding.status === "confirmed" &&
                  finding.expected &&
                  finding.expected.status === undefined &&
                  finding.expected.bodyContains === undefined &&
                  finding.expected.bodyExcludes === undefined &&
                  finding.expected.minMillis === undefined,
              )
              if (empty)
                return yield* Effect.fail(
                  new ToolFailure({
                    message: `Finding "${empty.id}" has an empty expected object - set at least one of status, bodyContains, bodyExcludes, or minMillis.`,
                  }),
                )

              yield* permission.assert({
                action: name,
                resources: ["*"],
                save: ["*"],
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
              })
              return {
                output: { findings: input.findings },
                content: summarize(input.findings),
                metadata: { findings: input.findings },
              }
            }).pipe(
              Effect.mapError((error) => (error instanceof ToolFailure ? error : new ToolFailure({ message: "Unable to update findings", error }))),
            ),
        })
      })
      .pipe(Effect.orDie)
  }),
}
