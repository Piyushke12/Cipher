import { describe, expect } from "bun:test"
import { Effect } from "effect"
import { AppNodeBuilder } from "@opencode/core/effect/app-node-builder"
import { Image } from "@opencode/core/image"
import { Session } from "@opencode/core/session"
import { Tool } from "@opencode/core/tool"
import { FindingTool } from "@opencode/core/tool/plugin/security/finding"
import { testEffect } from "./lib/effect"
import { imagePassthrough } from "./lib/image"
import { permissionLayer } from "./lib/permission"
import { executeTool, registerToolPlugin, toolIdentity } from "./lib/tool"

const sessionID = Session.ID.make("ses_finding_tool_test")

const confirmed = {
  id: "idor-orders",
  title: "Order API returns any user's order by ID",
  class: "IDOR",
  status: "confirmed",
  evidence: "Swapped the order ID for a second account's order; the response returned their email and total.",
  repro: { method: "GET", url: "https://target.example/api/orders/9001" },
  expected: { status: 200, bodyContains: "victim@example.com" },
  opensSurface: "reads any order in the system, including ones tied to admin-flagged accounts",
} as const

const hypothesis = {
  id: "ssrf-webhook",
  title: "Webhook URL field may allow SSRF",
  class: "SSRF",
  status: "hypothesis",
  evidence: "Webhook config accepts an arbitrary URL; haven't confirmed outbound requests reach it yet.",
} as const

const it = testEffect(AppNodeBuilder.build(Tool.node, [Image.node.replace(imagePassthrough)]))

const setup = () =>
  Effect.gen(function* () {
    yield* registerToolPlugin(FindingTool.Plugin).pipe(Effect.provide(permissionLayer({ assert: () => Effect.void })))
    return yield* Tool.Service
  })

describe("FindingTool", () => {
  it.effect("registers finding on the native tool list and summarizes the update", () =>
    Effect.gen(function* () {
      const registry = yield* setup()
      const findings = [confirmed, hypothesis]
      expect(
        yield* executeTool(registry, {
          sessionID,
          ...toolIdentity,
          call: { type: "tool-call", id: "call-finding", name: FindingTool.name, input: { findings } },
        }),
      ).toEqual({
        status: "completed",
        output: { findings },
        content: [{ type: "text", text: "Findings updated: 2 total (1 confirmed, 1 hypothesis)" }],
        metadata: { findings },
      })
    }),
  )

  it.effect("rejects a confirmed finding that is missing repro or expected", () =>
    Effect.gen(function* () {
      const registry = yield* setup()
      const { repro: _repro, ...incomplete } = confirmed
      const result = yield* executeTool(registry, {
        sessionID,
        ...toolIdentity,
        call: { type: "tool-call", id: "call-finding-bad", name: FindingTool.name, input: { findings: [incomplete] } },
      })
      expect(result.status).toBe("error")
      expect(result.error?.message).toContain("missing repro and/or expected")
    }),
  )
})
