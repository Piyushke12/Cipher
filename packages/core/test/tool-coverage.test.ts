import { describe, expect } from "bun:test"
import { Effect } from "effect"
import { AppNodeBuilder } from "@opencode/core/effect/app-node-builder"
import { Image } from "@opencode/core/image"
import { Session } from "@opencode/core/session"
import { Tool } from "@opencode/core/tool"
import { CoverageTool } from "@opencode/core/tool/plugin/security/coverage"
import { testEffect } from "./lib/effect"
import { imagePassthrough } from "./lib/image"
import { permissionLayer } from "./lib/permission"
import { executeTool, registerToolPlugin, toolDefinitions, toolIdentity } from "./lib/tool"

const sessionID = Session.ID.make("ses_coverage_tool_test")
const items = [
  { item: "GET /api/orders/:id", disposition: "confirmed-vulnerable", note: "IDOR, see finding idor-orders" },
  { item: "POST /api/orders/:id/cancel", disposition: "untested" },
  { item: "GET /api/users/:id/export", disposition: "blocked-by-defense", note: "rate limited after 5 requests" },
] as const

const it = testEffect(AppNodeBuilder.build(Tool.node, [Image.node.replace(imagePassthrough)]))

const setup = () =>
  Effect.gen(function* () {
    yield* registerToolPlugin(CoverageTool.Plugin).pipe(Effect.provide(permissionLayer({ assert: () => Effect.void })))
    return yield* Tool.Service
  })

describe("CoverageTool", () => {
  it.effect("registers coverage on the native tool list and summarizes the update", () =>
    Effect.gen(function* () {
      const registry = yield* setup()
      const definition = (yield* toolDefinitions(registry)).find((tool) => tool.name === CoverageTool.name)

      expect(definition?.inputSchema).toHaveProperty("properties.items.type", "array")
      expect(definition?.inputSchema).toHaveProperty("properties.items.items.required", ["item", "disposition"])
      expect(
        yield* executeTool(registry, {
          sessionID,
          ...toolIdentity,
          call: { type: "tool-call", id: "call-coverage", name: CoverageTool.name, input: { items } },
        }),
      ).toEqual({
        status: "completed",
        output: { items },
        content: [
          {
            type: "text",
            text: "Coverage updated: 3 items (1 confirmed-vulnerable, 1 untested, 1 blocked-by-defense)",
          },
        ],
        metadata: { items },
      })
    }),
  )
})
