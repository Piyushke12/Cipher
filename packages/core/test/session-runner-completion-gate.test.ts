import { describe, expect } from "bun:test"
import { DateTime, Effect } from "effect"
import { HttpClient, HttpClientResponse } from "effect/http"
import { Agent } from "@opencode/core/agent"
import { CompletionGate } from "@opencode/core/session/runner/completion-gate"
import { SessionMessage } from "@opencode/core/session/message"
import { Model } from "@opencode/core/model"
import { Provider } from "@opencode/core/provider"
import { it } from "./lib/effect"

const model = { id: Model.ID.make("model"), providerID: Provider.ID.make("provider") }
const build = Agent.defaultID
const created = DateTime.makeUnsafe(0)

let nextToolSeq = 0
const toolMessage = (name: string, metadata: Record<string, unknown>) => {
  nextToolSeq++
  return SessionMessage.Assistant.make({
    id: SessionMessage.ID.create(),
    type: "assistant",
    agent: build,
    model,
    content: [
      {
        type: "tool",
        id: `call-${nextToolSeq}`,
        name,
        state: {
          status: "completed",
          input: {},
          content: [{ type: "text", text: "ok" }],
          metadata,
        },
        time: { created },
      },
    ],
    time: { created },
  })
}

const coverageMessage = (items: ReadonlyArray<unknown>) => toolMessage("coverage", { items })
const findingMessage = (findings: ReadonlyArray<unknown>) => toolMessage("finding", { findings })

/** A stub HttpClient whose response is chosen by matching the request URL against `routes`. */
const stubHttp = (routes: Record<string, { status: number; body: string }>): HttpClient.HttpClient =>
  HttpClient.make((request) =>
    Effect.succeed(
      HttpClientResponse.fromWeb(
        request,
        new Response(routes[request.url]?.body ?? "not found", { status: routes[request.url]?.status ?? 404 }),
      ),
    ),
  )

const confirmed = {
  id: "idor-orders",
  title: "Order API returns any user's order by ID",
  class: "IDOR",
  status: "confirmed" as const,
  evidence: "Swapped the order ID for a second account's order.",
  repro: { method: "GET" as const, url: "https://target.example/api/orders/9001" },
  expected: { status: 200, bodyContains: "victim@example.com" },
}

describe("CompletionGate", () => {
  it.effect("flags ending with nothing logged at all", () =>
    Effect.gen(function* () {
      const unresolved = yield* CompletionGate.check([], stubHttp({}))
      expect(unresolved).toEqual([{ type: "no-findings-logged" }])
    }),
  )

  it.effect("an explicit empty findings list satisfies the logging requirement", () =>
    Effect.gen(function* () {
      const messages = [findingMessage([])]
      const unresolved = yield* CompletionGate.check(messages, stubHttp({}))
      expect(unresolved).toEqual([])
    }),
  )

  it.effect("flags an untested coverage item", () =>
    Effect.gen(function* () {
      const messages = [findingMessage([]), coverageMessage([{ item: "GET /api/orders/:id", disposition: "untested" }])]
      const unresolved = yield* CompletionGate.check(messages, stubHttp({}))
      expect(unresolved).toEqual([{ type: "untested", item: "GET /api/orders/:id" }])
    }),
  )

  it.effect("only the latest coverage call counts (whole-list-replace)", () =>
    Effect.gen(function* () {
      const messages = [
        findingMessage([]),
        coverageMessage([{ item: "GET /api/orders/:id", disposition: "untested" }]),
        coverageMessage([{ item: "GET /api/orders/:id", disposition: "tested-clean" }]),
      ]
      const unresolved = yield* CompletionGate.check(messages, stubHttp({}))
      expect(unresolved).toEqual([])
    }),
  )

  it.effect("passes a confirmed finding whose reproduction holds", () =>
    Effect.gen(function* () {
      const messages = [findingMessage([confirmed])]
      const http = stubHttp({ "https://target.example/api/orders/9001": { status: 200, body: "victim@example.com" } })
      const unresolved = yield* CompletionGate.check(messages, http)
      expect(unresolved).toEqual([])
    }),
  )

  it.effect("flags a confirmed finding whose reproduction no longer holds", () =>
    Effect.gen(function* () {
      const messages = [findingMessage([confirmed])]
      const http = stubHttp({ "https://target.example/api/orders/9001": { status: 403, body: "forbidden" } })
      const unresolved = yield* CompletionGate.check(messages, http)
      expect(unresolved).toEqual([
        { type: "not-reproduced", id: "idor-orders", title: confirmed.title, reason: "expected status 200, got 403" },
      ])
    }),
  )

  it.effect("flags an access-granting finding with no coverage call after it", () =>
    Effect.gen(function* () {
      const opening = { ...confirmed, opensSurface: "reads any order, including admin-flagged accounts" }
      const messages = [findingMessage([opening])]
      const http = stubHttp({ "https://target.example/api/orders/9001": { status: 200, body: "victim@example.com" } })
      const unresolved = yield* CompletionGate.check(messages, http)
      expect(unresolved).toEqual([
        { type: "unchased-access", id: "idor-orders", title: opening.title, opensSurface: opening.opensSurface },
      ])
    }),
  )

  it.effect("clears the access-granting obligation once a later coverage call exists", () =>
    Effect.gen(function* () {
      const opening = { ...confirmed, opensSurface: "reads any order, including admin-flagged accounts" }
      const messages = [
        findingMessage([opening]),
        coverageMessage([{ item: "GET /api/admin/orders", disposition: "tested-clean" }]),
      ]
      const http = stubHttp({ "https://target.example/api/orders/9001": { status: 200, body: "victim@example.com" } })
      const unresolved = yield* CompletionGate.check(messages, http)
      expect(unresolved).toEqual([])
    }),
  )

  it.effect("does not count a coverage call before the finding as having chased it", () =>
    Effect.gen(function* () {
      const opening = { ...confirmed, opensSurface: "reads any order, including admin-flagged accounts" }
      const messages = [
        coverageMessage([{ item: "GET /api/admin/orders", disposition: "tested-clean" }]),
        findingMessage([opening]),
      ]
      const http = stubHttp({ "https://target.example/api/orders/9001": { status: 200, body: "victim@example.com" } })
      const unresolved = yield* CompletionGate.check(messages, http)
      expect(unresolved).toEqual([
        { type: "unchased-access", id: "idor-orders", title: opening.title, opensSurface: opening.opensSurface },
      ])
    }),
  )

  it.effect("describe/describeExhausted name the unresolved items", () =>
    Effect.gen(function* () {
      const unresolved: ReadonlyArray<CompletionGate.Unresolved> = [
        { type: "no-findings-logged" },
        { type: "untested", item: "GET /api/orders/:id" },
      ]
      expect(CompletionGate.describe(unresolved)).toContain("GET /api/orders/:id")
      expect(CompletionGate.describe(unresolved)).toContain("finding")
      expect(CompletionGate.describeExhausted(unresolved)).toContain("GET /api/orders/:id")
      expect(CompletionGate.describeExhausted(unresolved)).toContain("finding")
    }),
  )
})
