export * as CompletionGate from "./completion-gate.js"

import { Duration, Effect, Schema } from "effect"
import { HttpClient, HttpClientRequest } from "effect/http"
import { collectBoundedResponseBody } from "../../tool/http-body.js"
import { CoverageTool } from "../../tool/plugin/security/coverage.js"
import { FindingTool } from "../../tool/plugin/security/finding.js"
import type { SessionMessage } from "../message.js"

/** Forced continuations after an unresolved gate, past which the session is let go idle with a warning instead. */
export const MAX_REJECTIONS = 3

const REPLAY_MAX_RESPONSE_BYTES = 10_000_000
const REPLAY_TIMEOUT_SECONDS = 30

export type Unresolved =
  | { readonly type: "no-findings-logged" }
  | { readonly type: "untested"; readonly item: string }
  | { readonly type: "not-reproduced"; readonly id: string; readonly title: string; readonly reason: string }
  | { readonly type: "unchased-access"; readonly id: string; readonly title: string; readonly opensSurface: string }

const CoverageItems = Schema.Array(CoverageTool.Info)
const Findings = Schema.Array(FindingTool.Info)

/**
 * The attack-surface and findings ledgers are whole-list-replace tools (like `todowrite`): the latest completed
 * call to each names the current state. Walked forward so "latest" is just "last seen", and every `coverage` call's
 * position is kept too, since a finding that opens new access is only chased if some later `coverage` call exists -
 * not just any coverage call ever.
 */
const ledgers = (messages: ReadonlyArray<SessionMessage.Info>) => {
  let coverage: ReadonlyArray<CoverageTool.Info> | undefined
  let findings: ReadonlyArray<FindingTool.Info> | undefined
  const coveragePositions: number[] = []
  const openedAt = new Map<string, number>()

  messages.forEach((message, position) => {
    if (message.type !== "assistant") return
    for (const part of message.content) {
      if (part.type !== "tool" || part.state.status !== "completed") continue
      if (part.name === CoverageTool.name) {
        const decoded = Schema.decodeUnknownOption(CoverageItems)(part.state.metadata?.items)
        if (decoded._tag === "Some") {
          coverage = decoded.value
          coveragePositions.push(position)
        }
      }
      if (part.name === FindingTool.name) {
        const decoded = Schema.decodeUnknownOption(Findings)(part.state.metadata?.findings)
        if (decoded._tag !== "Some") continue
        findings = decoded.value
        for (const finding of findings) {
          if (finding.status === "confirmed" && finding.opensSurface && !openedAt.has(finding.id))
            openedAt.set(finding.id, position)
        }
      }
    }
  })

  return { coverage, findings, coveragePositions, openedAt }
}

/**
 * What the completion gate still has open: no findings logged at all, untested surface, confirmed findings that no
 * longer reproduce, and access-granting findings with no `coverage` call after them. This instrumentation is
 * mandatory, not opt-in - an assessment that never called `finding`, even to log an explicit empty list, is itself
 * unresolved, since "I'm done" with nothing recorded to back it is exactly the unverified claim this gate exists to
 * catch.
 */
export const check = (messages: ReadonlyArray<SessionMessage.Info>, http: HttpClient.HttpClient) =>
  Effect.gen(function* () {
    const { coverage, findings, coveragePositions, openedAt } = ledgers(messages)

    const unresolved: Unresolved[] = []
    if (findings === undefined) unresolved.push({ type: "no-findings-logged" })

    for (const item of coverage ?? []) {
      if (item.disposition === "untested") unresolved.push({ type: "untested", item: item.item })
    }

    for (const finding of findings ?? []) {
      if (finding.status !== "confirmed" || !finding.repro || !finding.expected) continue
      const reason = yield* replay(http, finding.repro, finding.expected)
      if (reason) unresolved.push({ type: "not-reproduced", id: finding.id, title: finding.title, reason })
    }

    for (const [id, position] of openedAt) {
      if (coveragePositions.some((coveragePosition) => coveragePosition > position)) continue
      const finding = findings?.find((candidate) => candidate.id === id)
      if (finding) unresolved.push({ type: "unchased-access", id, title: finding.title, opensSurface: finding.opensSurface! })
    }

    return unresolved
  })

const replay = (http: HttpClient.HttpClient, repro: FindingTool.Repro, expected: FindingTool.Expected) =>
  Effect.gen(function* () {
    let request = HttpClientRequest.make(repro.method)(repro.url)
    if (repro.headers) request = HttpClientRequest.setHeaders(request, repro.headers)
    if (repro.body) request = HttpClientRequest.bodyText(request, repro.body)

    const started = Date.now()
    const response = yield* http.execute(request).pipe(
      Effect.timeoutOrElse({
        duration: Duration.seconds(REPLAY_TIMEOUT_SECONDS),
        orElse: () => Effect.fail(new Error("reproduction request timed out")),
      }),
    )
    const bytes = yield* collectBoundedResponseBody(
      response,
      REPLAY_MAX_RESPONSE_BYTES,
      () => new Error("reproduction response exceeded the replay size limit"),
    )
    const elapsed = Date.now() - started
    const body = new TextDecoder().decode(bytes)

    if (expected.status !== undefined && response.status !== expected.status)
      return `expected status ${expected.status}, got ${response.status}`
    if (expected.bodyContains !== undefined && !body.includes(expected.bodyContains))
      return `expected the response body to contain ${JSON.stringify(expected.bodyContains)}`
    if (expected.bodyExcludes !== undefined && body.includes(expected.bodyExcludes))
      return `the response body still contains ${JSON.stringify(expected.bodyExcludes)}, which the finding says should be excluded`
    if (expected.minMillis !== undefined && elapsed < expected.minMillis)
      return `expected the response to take at least ${expected.minMillis}ms, took ${elapsed}ms`
    return undefined
  }).pipe(
    Effect.catch((error: unknown) =>
      Effect.succeed(`reproduction request failed: ${error instanceof Error ? error.message : String(error)}`),
    ),
  )

/** The synthetic continuation text naming exactly what the gate still has open. */
export const describe = (unresolved: ReadonlyArray<Unresolved>) => {
  const lines = unresolved.map((item) => {
    if (item.type === "no-findings-logged")
      return `- No findings have been logged with the \`finding\` tool. Before ending, record the outcome - even if nothing was confirmed, log what you tried and why each candidate is a hypothesis or blocked, or log an explicit empty list if you truly found nothing to report. A claim of success or completion with nothing recorded to back it is not acceptable.`
    if (item.type === "untested") return `- Untested surface item still in the coverage ledger: "${item.item}". Test it, or update its disposition.`
    if (item.type === "not-reproduced")
      return `- Finding "${item.id}" (${item.title}) is marked confirmed but its reproduction no longer holds: ${item.reason}. Re-verify it, fix the repro/expected, or change its status.`
    return `- Finding "${item.id}" (${item.title}) opens new access ("${item.opensSurface}") with no follow-up \`coverage\` entry since then. Investigate that surface, or clear \`opensSurface\` if there's genuinely nothing more to chase.`
  })
  return [
    "CRITICAL - COMPLETION GATE: the assessment is not done yet.",
    "Before ending this assessment, resolve the following:",
    ...lines,
  ].join("\n")
}

export const describeExhausted = (unresolved: ReadonlyArray<Unresolved>) =>
  [
    `The completion gate pushed back ${MAX_REJECTIONS} times and is letting the assessment end anyway. The following is still unresolved - say so plainly in your final report rather than presenting the assessment as complete:`,
    ...unresolved.map((item) =>
      item.type === "no-findings-logged"
        ? `- No findings were ever logged with the \`finding\` tool - nothing here is backed by recorded, reproducible evidence`
        : item.type === "untested"
          ? `- Untested: "${item.item}"`
          : item.type === "not-reproduced"
            ? `- Finding "${item.id}" does not currently reproduce: ${item.reason}`
            : `- Finding "${item.id}" opens access ("${item.opensSurface}") that was never chased`,
    ),
  ].join("\n")
