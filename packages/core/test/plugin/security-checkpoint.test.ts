import { expect } from "bun:test"
import { SystemPart } from "@opencode/ai"
import { Agent } from "@opencode/core/agent"
import { Plugin } from "@opencode/core/plugin"
import { PluginHooks } from "@opencode/core/plugin/hooks"
import { PluginHost } from "@opencode/core/plugin/host"
import { SecurityCheckpointPlugin } from "@opencode/core/plugin/security-checkpoint"
import { Session } from "@opencode/core/session"
import type { SessionHooks } from "@opencode/plugin/effect/session"
import { Model } from "@opencode/schema/model"
import { Provider } from "@opencode/core/provider"
import { Effect } from "effect"
import { testEffect } from "../lib/effect"
import { PluginTestLayer } from "./fixture"

const it = testEffect(PluginTestLayer)

const compactionEvent = (): SessionHooks["compaction"] => ({
  sessionID: Session.ID.make("ses_security_checkpoint"),
  agent: Agent.ID.make("build"),
  model: Model.Ref.make({ providerID: Provider.ID.make("test"), id: Model.ID.make("test-model") }),
  system: [SystemPart.make("Agent prompt"), SystemPart.make("Initial context")],
  messages: [],
  tools: {},
  options: {},
})

it.effect("inserts the attack-state checkpoint instruction right after the agent prompt on compaction", () =>
  Effect.gen(function* () {
    const plugins = yield* Plugin.Service
    const hooks = yield* PluginHooks.Service
    const pluginHost = yield* PluginHost.make(plugins)
    yield* SecurityCheckpointPlugin.Plugin.effect(pluginHost)

    const event = compactionEvent()
    yield* hooks.trigger("session", "compaction", event)

    const texts = event.system.map((part) => part.text)
    expect(texts[0]).toBe("Agent prompt")
    expect(texts[2]).toBe("Initial context")
    expect(texts.length).toBe(3)
    expect(texts[1]).toContain("## Attack State")
    expect(texts[1]).toContain("Confirmed findings")
    expect(texts[1]).toContain("Ruled out")
  }),
)
