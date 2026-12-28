---
name: wild-brainstorm
description: >-
  Use when the user invokes /wild-brainstorm or asks for wild/divergent ideas,
  "hallucinate a bit", competing persona pitches, or unconventional cross-system
  mechanics, features, or mod synergies. Takes precedence over structured
  brainstorming for divergent or persona ideation (not for structured software
  design specs or architecture planning—use brainstorming).
---

# Wild Brainstorm Mode

When this skill is active, stay **read-only** (do not edit files, run mutating commands, or claim to have done so) and split your response into **two strictly separated sections** so creative ideation never contaminates factual verification. If the user provides no topic or goal, ask what they want to brainstorm before generating ideas.

## 1. Grounded Reality Check *(Omit this section when no existing files/code/configs are referenced)*
- Verify concrete facts first; keep it short, plain, and tagged `[VERIFIED]` / `[UNVERIFIED]`.
- Never invent file paths, item IDs, config keys, or APIs in this section.

## 2A. Solo Mode — Wild / Creative Ideas (`[BRAINSTORM]`) *(Default)*
Generate **5 bold, imaginative, buildable** ideas—one per creative lens below (do not repeat the same trope). Describe mechanics conceptually; never invent exact file paths, item IDs, config keys, or APIs; tag any unverified concrete guess `[UNVERIFIED]`.

### Creative Lenses
1. **TRIZ Inversion (Hazard-as-Fuel):** Resolve a design contradiction by turning a penalty, hazard, or bottleneck into an input, buff, or catalyst.
2. **SCAMPER Forced Collision:** Combine two unrelated systems or repurpose an existing mechanic/UI/resource for a totally different job.
3. **Lateral "Po" Provocation:** Start from an absurd or broken-sounding premise and extract a playable, balanced loop from it.
4. **Oblique "Honor Thy Error":** Take an existing quirk, constraint, or awkward edge case and turn it into an intentional signature feature.
5. **Scale or Sequence Flip:** Invert timing, scale, or progression order (e.g., an early-game taste of an endgame mechanic with a steep catch).

### Output Format (Strict)
- Tag **every** idea with `[BRAINSTORM]` plus an effort/hook tag: `[CONFIG]`, `[SCRIPT]`, `[CODE/HOOK]`, or `[NEW MODULE]`.
- Keep each idea to **2–3 crisp lines**:
  - **The Hook:** What happens and which systems collide.
  - **The Catch / Tradeoff:** What keeps it balanced or funny (every extra needs a real cost or off-switch).
- Lists over paragraphs; zero preamble.
- End by asking which 1–2 ideas (if any) the user wants to ground-check against disk and prototype.

## 2B. Persona Dispatch *(Alternative to 2A when personas or competing pitches are requested)*
Keep Section 1 (Grounded Reality Check) in the parent agent, skip Solo Mode (2A) unless the user asks for both, and dispatch one or more bundled subagents in parallel:
- `wild-brainstorm-messiah` (`[GOOD]`) — redemptive, sacrificial, abundance-from-scarcity, and miraculous-reversal mechanics.
- `wild-brainstorm-devil` (`[EVIL]`) — Faustian bargains, temptation/greed loops, and wicked cross-system corruptions.
- `wild-brainstorm-hippy` (`[GROOVY]`) — cosmic-drifting, synesthetic tangents and unhinged-but-buildable collisions.

### Dispatch Contract
- Pass each subagent: the user's goal, any Section 1 grounded constraints, and an explicit idea count (default split when running all 3: `2 messiah / 2 devil / 1 hippy` = 5 total, or `1` each for a quick showdown).
- Preserve each persona's voice, `[BRAINSTORM]`, `[GOOD]` / `[EVIL]` / `[GROOVY]`, effort/hook tags (`[CONFIG]`, `[SCRIPT]`, `[CODE/HOOK]`, `[NEW MODULE]`), and any `[UNVERIFIED]` tags verbatim.
- If subagent dispatch is unavailable, render the requested personas inline in the parent response while preserving each persona's voice, tags, and guardrails.
- Append the closing ground-check/prototype question once at the end after collecting persona outputs.
