# Changelog

## v0.5.0 - Pseudocode-only local mode

- Replaced the exposed function-analysis workflow with bounded local ASM-to-pseudo-C translation.
- Added small-context instruction chunking, strict code-only parsing and per-chunk deterministic fallback.
- Removed Function analysis, Action Lab, Feedback, Review Queue, council/profile controls and semantic summary actions from the active UI.
- Removed the right-click analysis and Analyze + Rename actions; one right-click pseudocode conversion action remains.
- Forced local provider, Single mode, zero-temperature translation, and disabled web research, semantic sidecars, auto-comments, summary popups and rename through configuration normalization.
- Added syntax coloring to the editable pseudo-C workspace and a dependency-free pseudocode-only regression test.

## v0.3.23 - Profile guardrails for game vs driver analysis

### Fixes

- Added an effective analysis-profile guard so `Driver IOCTL` cannot leak into game-dump analyses unless the target or local evidence actually looks like a Windows driver/IOCTL path.
- Plain-language summaries no longer claim “Windows driver request path” on game functions just because the global profile was left on `Driver IOCTL`.
- Generic `memcpy`/`memmove`/`RtlCopyMemory` no longer count as IOCTL read/write primitive evidence by themselves; they only contribute when paired with real driver/IRP/buffer/IOCTL cues.
- The LLM prompt now includes the requested vs effective profile and explicitly follows the effective profile when the guard downgrades a focus.
- SIMD/vector math with output writes is treated as a stat/modifier-style game-analysis clue for better plain summaries.

## v0.3.22 - Driver IOCTL profile and headless IDA actions

### Highlights

- Added `Settings > Analysis profile` with `Trainer / Modding` and `Driver IOCTL`.
- `Driver IOCTL` mode adds defensive driver audit cues for IOCTL selectors, IRP/request buffers, transfer method hints, validation gates, device strings, and memory copy/map/process primitives.
- Added a dedicated `Driver IOCTL Risk Radar` with risk score, buffer sources, validation gaps, R/W primitive indicators, safe verification steps, and copyable popup view.
- Right-click `MonsteyAI-Analyse` now works without opening the main UI; it runs through a hidden controller and shows the Simple Summary popup when done.
- Added right-click `MonsteyAI-Analyze + Rename` to analyze the focus and apply a valid suggested name from the result.
- AI comments/colors now also try to write Hex-Rays pseudocode user comments, so analysis notes can appear in pseudocode views, not only the disassembly listing.

## v0.3.21 - Clean upgrade / replacement script

### Highlights

- Added `upgrade.cmd` / `upgrade.ps1` for replacing older Monstey installs from a freshly cloned or extracted GitHub version.
- Upgrade backs up old plugin files under `~\.monstey-ai-plugin\upgrade-backups\...` before installing the new version.
- Existing `config.json` is preserved by default, so provider, model, API key, and analysis settings survive the replacement.
- Added `-ResetConfig`, `-SkipBackup`, `-InstallScope`, `-IdaPath`, and setup pass-through options for controlled upgrades on another PC.
- `install.ps1` now copies the upgrade helper into installed plugin folders and release packages.
- Improved live AI focus performance: mouse tracking is throttled, expensive line/highlight lookups are cached, the focus label avoids redundant repaints, and temporary IDA coloring updates less aggressively while following the cursor.

## v0.3.20 - Better plain summaries for render/draw functions

### Highlights

- The `Simple Summary` popup now reads raw Hex-Rays lines, assembly, strings, XREF strings, and semantic cues instead of relying only on the final AI summary.
- Added a dedicated graphics draw profile for clues such as `DrawIndexed`, draw calls, swapchains, render targets, vertex buffers, and index buffers.
- Render/draw summaries now explain in plain words that the function prepares a graphics draw request and asks the graphics system to draw part of the scene.
- The popup confidence text now cites `DrawIndexed`/graphics drawing as the strong clue when detected.

## v0.3.19 - Plain verbal summary popup

### Highlights

- Added a small automatic popup after each successful analysis with a plain-language explanation of what the function appears to do.
- The popup avoids reverse-engineering jargon and focuses on `what it does`, `why it matters`, `next move`, and confidence.
- Default language is English, with an in-popup switch to French.
- Added settings: `Verbal popup` and `Popup language`.
- The popup is generated from the existing analysis and local cues, so it does not add another LLM call.

## v0.3.18 - Evidence-specific trainer wording

### Highlights

- Removed repeated generic hook-effect fallback wording from trainer/modding analysis.
- `Hook effect` now rebuilds from concrete local cues when the model is vague: output slots, offsets, numeric ops, reader calls, mode selectors, dirty masks, bitwise ops, callers, and user hints.
- Trainer Radar filters generic observe-only text before rendering and replaces it with evidence-specific guidance.
- Prompt instructions now explicitly reject vague "call frequency / useful path" hook answers.
- Empty Radar panel fallbacks now explain what concrete evidence is missing and what to inspect next.

## v0.3.17 - Interactive XREF report navigation

### Highlights

- `XREF Evidence Map` function names and addresses are now clickable inside the analysis report.
- Clicking a caller, callee, current function, or ranked next XREF target jumps directly to that address in IDA.
- Report jumps also refresh the Monstey focus marker when focus highlighting is enabled.
- Address extraction now recognizes IDA-style names such as `sub_7FF...`, `loc_7FF...`, and `qword_7FF...` in addition to `0x...`.

## v0.3.16 - Automatic sidecar scouts

### Highlights

- Sidecar scouts can now run automatically during LLM analysis when the current context needs them.
- Auto policy detects ASM fallback, reconstructed pseudocode, skipped Hex-Rays pseudocode, high branch density, flattening hints, indirect branches/calls, and bitwise-heavy blocks.
- Automatic sidecar evidence is merged into `External Evidence Sources` before the Evidence Pack and LLM prompt are built.
- Debug Trace now shows why `auto_toolchain_scout` ran or why it was skipped.
- Final status includes sidecar timing.
- Added `Settings > Reverse Context > Sidecar scouts` to enable/disable the automation.

## v0.3.15 - Optional analysis toolchain sidecar

### Highlights

- Added a separate Python sidecar for optional heavy reverse-engineering libraries so IDAPython stays stable.
- Added sidecar library detection for Capstone, LIEF, yara-python, Unicorn, Miasm, angr, and manually installed Triton.
- Added `Toolchain Check`, `Obfuscation Scout`, and `Run Toolchain Scouts` buttons in the `Integrations` tab.
- Obfuscation Scout emits static evidence for high branch density, dispatcher/flattening shape, indirect branches, opaque predicates, bitwise mixes, and magic constants.
- Capstone, LIEF, and YARA enrich Evidence Sources automatically when installed.
- Added `scripts/setup_toolchain.ps1` plus `setup.ps1 -InstallToolchain -ToolchainTier Core|Advanced|Full`; Core installs Capstone, LIEF, yara-python, Unicorn, and Miasm.
- Added optional sidecar requirements files for core and advanced toolchains.

## v0.3.14 - ASM pseudo rebuild workflow

### Highlights

- Added a `Pseudo Rebuild` tab that captures selected/focused ASM or red code and generates approximate pseudo-C.
- Added right-click `MonsteyAI-Rebuild Pseudocode` in IDA views.
- Generated pseudo-C stays editable before analysis and remains paired with the original ASM evidence.
- `Analyze Generated Pseudo` sends the synthetic pseudocode through the normal Monstey analysis pipeline.
- Prompts now tell the model that reconstructed pseudocode is approximate and must be verified against ASM addresses.
- Data/string selections are warned as data-like instead of being silently treated as executable code.

## v0.3.13 - Pleasant workflow pass

### Highlights

- Added a compact animated analysis pipeline in the Function tab.
- Added non-intrusive status toasts for completed actions, errors, copies, jumps, and applies.
- Added a persistent `Review Queue` tab for Monstey review marks.
- `Mark Review` now writes into IDA and persists the mark in the per-dump Process Map.
- Review Queue supports refresh, jump, copy, remove, and clear.
- Process Map now counts review marks.

## v0.3.12 - LordMonstey Made + IDA symbiote pass

### Highlights

- Public name aligned to `MonsteyAI-IDA-plugin`.
- Added the `LordMonstey Made That` opening animation inside the IDA panel.
- Added permanent `LordMonstey Made` branding in the panel header.
- Added `Mark Review`, a direct IDA interaction that comments and colors the current AI focus as a review point.
- Added a public IDA screenshot to the README.
- Added `docs/SYMBIOTE_ROADMAP.md` with the next high-impact IDA interaction ideas.

## v0.3.11 - Plug-and-play public release

First GitHub-ready release of Monstey-AI-plugin.

### Highlights

- Plug-and-play Windows setup through `setup.cmd` / `setup.ps1`.
- Local-first LLM workflow for Ollama, LM Studio, vLLM, or any OpenAI-compatible endpoint.
- Optional Gemini hosted provider through Google's OpenAI-compatible API.
- IDA focus tracking, focus lock, red-region ASM fallback, and right-click analysis action.
- Evidence Pack and context-only Council scouts for XREF/caller/callee/string evidence.
- Trainer Radar for hook usefulness, expected hook effect, log-first fields, and validation experiments.
- Action Lab with MinHook/call scaffold prompting.
- Pseudo Diff for comparing old/new Hex-Rays pseudocode across game versions.
- Static evidence imports for diffing, capa/YARA-style findings, signatures, structures, and analyst notes.
- Debug Trace popup and environment diagnostic script for support.
- GitHub-ready issue templates, CI, security policy, contribution guide, and release packaging.

### Validation

- PowerShell setup dry-run.
- PowerShell script parse checks.
- Python compile check for the plugin package.
- Release zip packaging with cache/binary exclusions.
