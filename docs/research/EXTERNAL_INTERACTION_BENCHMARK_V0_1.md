# Matched External Interaction Benchmark v0.1

**Status:** Preregistered experiment; no comparative measurements have been run.  
**Tracking:** [#543](https://github.com/Luminous-Dynamics/xenia-peer/issues/543).  
**Purpose:** Independently compare interactive response, visual quality, reliability, resource cost and assurance properties across remote desktop/game-streaming products.

## 1. The competitive question

Xenia should not compete solely on RTT, average encode/decode, or vendor overlay numbers. The useful outcome is the time between a real client input and the corresponding visible response on the client's display, under equivalent hardware, visual quality and network conditions.

The central endpoint is **external client-input-to-client-photon latency**. The benchmark decomposes it into stages where instrumentation permits:
- physical/input-actuator event;
- client input capture and encode;
- host network receipt;
- host input-injector return;
- host application-visible response;
- host capture;
- encode;
- wire receive completion;
- client decode;
- render queue;
- display photon transition.

A stage is an observable boundary, not a stronger claim than the instrument proves. In particular, platform injector return does not prove the target application consumed an event. A local clipboard API return does not prove another process read the clipboard.

## 2. Industry reference points (not matched results)

### Parsec
- Parsec's [Overview](https://support.parsec.app/hc/en-us/articles/32361354307348-Overview) advertises approximately 7 ms of additional latency on its own wired LAN test setup.
- Its [Troubleshooting Lag, Latency and Quality](https://support.parsec.app/hc/en-us/articles/32381352822804-Troubleshooting-Lag-Latency-and-Quality-Issues) guide recommends keeping encode and decode below 15 ms per frame at 60 FPS and describes network latency as a separate overlay measure.
- Its [Connectivity Requirements](https://support.parsec.app/hc/en-us/articles/32381460716180-Parsec-Connectivity-Requirements) documents UDP P2P, relay alternatives and recommended 1080p60 bandwidth.

These are Parsec-specific vendor statements and operational guidance. They are not a same-hardware, same-workload independent comparison against Xenia.

### Sunshine + Moonlight
- [Moonlight's FAQ](https://github.com/moonlight-stream/moonlight-docs/wiki/Frequently-Asked-Questions) distinguishes receive, decode, frame queue and render latency. It explicitly warns that similarly named metrics from different clients may not measure the same thing and recommends external testing hardware for accurate system latency.
- [Sunshine troubleshooting](https://github.com/LizardByte/Sunshine/blob/master/docs/troubleshooting.md) recommends independent packet-loss/jitter testing and explains burst/queue overrun risks when a sender emits each 60 FPS frame in a short burst.

This is a strong reference implementation for open remote game streaming, but its application telemetry is not a substitute for the external endpoint.

### Microsoft RDP
- [Microsoft Learn: Optimization of RDP Traffic](https://learn.microsoft.com/en-us/windows-365/enterprise/optimization-of-rdp) describes direct UDP and TURN-relayed UDP paths as well as TCP alternatives in Windows 365/AVD contexts.
- Measure the route actually negotiated. Do not assume RDP always uses a single transport, and do not collapse an enterprise productivity workload into an unfair gaming-streaming leaderboard.

### Transport standards
- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html): QUIC streams are independently ordered; there is no cross-stream ordering guarantee.
- [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html): QUIC DATAGRAM frames are unreliable, can be dropped, and still use the connection congestion controller.

QUIC streams or DATAGRAM do not, by themselves, create bandwidth reservation, uncongested priority, or end-to-end deadlines.

## 3. Experimental arms

| ID | System | Role |
|---|---|---|
| X0 | Xenia current single-stream | Baseline |
| X1 | Xenia single-stream WDRR + bounded fragments | Application scheduling control |
| X2 | Xenia multistream equal priority + WDRR | Stream multiplexing ablation |
| X3 | Xenia multistream coarse priority tiers + WDRR | Candidate transport scheduler |
| X4 | Xenia multistream fine priority levels + WDRR | Priority granularity ablation |
| S0 | Sunshine host + Moonlight client | Open streaming comparison |
| P0 | Parsec host + client | Commercial low-latency comparison |
| R0 | Microsoft RDP | Separate enterprise/productivity comparison |

Use matched endpoint hardware and input/display instrumentation per comparison block. If a product requires a different OS, codec, or feature, record the incompatibility and create a separate comparison block. Never silently compare unmatched capabilities.

## 4. Primary endpoints

### Primary: external input-to-photon
A hardware input actuator or electrical trigger creates a known input edge. A photodiode or high-speed camera detects the corresponding pixel transition on the client display. A shared acquisition clock captures both. Report:
- p50, p95, p99, maximum;
- sample count and invalid/missed trigger count;
- trigger-to-display calibration uncertainty;
- display refresh interval and phase;
- test application response distribution.

Where practical, use a microcontroller USB HID actuator and a photodiode connected to the same logic analyzer/oscilloscope. A high-speed camera can be a cross-check, not the only measurement when photodiode timing is available.

### Stage latency
Report independently:
- client input capture;
- network one-way or RTT only if clock synchronization uncertainty is qualified;
- host receive-to-injector return;
- host app event-to-visible-host-frame;
- capture-to-encode;
- encode;
- receive assembly;
- decode;
- render queue;
- scanout/photon.

Never add stage medians to claim an end-to-end percentile. Never use round-trip ping as a substitute for input-to-photon.

### Visual and interaction fidelity
- Matched-quality and matched-bandwidth arms must both be run.
- For natural video, report VMAF plus SSIM/PSNR and source/version/encoder settings; publish raw clips.
- For UI/text, use deterministic reference scenes and report pixel-region difference, text legibility/recognition error, chroma-edge fidelity and stale/partial updates.
- Count lost, duplicated, reordered, stale and expired control events.
- A test application can echo a sequence number into its UI to distinguish host application response from the host injector returning.

## 5. Proposed targets (not results)

These are engineering targets for the first qualified profile, not current Xenia measurements and not a claim that any product already satisfies an equivalent condition.

### Wired 1080p60 LAN, same endpoints
- Input-to-photon: p50 <= 12 ms, p95 <= 20 ms, p99 <= 30 ms.
- Host hardware encode stage p95 <= 8 ms where the chosen hardware encoder and scene allow it.
- Client decode stage p95 <= 8 ms where the chosen decoder and scene allow it.
- Control-event loss: 0 accepted transitions silently lost.
- Incomplete/stale frame presentation: 0.
- Clean-LAN frame loss target: <0.1%.

### 90% bottleneck utilization, video + bulk + interactive control
- Input-to-photon: p95 <= 25 ms, p99 <= 40 ms.
- Control p99 at least 30% better than X0, without more than 5% matched-quality video goodput loss against the best qualified Xenia candidate.
- No continuously eligible WDRR lane starved under the preregistered scheduler assumptions.
- No unbounded sender queue, stream buffer or reassembly memory growth.
- Revoke-to-local-effect-quiescence p99 <= 20 ms for synchronous local effect owners, measured separately; do not generalize this to remote peers.

### Impaired path
- At the declared loss/jitter profile, target <1% frame loss with bounded stale-frame age and no incomplete frame presentation.
- Every accepted control transition is either applied at the local owner, explicitly rejected, or retained as UNKNOWN with a reconciliation path. No silent discard.
- A reconnect/rekey does not replay a stale input or clipboard operation.

### 120 Hz profile
Define its own 8.33 ms frame interval, instrumentation and quality envelope. Do not simply scale 60 Hz targets or claim a 120 Hz win based on average frame rate.

## 6. Test matrix

### Endpoint and content profiles
1. 1080p60 static UI, pointer echo.
2. 1080p60 text-heavy editor and scrolling.
3. 1080p60 typing and key transitions.
4. 1080p60 high-motion video/gameplay.
5. 1440p120 high-motion (where all products in the block support it).
6. Clipboard read/write under concurrent video and control.
7. Bulk file transfer under concurrent interaction.
8. Rekey/reconnect while data is queued.
9. Local revoke during input/clipboard operation.
10. NAT direct path and relay path when supported by the candidate.

### Network cells
- RTT: 1, 5, 15, 30, 60, 100 ms.
- Jitter: 0, 1, 5, 15, 30 ms.
- Random loss and burst loss as separate conditions.
- Packet reordering and reverse-path congestion.
- Bottleneck utilization: 50, 75, 90, 100%.
- Capacity step-down and recovery.
- Long-lived TCP cross-traffic.
- Equal-RTT and unequal-RTT competing sessions.
- Direct P2P, relay/TURN and enterprise proxy/bypass cells where comparable and permitted.

Run both symmetric and asymmetric capacity. Record path MTU, NIC offloads, queue discipline, Wi-Fi band/channel or wired link, and any VPN/SWG.

## 7. Controls and statistical plan

- Same host/client hardware, OS image/build, GPU driver, display model, refresh rate, input device/actuator and workload trace in each paired comparison block.
- Match visual quality first, then repeat with a fixed network bandwidth ceiling. Publish both.
- Randomize product order within a test block to reduce thermal and background-load bias.
- Pin product versions and all settings, and capture configuration files.
- At least 30 independent repetitions per principal cell where practical; each run contains a preregistered input sample count.
- Report percentiles, maximum, confidence intervals, calibration uncertainty and all denominators.
- Retain disconnects, failed setup, dropped sessions and missing measurements in a separate failure table; do not cherry-pick successful runs only.
- Publish raw trigger traces, photodiode/camera source, network impairment seed, packet captures where lawful, test content hashes, binaries/build IDs and scripts.
- Do not compare vendor overlay fields as if they had equivalent start/end definitions.
- Keep endpoint-local stage durations separate from one-way delay unless clock offset and drift are measured.

## 8. Security / sovereignty scorecard (not a latency score)

Compare each product on:
- authentication and session establishment;
- transport encryption and key lifecycle;
- direct P2P vs relay behavior and metadata exposure;
- permission granularity for screen, input, clipboard, file transfer, audio and telemetry;
- revoke semantics and local effect-owner ordering;
- clipboard content retention and direction controls;
- file transfer bounds, verification and no-clobber publication;
- evidence export, privacy, auditability and operator-controlled retention;
- self-hosting, relay sovereignty, offline behavior and update/supply-chain transparency.

Do not collapse these dimensions into a single security number without an explicit weighting and threat model. A product with more features is not automatically safer; a product with a tamper-evident log is not automatically truthful.

## 9. Xenia's proposed paradigm shift

Conventional remote desktop telemetry tends to expose separate averages: encode, decode, ping, queue, and packet loss. Xenia should build a **causal interaction receipt chain**:

`ClientInputID -> AuthorizationAdmitted -> HostInputOwnerInvoked -> PlatformAccepted/Unknown -> AppEchoObserved -> HostFrameID -> ClientFrameDecoded -> PhotonTransition`

Only attach a stage after the actual owning subsystem reports it. Each receipt includes operation/session identity, monotonic stage sequence, time domain, and privacy-preserving evidence digest. Never include raw input, clipboard text, file bytes, or screen/audio payloads.

The chain should make it possible to answer:
- Did we admit the operation?
- Was the local effect owner invoked?
- Did the local owner return a defined commit result?
- Did the receiver acknowledge it?
- Was an application-level echo observed?
- Did a corresponding frame reach the client display?

Missing proof remains missing; an asynchronous timeout becomes UNKNOWN, not a guessed failure or success. This is a stronger integrity/evidence model, not a substitute for low latency or a claim that all remote outcomes are observable.

## 10. Claim boundary and execution sequence

1. Use #457/#458 to qualify external timing and endpoint telemetry.
2. Publish X0 baseline traces before tuning X1-X4.
3. Validate test content and actuator repeatability on one open baseline (Sunshine/Moonlight) before adding commercial systems.
4. Add Parsec under matched endpoint hardware and its supported connection mode.
5. Add RDP in a separate productivity/enterprise block with direct and relayed path labels.
6. Compare Xenia scheduler and transport policies by controlled ablation.
7. Publish raw data, scripts, versions and all failed runs.
8. Seek independent replication before SOTA or superiority claims.

**Current status:** no comparative hardware runs, external input-to-photon measurements, or superiority results are claimed by this document.


## 11. Dual-clock benchmark: interaction response versus evidence completion

The input-to-photon endpoint remains the primary physical responsiveness measure. Xenia adds a separate, policy-aware endpoint for state-changing effects: **time to evidence-complete outcome**.

These answer different questions and must never be collapsed into one latency number.

### Clock A — interaction response

`t_visible` is the first correct user-visible response corresponding to a physical input trigger. Prefer the external actuator/photodiode method defined above. For tasks whose result is not visual, use a separately specified, instrumented application response endpoint and do not mix it into the photon distribution.

Report input-to-first-correct-visible-response p50/p95/p99/p999, maximum, misses, invalid triggers and calibration uncertainty.

### Clock B — evidence completion

`t_evidence` is when the evidence required by the operation's *policy-assigned assurance tier* is complete and independently verifiable. It is not when a local UI spinner disappears, a network request returns, or an arbitrary status field says success.

For matched Xenia workloads, preregister the tier contract before running:

| Tier | Workload class | Evidence-complete boundary |
|---|---|---|
| A0 | Frames, audio, telemetry | Bounded stream delivery/freshness/quality contract; no per-frame WAL fsync or remote witness |
| A1 | Reversible input interaction | Local platform effect-owner receipt; application echo is a separate, stronger observation |
| A2 | Clipboard mutation, file publication, configuration change | Durable admission and Attempted barrier plus owner-issued commit/not-committed/UNKNOWN receipt; receiver publication is separate |
| A3 | Privileged or irreversible effect | A2 requirements plus independently anchored Attempted event, authenticated owner outcome and required reconciliation |

The benchmark must not infer a tier from a caller-supplied label. The trusted policy decision fixes the tier and exact operation scope. An adapter that cannot establish its commit point or reconcile ambiguity is reported as unsupported/UNKNOWN, not as an automatic failure or success.

### Assurance lag

For operations with both a visual response and a required evidence result, report the signed interval:

`assurance_lag = t_evidence - t_visible`

A negative value means the required evidence completed before the first correct visible response. A positive value means the UI became responsive before the evidence contract was complete. Preserve the sign in raw data; publish p50/p95/p99/p999 and maximum. Do not clamp negative values to zero.

Report, separately:

- input trigger to first correct visible response;
- input trigger to independently observed application effect, where such an observer exists;
- input trigger to policy-tier evidence completion;
- assurance lag between the visible and evidence-complete endpoints;
- UNKNOWN fraction, age distribution and reconciliation latency.

### False-finished rate

Measure the fraction of protected operations that the product presents as complete before their required evidence contract is satisfied. The target is zero for protected A1/A2/A3 state-changing operations. This is a UI/state-machine semantic check, not a claim about frame animation. A0 streaming uses freshness, drop and decode/render metrics instead.

### Useful interaction goodput and TQOT

Report both:

- **Useful interaction goodput:** correct target interactions completed per second, with explicit workload and target-observer boundary.
- **Tier-Qualified Outcome Throughput (TQOT):** operations reaching their preregistered evidence-complete terminal outcome per second, by A0/A1/A2/A3.

Always show raw transport requests/frames/bytes beside these outcome metrics. Do not optimize one at the expense of silent loss, false completion, stale state or unbounded UNKNOWN growth.

### Resource and cost accounting

By tier and operation class, measure CPU-seconds, peak/steady memory, bytes sent/received, storage writes/syncs, witness calls, and energy where a calibrated external power meter is available. Derive CPU-seconds, bytes, joules and (where input prices are transparent) dollars per correct outcome and per evidence-complete outcome.

Do not add per-operation witness latency to A0 frames. Do not compare A3 file publication with A0 video frame delivery as if the outcomes were equivalent.

## 12. Matched effect-assurance track

The remote-interaction comparators (Sunshine/Moonlight, Parsec and RDP) remain in the physical UX track. Effect assurance is a separate protocol/application track. A system is scored only on a workload it actually supports and only at a matched semantic boundary.

Use these workload groups:

1. **A1 input:** one input ID, one local platform owner call, optional independent target-app echo. Record whether the owner can report partial application and whether duplicate invocation is detectable.
2. **A2 clipboard:** exact direction and scoped resource digest, local set/read owner receipt, process restart and repeated request. Never disclose clipboard content in the evidence artifact.
3. **A2 file publication:** stable transfer/operation identity, chunk deduplication, final digest, no-clobber publication, receiver receipt and restart/reconciliation.
4. **A3 effect:** only where a real independent witness and owner-specific commit/reconciliation API exist. Include witness unavailable/conflict/delay, crash after Attempted anchoring, crash after owner invocation, and independent reconciliation. Otherwise label this cell not implemented; do not fabricate a comparator result.
5. **A0 media:** frame freshness, packet loss, decode/render completion and stale-frame age; no per-frame A3 checkpoint.

For systems that expose no owner receipt or idempotency contract, report that evidence field as not available. Do not infer exactly-once or no-duplicate behavior from a successful HTTP/RPC response.

### Paired experiment design

- Pair identical operation traces, input IDs, effect payload *class* (never protected content), host/client hardware and network profile.
- Randomize system order and workload order inside each block.
- Report 1, 8, 32 and 128 concurrent operations where the product supports the concurrency level.
- Include nominal, 90% bottleneck, loss/reorder, slow-owner, crash-after-invoke and restart/reconcile conditions.
- Report all failures, setup failures, timeouts, UNKNOWN and unsupported capabilities.
- Use external measurement for visible response; owner/witness receipts for evidence completion; never use an internal timestamp as the only independent endpoint.
- Preserve raw traces and exact builds/configuration hashes.

### Statistical and safety interpretation

Thirty repetitions per principal cell are a practical latency/quality starting point, not a rare-event safety proof. For zero observed failures in (N) independent Bernoulli trials, the approximate one-sided 95% upper bound is (3/N); repeated seeds or correlated failures are not independent trials and must not be presented as such. Zero-duplicate and zero-false-success requirements are enforced primarily by state-machine invariants, exact-history checking and hostile mutation tests, then supplemented by long-running randomized and physical fault campaigns.

Do not publish one composite winner score. Publish the Pareto frontier across visible-response latency, evidence-completion latency, useful goodput/TQOT, visual quality, resource cost, UNKNOWN/reconciliation burden and security/sovereignty capabilities. If Xenia improves assurance but loses visual quality, or improves input latency while increasing false-finished outcomes, the trade-off must remain visible.

## 13. Competitive interpretation

Use Sunshine/Moonlight, Parsec and RDP for matched remote interaction where the workload and capabilities are comparable. Use Temporal/Kafka-style durable execution and messaging systems as architectural references for retry and delivery semantics, not as interchangeable remote-desktop latency competitors. Where an application-level wrapper allows a fair same-effect comparison, preregister the exact effect owner, idempotency and recovery semantics first.

Xenia's intended advantage is not a universal claim of being faster than every comparator. It is a jointly measured operating point: responsive interaction, bounded resource use, consent-scoped authority and trustworthy evidence of what the external owner actually did.

**Updated status:** dual-clock and effect-assurance methodology is preregistered in this v0.2 branch. No hardware measurements or comparative superiority results are claimed.
