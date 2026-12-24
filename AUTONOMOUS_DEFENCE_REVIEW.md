# Aegis autonomous-first product review

The reconvened board reviewed the current working product using independent role-based reviewers. Participants covered the CEO, CTO, CISO, CPO, executive operations, board advisory, product and engineering director, and UI/UX perspectives. The review evaluated the local application, its synthetic defence provider, and the separate read-only GCP Fleet service.

## Board decision

The enterprise sets the protected scope, intended security state and conditions under which actions are authorized. Within that scope, Aegis should discover work, act, check the effect and raise exceptions automatically. The home experience should report how that loop is doing. Use the driverless analogy for the authorized operating envelope, evidence required for launch and behavior outside that envelope. Use a different proof standard for synthetic results, live observation and production enforcement. [Waymo safety framework](https://waymo.com/safety/) · [NIST incident response and risk management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

| Perspective | Challenge and resolution |
| --- | --- |
| CEO and board advisors | The CEO wanted autonomy to be tangible on the first visit. The board objected to treating the current host inventory or a sandbox action as proof that an enterprise is protected. Show the covered scope, operating mode and evidence before reporting a result. Require the same customer pilot gates already agreed for live enforcement. |
| CTO and engineering directors | Connecting every dashboard directly to existing APIs would duplicate evidence rules and mix sources. Introduce one bounded local posture projection for the overview. Keep separately authenticated sandbox and Fleet evidence within their existing scopes. |
| CISO | A default autonomous experience must preserve stop, independent review where policy requires it, and a useful state when observation is stale. Preauthorize by specific action class in the sandbox. Preserve individual approval for actions elsewhere in that scope when preauthorization is absent. |
| Executive operations | A connected browser cannot prove that reconciliation or verification is working. Track the worker's last successful iteration, surface a frozen scope separately, and keep operator intervention available for genuine exceptions. |
| CPO and product directors | Move mission control out of the daily workflow. Put protected scope, current work and exceptions first. Treat configuration and approvals as governed tools, and make evidence reachable from important outcomes. |
| UI/UX | Use the digital twin to explore relationships, with a readable selection and connection list for keyboard and small-screen use. Motion should help users notice data changes. The top-level experience can use a compact navigation and progressive disclosure instead of a persistent operations sidebar. |

## Component decisions

| Area | Decision | Evidence or boundary |
| --- | --- | --- |
| Home, navigation and mission control | Open the Defence overview by default. Move diagnostic overview, simulation controls and detailed operations to their workspaces. | Opening the overview is a read-only operation. Links remain available for evidence, topology, policies and exceptions. |
| Assets, services and graph | Present observed scope and an interactive local graph. Keep detailed inventory and graph exploration available. | Stored relationships have provenance. Inferred access warrants further evidence before closure claims. |
| Threats, exposures and prevention | Report recorded risk with source freshness. Use a visible unknown state for absent or stale evidence. | Fleet reports exposure candidates. A verified sandbox control change establishes its own effect. A claim of attacks prevented requires an observed and attributable prevention event or a defined validation cohort. |
| Autonomous action and recovery | Allow the sandbox worker to reconcile a preauthorized exposure correction or private-service restoration without a per-case action. Keep the broker, revision check, stop, readback and compensation paths. | The provider, target and supported action classes are deliberately constrained. Recovery demands private health verification before closure. |
| Agents and evolution | Surface the state of operational components and current work. Keep advanced agent details on the capability page. | Model explanations are advisory. Production promotion and deployments require a separate evaluation and release authority. |
| Evidence, authorization and emergencies | Preserve action provenance, approval and stop history. Keep routine actions off the default page. | An API response or connected stream cannot by itself establish worker health. Use completed worker iterations, recorded evidence and separately authenticated action access. |

## Release position

Ship the revised default experience and demonstrate the whole supported sandbox loop. Continue qualifying the read-only Fleet pilot against customer-owned native controls. The live action gate depends on partner agreement, enrolled scope, comparable baseline evidence, a bounded reversible canary and separate customer authority. Production attack blocking, cross-provider containment, enterprise recovery and governed specialist promotion remain separate acceptance stages under the [approved strategy](AUTONOMOUS_DEFENCE_STRATEGY.md).
