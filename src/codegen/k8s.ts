/**
 * Kubernetes-node codegen (TDS sections 4.4, 6.3, 7.3.2) — node agents,
 * wazuh-manager 4.14.6 schema (issue #42 fix).
 *
 * K8s nodes run the Linux agent and share the Linux variant band (TDS 6.1),
 * so this bundle composes the shared Linux building blocks and adds the
 * attribution layer:
 *
 *   - wazuh/audit/sbob/<name>.rules        Mode A exe-scoped audit keys
 *                                          (attribution tier 2, TDS 6.3)
 *   - wazuh/agent-conf/sbob/<name>-k8s.xml  docker-listener wodle (TDS 4.4)
 *   - wazuh/decoders/sbob/<name>-k8s.xml    config-check decoder ONLY —
 *                                          NO cgroup attribution decoders:
 *                                          on wazuh 4.14.6 the SHIPPED
 *                                          auditd decoder family preempts
 *                                          custom audit ROOT decoders, so a
 *                                          cgroup= child decoder can never
 *                                          run (tier-1 attribution is
 *                                          INERT on 4.14.6; documented)
 *   - wazuh/lists/sbob/<name>/*            CDB allowlists (shared design)
 *   - wazuh/lists/sbob/k8s/podmap         pod uid -> namespace/pod seed;
 *                                          runtime data, refreshed by
 *                                          scripts/sbob-podmap-refresh.sh
 *   - wazuh/rules/sbob/<base>_<name>_k8s-node.xml  drift rules (shared)
 *                                          + attribution section (7x)
 *                                          + signature pack (rulePolicies, M4)
 *                                          + ops section (M5)
 *   - wazuh/manager/sbob/k8s-api-audit.md  API-server audit ingestion path
 *   - wazuh/manager/sbob/<name>-envoy.md   Envoy JSON access-log contract for
 *                                          endpoints[] drift (M6, TDS 13)
 *   - wazuh/agent-conf/sbob/<name>-audit-digest.sh   node-side digest script (M5)
 *   - <name>.manifest.json                 manifest + coverage matrix (TDS 8)
 *
 * Attribution rules (TDS 6.3, section code 7):
 *   (7,0) attribution base  — INERT on 4.14.6: no decoder emits sbob.pod_uid
 *                            (shipped auditd family preempts custom audit
 *                            roots, cgroup children never run); kept in
 *                            shape for tier-1 forward-compat
 *   (7,1) podmap unresolved — INERT on 4.14.6 (child of 7,0, never fires)
 *   (7,2) reserved         — escalation digit, unused
 *   (7,3) weak fallback    — node-scoped Mode B keys: attribution=weak
 *                            (rides the shipped audit.key field; fires only
 *                            when the workload runs Mode B)
 *   (7,4) lifecycle         — docker-listener container start for the workload
 *                            image (level 3; chains off shipped rule 87900)
 */
import { escapeRegExp } from "../wildcards.ts";
import type { IdAllocator } from "../ruleids.ts";
import type { IR } from "../types.ts";
import type { Decoder, XmlRule } from "./xml.ts";
import { renderDecoder, renderRuleFile, xmlFileHeader } from "./xml.ts";
import type { BundleFile } from "./linux.ts";
import { auditFragmentLines, cdbListFiles, linuxSectionRules, listSrc, saddrDecoder } from "./linux.ts";
import { envoyIngestionDoc, envoyListFiles, envoyRules } from "./envoy.ts";
import { signatureRulesK8s, signatureRulesShared, signatureCoverageNotes } from "./signatures.ts";
import {
  auditKeySetDigest,
  auditDigestScriptContent,
  bundleVersion,
  cadenceNote,
  cadenceRule,
  configCheckDecoder,
  configCheckRule,
  configCheckWodleBlock,
} from "./opshealth.ts";
import { buildCoverageMatrix, assertCoverageComplete } from "../coverage.ts";

const LAB_NOTE_PENDING =
  "LAB VALIDATION PENDING (M3 exit criteria): replay scripts/logtest-corpus.sh k8s corpus on a lab k8s node with a live wazuh manager";

/**
 * Banner line for generated XML headers (M3 exit criteria): LAB VALIDATED with
 * the committed evidence (docs/lab-validation.yaml, stamped via the
 * --lab-validation transpile flag) or the pending instruction.
 */
function labNote(alloc: IdAllocator): string {
  const lab = alloc.lab;
  return lab
    ? `LAB VALIDATED (${lab.date}, ${lab.manager}): evidence ${lab.evidence}`
    : LAB_NOTE_PENDING;
}

/** Shipped docker-integration base rule (0560-docker_integration_rules.xml). */
export const DOCKER_PARENT_RULE = 87900;

export function generateK8sNodeBundle(ir: IR, alloc: IdAllocator): BundleFile[] {
  const name = ir.workload.name;
  const files: BundleFile[] = [];

  // M5 ops section (TDS 10): config-check digest + sbob-cadence rule
  const configDigest = auditKeySetDigest(auditFragmentLines(ir).lines);
  const cadence = cadenceRule(ir, alloc);

  // --------------------------------------------------------------------------
  // 1. auditctl fragment (Mode A exe-scoped keys = attribution tier 2)
  // --------------------------------------------------------------------------
  {
    const { lines, modeA } = auditFragmentLines(ir);
    lines.push(
      "# k8s-node: container exes resolve inside the pod mount namespace (overlayfs),",
      "# so Mode A keys carry the workload identity implicitly (TDS 6.3 tier 2).",
      modeA
        ? "# tier-1 cgroup attribution is INERT on wazuh 4.14.6 (shipped auditd family preempts custom audit roots);"
        : "# Mode B: attribution falls back to tier 3 (weak).",
      "",
    );
    files.push({ path: `wazuh/audit/sbob/${name}.rules`, content: lines.join("\n") + "\n" });
  }

  // --------------------------------------------------------------------------
  // 2. CDB allowlists + podmap seed
  // --------------------------------------------------------------------------
  for (const f of cdbListFiles(ir, name)) files.push(f);
  // M6 endpoints[]: per-direction CDB path allowlists (section present only)
  for (const f of envoyListFiles(ir, name)) files.push(f);
  files.push({
    path: "wazuh/lists/sbob/k8s/podmap",
    content: [
      "# sbob k8s podmap — node runtime data (NOT derived from the SBoB; do not edit by hand).",
      "# key   = pod uid as it appears in cgroup paths (hex UUID); the refresh script",
      "#         emits BOTH forms — pod<uid-underscores>.scope (cgroup v2/systemd,",
      "#         kubelet escapes dashes) and pod<uid-dashes> (cgroup v2 dash-variant + v1)",
      "#         — because CDB lookups are exact-match; keep both lines per pod.",
      "# value = namespace/podname (carried for triage; TDS 6.3 tier 1)",
      "# maintained by scripts/sbob-podmap-refresh.sh (crictl or docker backend);",
      "# the manager loads it as a CDB list (<list>etc/lists/sbob/k8s/podmap</list>",
      "# in ossec.conf) — restart the manager after refresh.",
      "#",
      "# wazuh 4.14.6: TIER-1 ATTRIBUTION IS INERT — the shipped auditd decoder",
      "# family preempts custom audit ROOT decoders, so the cgroup= sibling",
      "# decoders that would stamp sbob.pod_uid never run. The podmap list and",
      "# the (7,1) rule are kept in shape for forward-compat (issue #42 documents this).",
    ].join("\n"),
  });

  // --------------------------------------------------------------------------
  // 3. decoder file: config-check decoder + the saddr child decoder (no cgroup
  //    decoders — the shipped auditd family preempts custom audit ROOT
  //    decoders on 4.14.6 so the cgroup= sibling decoders would never run;
  //    the saddr decoder is a CHILD of auditd, which runs after the shipped
  //    root matches and is not preempted — the shipped family skips a
  //    non-leading SOCKADDR record in the joined shape, reassembly-lab #50)
  // --------------------------------------------------------------------------
  {
    const decoders: Decoder[] = [configCheckDecoder(name), saddrDecoder(name)];
    const xml = [
      xmlFileHeader(
        `sbob decoders for workload ${name} — k8s-node target (config-check + saddr child decoder; audit lines ride the SHIPPED auditd decoder family, cgroup attribution INERT on 4.14.6)`,
        name,
        labNote(alloc),
      ),
      "",
      ...decoders.map(renderDecoder).join("\n\n").split("\n"),
      "",
    ].join("\n");
    files.push({ path: `wazuh/decoders/sbob/${name}-k8s.xml`, content: xml });
  }

  // --------------------------------------------------------------------------
  // 4. agent configuration fragment: docker-listener wodle (TDS 4.4)
  // --------------------------------------------------------------------------
  {
    const xml = [
      xmlFileHeader(
        `sbobctl generated agent configuration fragment — merge into the k8s node agent's ossec.conf`,
        name,
        "requires the shipped docker integration (decoder json + rules 87900-87999) on the manager for lifecycle correlation",
      ),
      "",
      "<wodle name=\"docker-listener\">",
      "  <interval>600</interval>",
      "  <attempts>3</attempts>",
      "  <run_on_start>yes</run_on_start>",
      "  <disable_on_start>no</disable_on_start>",
      "</wodle>",
      "",
      ...configCheckWodleBlock(name),
      "",
    ].join("\n");
    files.push({ path: `wazuh/agent-conf/sbob/${name}-k8s.xml`, content: xml });
    files.push({ path: `wazuh/agent-conf/sbob/${name}-audit-digest.sh`, content: auditDigestScriptContent() });
  }

  // --------------------------------------------------------------------------
  // 5. rules XML: shared drift rules + attribution section (code 7)
  // --------------------------------------------------------------------------
  {
    const rules: XmlRule[] = linuxSectionRules(ir, alloc);
    const groups = (extra: string[]) => [["sbob", name, ...extra]];

    // (7,0) attribution base — INERT on 4.14.6: no decoder emits sbob.pod_uid
    // (the shipped auditd family preempts custom audit roots, so a cgroup child
    // decoder never runs). Kept in shape for tier-1 forward-compat.
    const attrBaseId = alloc.linux("attribution", "base");
    rules.push({
      id: attrBaseId,
      level: 0,
      ifGroup: "audit",
      fields: [{ name: "sbob.pod_uid", regex: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$" }],
      description: `SBoB attribution base: audit event carries a cgroup-derived pod uid (k8s node, ${name} scope)`,
      groups: groups(["sbob-attribution"]),
      comment:
        "INERT on wazuh 4.14.6: sbob.pod_uid is never decoded (the shipped auditd decoder family preempts custom audit ROOT decoders, so cgroup= children never run) — " +
        "kept for tier-1 forward-compat; workload attribution relies on Mode A exe-scoped keys (tier 2, TDS 6.3)",
    });

    // (7,1) podmap unresolved — INERT on 4.14.6 (child of 7,0, never fires)
    rules.push({
      id: alloc.linux("attribution", "drift"),
      level: 3,
      ifSid: attrBaseId,
      list: { field: "sbob.pod_uid", lookup: "not_match_key", src: listSrc("sbob/k8s/podmap") },
      fields: [],
      description: `SBoB attribution: pod uid $(sbob.pod_uid) NOT in the node podmap — run scripts/sbob-podmap-refresh.sh on the node (TDS 6.3 tier 1, stale map)`,
      groups: groups(["sbob-attribution", "attribution-stale"]),
      options: ["no_full_log"],
      comment: "INERT on wazuh 4.14.6 (the parent 7,0 never matches); podmap list must be declared via <list> in ossec.conf",
    });

    // (7,3) weak fallback — node-scoped Mode B keys (tier 3); rides the
    // SHIPPED audit.key field (never the never-decoded sbob.key)
    rules.push({
      id: alloc.linux("attribution", "info"),
      level: 3,
      ifGroup: "audit",
      fields: [{ name: "audit.key", regex: "^sbob-(?:exec|open|connect)$" }],
      description: `SBoB attribution: weak — node-scoped audit key (Mode B fallback); sbob.workload=unknown-node-scope, host-process collision possible (TDS 6.3 tier 3)`,
      groups: groups(["sbob-attribution", "attribution-weak"]),
      comment: "only fires when the workload runs Mode B (no literal exes); Mode A keys carry identity implicitly",
      options: ["no_full_log"],
    });

    // (7,4) container lifecycle — docker-listener start event for the workload image
    const lifecycleRuleId = alloc.linux("attribution", "exemption");
    rules.push({
      id: lifecycleRuleId,
      level: 3,
      ifSid: DOCKER_PARENT_RULE,
      fields: [
        { name: "docker.status", regex: "^start$" },
        { name: "docker.Actor.Attributes.image", regex: imageRepoRegex(ir.workload.imageID) },
      ],
      description: `SBoB lifecycle: container started from the workload image — $(docker.Actor.Attributes.name); correlate exec drift timestamps for binary-not-in-image investigation (TDS 4.4)`,
      groups: groups(["sbob-attribution", "container-lifecycle"]),
      comment: `chains off shipped docker integration rule ${DOCKER_PARENT_RULE} (0560-docker_integration_rules.xml); image matched by repo name — docker events carry the image reference, not the digest`,
      options: ["no_full_log"],
    });

    // M4 signature pack (rulePolicies, TDS 7.4): shared audit-keyed rules and
    // drift overlays, then k8s-only manager-side + correlate rules
    rules.push(...signatureRulesShared(ir, alloc, rules));
    rules.push(...signatureRulesK8s(ir, alloc, lifecycleRuleId));

    // M5 ops section (TDS 10): config-check (8,3) + sbob-cadence (8,1)
    rules.push(configCheckRule(ir, alloc, configDigest));
    if (cadence !== undefined) rules.push(cadence);

    // M6 endpoints[] section (TDS 13): L7 endpoint drift via envoy JSON (9,1)/(9,2)
    rules.push(...envoyRules(ir, alloc, name));

    files.push({
      path: `wazuh/rules/sbob/${100000 + alloc.slot * 100}_${name}_k8s-node.xml`,
      content: renderRuleFile(
        xmlFileHeader(
          `sbob drift + attribution + signature + ops rules for workload ${name} — k8s-node target (wazuh 4.14 schema, issue #42)`,
          name,
          labNote(alloc),
        ),
        ["sbob", name],
        rules,
      ),
    });
  }

  // --------------------------------------------------------------------------
  // 6. manager-side ingestion path: k8s API server audit log (TDS 4.4)
  // --------------------------------------------------------------------------
  files.push({
    path: "wazuh/manager/sbob/k8s-api-audit.md",
    content: k8sApiAuditDoc(name),
  });
  // M6: envoy access-log ingestion contract (emitted when endpoints[] present)
  if ((ir.sections.endpoints ?? []).length > 0) {
    files.push(envoyIngestionDoc(ir, name));
  }

  // --------------------------------------------------------------------------
  // 7. bundle manifest (machine-generated coverage matrix: TDS 8, M4)
  // --------------------------------------------------------------------------
  {
    const coverage = buildCoverageMatrix(ir);
    const problems = assertCoverageComplete(coverage);
    if (problems.length > 0) {
      throw new Error(`coverage gate failed for workload ${name}: ${problems.join("; ")}`);
    }
    files.push({
      path: `${name}.manifest.json`,
      content:
        JSON.stringify(
          {
            workload: ir.workload,
            target: "k8s-node",
            sbobVersion: ir.workload.sbobVersion,
            imageID: ir.workload.imageID,
            bundleVersion: bundleVersion(ir),
            files: files.map((f) => f.path),
            coverage,
            coverageNotes: [
              ...ir.coverageNotes,
              ...signatureCoverageNotes(ir),
              "k8s: attribution tiers per TDS 6.3 — 1 cgroup+podmap (auditd >= 3.0), 2 Mode A exe-scoped keys (default), 3 weak fallback (attribution=weak)",
              "k8s: TIER-1 ATTRIBUTION IS INERT on wazuh-manager 4.14.6 — the shipped auditd decoder family preempts custom audit ROOT decoders, so the cgroup= sibling decoders never run and sbob.pod_uid is never stamped; rules (7,0)/(7,1) are kept in shape for forward-compat and documented INERT (issue #42). The bundle's sbob-<workload>-saddr decoder is a CHILD of auditd (not preempted): it extracts the SOCKADDR saddr= hex into the STATIC srcip in the joined per-serial shape the shipped family skips (reassembly-lab census, issue #50)",
              "k8s: podmap (etc/lists/sbob/k8s/podmap) is node runtime data maintained by scripts/sbob-podmap-refresh.sh; declare it in the manager ossec.conf (<list> element) — not derived from the SBoB",
              "k8s: docker-listener lifecycle rule requires the shipped integration ruleset (parent rule 87900)",
              "k8s: DNS-name egress entries are not observable from node auditd telemetry — Windows agents detect them via Sysmon EID 22 (TDS 8)",
              "k8s: manager-side kubernetes-api-access rule (rulePolicies signature) evaluates the API audit log ingested per wazuh/manager/sbob/k8s-api-audit.md",
              ...(cadenceNote(ir) !== undefined ? [cadenceNote(ir)] : []),
              "ops: config-check rule (8,3) compares the node digest from the command-wodle script against this bundle; multi-workload nodes see it fire on key-set differences (TDS 10.1)",
              ...(cadence !== undefined
                ? ["ops: sbob-cadence rule (8,1) alerts on digest mismatches between running containers and the pinned imageID; tag-only image references are not verifiable from docker events (TDS 10.3)"]
                : []),
            ],
            labValidation: alloc.lab ? "validated" : "pending",
            ...(alloc.lab ? { labValidationEvidence: alloc.lab } : {}),
          },
          null,
          2,
        ) + "\n",
    });
  }

  return files;
}

/**
 * Match the docker event image reference for the workload's imageID.
 * The SBoB pins a digest (docker.io/library/redis@sha256:…); docker events
 * carry the image reference (redis, library/redis, docker.io/library/redis,
 * optionally with a tag) — match the repo name at a path boundary.
 */
export function imageRepoRegex(imageID: string): string {
  const repo = imageID.split("@")[0]!.split("/").pop()!.split(":")[0]!;
  return `(?:^|/)${escapeRegExp(repo)}(?=@|:|$)`;
}

function k8sApiAuditDoc(name: string): string {
  return `# k8s API server audit ingestion — ${name} scope

The manager-side \`kubernetes-api-access\` signature rule (rulePolicies, TDS 7.4)
evaluates events ingested through this path (TDS 4.4).

## API server: emit audit events

\`\`\`yaml
# /etc/kubernetes/audit-policy.yaml (apiserver --audit-policy-file=...)
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    users: ["system:kube-proxy"]     # reduce noise
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: Metadata                  # everything else, cheap
\`\`\`

## Ship to the manager (two supported options)

1. **Syslog** — a log shipper on a control-plane node (fluent-bit/vector
   reading \`/var/log/kubernetes/audit.log\`) forwards to the manager's syslog
   listener:

\`\`\`xml
<!-- /var/ossec/etc/ossec.conf on the manager -->
<remote>
  <connection>syslog</connection>
  <port>5140</port>
  <protocol>tcp</protocol>
  <allowed-ips>10.96.0.0/12</allowed-ips>
</remote>
\`\`\`

2. **Agent-side localfile** — a Wazuh agent on a control-plane node:

\`\`\`xml
<localfile>
  <location>/var/log/kubernetes/audit.log</location>
  <log_format>json</log_format>
</localfile>
\`\`\`

Both paths land the audit JSON at the manager where the M4
\`kubernetes-api-access\` rule (json decoder, \`kind: Event\`,
\`userAgent\`/\`verb\`/\`resource\` fields) evaluates it.
`;
}
