import { INCOMPLETE_WARNING } from "../schemas/completeness";
import { LIMITS } from "../limits";
import type {
  RiskAssessment,
  SecurityFinding,
  Severity,
} from "../schemas";

const SEVERITY_RANK: Record<Severity, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function assessRisk(
  findings: readonly SecurityFinding[],
  incomplete = false,
): RiskAssessment {
  const bounded = findings
    .slice(0, LIMITS.MAX_FINDINGS)
    .filter(
      (finding) => finding.evidence.length > 0,
    );

  const groups = new Map<
    string,
    SecurityFinding[]
  >();

  for (const finding of bounded) {
    const key =
      finding.correlationGroup ?? finding.id;

    const group = groups.get(key);

    if (group) {
      group.push(finding);
    } else {
      groups.set(key, [finding]);
    }
  }

  let classification: Severity =
    "informational";

  const contributors: SecurityFinding[] = [];

  const selectedGroups = [...groups.entries()].sort((a, b) =>
    Math.max(...b[1].map(f => SEVERITY_RANK[f.severity])) - Math.max(...a[1].map(f => SEVERITY_RANK[f.severity]))
  ).slice(0, 50);
  for (const [, group] of selectedGroups) {
    let strongest: SecurityFinding | undefined;

    for (const finding of group) {
      if (
        !strongest ||
        SEVERITY_RANK[finding.severity] >
          SEVERITY_RANK[strongest.severity]
      ) {
        strongest = finding;
      }
    }

    if (!strongest) continue;

    if (
      SEVERITY_RANK[strongest.severity] >
      SEVERITY_RANK[classification]
    ) {
      classification = strongest.severity;
    }

    if (strongest.severity !== "informational") {
      contributors.push(strongest);
    }
  }

  // Do not escalate merely because multiple
  // header-derived indicators exist.
  const rationale = contributors
    .slice(0, 50)
    .map(
      (finding) =>
        `${finding.id}: ${finding.title} (${finding.severity}).`,
    );

  if (rationale.length === 0) {
    rationale.push(
      "No non-informational security finding was established from the available evidence.",
    );
  }

  const limitations = [
    ...(incomplete ? [INCOMPLETE_WARNING] : []),
    "This assessment is based on available header evidence.",
    "Reported authentication and vendor assertions are not independently verified.",
    "Correlated findings are not counted as independent threat indicators.",
    "An informational or low classification does not establish that a message is safe.",
    "Message content, attachments, URLs and external reputation were not evaluated.",
  ];

  if (findings.length > LIMITS.MAX_FINDINGS) {
    limitations.push(
      "Additional findings were omitted because the finding limit was exceeded.",
    );
  }

  if (groups.size > 50) {
    limitations.push(
      "Additional correlation groups were omitted from the report.",
    );
  }

  return {
    classification,
    summary:
      (incomplete ? "Incomplete header analysis. " : "") +
      (classification === "informational"
        ? "Insufficient evidence to establish a security threat."
        : `Header evidence warrants ${classification}-severity review.`),
    rationale,
    contributingFindingIds: contributors.map(
      (finding) => finding.id,
    ),
    correlationGroups: selectedGroups
      .map(([groupId, group]) => ({
        groupId,
        findingIds: group.map(
          (finding) => finding.id,
        ),
        note:
          "Related findings are evaluated together without additive scoring.",
      })),
    confidence: "low",
    limitations,
  };
}