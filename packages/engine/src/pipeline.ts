import { fitsReportBudget } from "./report-budget";
import { LIMITS } from "./limits";
import { validateInput } from "./input/handler";
import { fail, type Result } from "./input/types";
import { parseHeaderBlock } from "./parser/parse";

import {
  AnalysisReportSchema,
  ParsedEmailSchema,
  AuthenticationFindingSchema,
  RoutingHopSchema,
  type AnalysisReport,
  type ParsedEmail,
} from "./schemas";

import { analyzeRouting } from "./routing";
import { analyzeAuthentication } from "./authentication";
import { analyzeExchange } from "./exchange";
import { analyzeIdentity } from "./identity";
import { detectFindings } from "./detection";
import { analyzeMetadata } from "./metadata";
import { analyzeVendors } from "./vendors";
import { assessRisk } from "./risk";

export interface Phase3Analysis {
  parsed: ParsedEmail;
  routing: ReturnType<typeof analyzeRouting>["hops"];
  authentication: ReturnType<
    typeof analyzeAuthentication
  >["findings"];
  limitations: string[];
}

export type Phase4Analysis = AnalysisReport;

export interface AnalysisMetadata {
  reportId: string;
  generatedAt: string;
}

interface CryptoProvider {
  getRandomValues(
    array: Uint8Array,
  ): Uint8Array;
}

function createMetadata(): AnalysisMetadata | null {
  const environment = globalThis as typeof globalThis & {
    crypto?: CryptoProvider;
  };

  if (!environment.crypto) {
    return null;
  }

  const bytes = environment.crypto.getRandomValues(
    new Uint8Array(16),
  );

  const identifier = Array.from(
    bytes,
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");

  return {
    reportId: `hg-${identifier}`,
    generatedAt: new Date().toISOString(),
  };
}

function boundLimitations(
  limitations: string[],
): string[] {
  const unique = [...new Set(limitations)];

  if (unique.length <= LIMITS.MAX_LIMITATIONS) {
    return unique;
  }

  return [
    ...unique.slice(
      0,
      LIMITS.MAX_LIMITATIONS - 1,
    ),
    "Additional analysis limitations omitted.",
  ];
}

export function parseEmailInput(
  raw: unknown,
): Result<ParsedEmail> {
  const validated = validateInput(raw);

  if (!validated.ok) return validated;

  try {
    const parsed = parseHeaderBlock(
      validated.value,
    );

    if (
      !ParsedEmailSchema.safeParse(parsed).success
    ) {
      return fail("INTERNAL_ERROR");
    }

    return {
      ok: true,
      value: parsed,
    };
  } catch {
    return fail("INTERNAL_ERROR");
  }
}

export function analyzeEmailInput(
  raw: unknown,
  metadata?: AnalysisMetadata,
): Result<AnalysisReport> {
  const validated = validateInput(raw);

  if (!validated.ok) return validated;

  try {
    const parsed = parseHeaderBlock(
      validated.value,
    );

    if (
      !ParsedEmailSchema.safeParse(parsed).success
    ) {
      return fail("INTERNAL_ERROR");
    }

    if (!fitsReportBudget(parsed)) return fail("REPORT_TOO_LARGE");

    const routing = analyzeRouting(parsed);
    const auth = analyzeAuthentication(parsed);

    if (
      routing.hops.length > LIMITS.MAX_HOPS ||
      auth.findings.length > LIMITS.MAX_AUTH_FINDINGS ||
      !routing.hops.every(
        (hop) =>
          RoutingHopSchema.safeParse(hop).success,
      ) ||
      !auth.findings.every(
        (finding) =>
          AuthenticationFindingSchema.safeParse(
            finding,
          ).success,
      )
    ) {
      return fail("INTERNAL_ERROR");
    }

    const exchange = analyzeExchange(parsed);
    const identity = analyzeIdentity(parsed, auth.findings);

    const vendors = analyzeVendors(parsed);
    const messageMetadata = analyzeMetadata(parsed);
    const findings = detectFindings({
      vendors: vendors.observations,
      parsed,
      routing: routing.hops,
      authentication: auth.findings,
      exchange,
      identity,
      authenticationDiagnostics: auth.diagnostics,
    });

    const risk = assessRisk(findings);

    const reportMetadata =
      metadata ?? createMetadata();

    if (!reportMetadata) {
      return fail("ENVIRONMENT_UNSUPPORTED");
    }

    const limitations = boundLimitations([
      "HeaderGuard performs local header analysis only.",
      "No independent cryptographic verification was performed.",
      ...routing.limitations,
      ...auth.limitations,
      ...exchange.notes,
      ...identity.limitations,
      ...risk.limitations,
    ]);

    const report: AnalysisReport = {
      schemaVersion: "2.1",
      trustBoundary: { status: "unestablished", reason: "no-trusted-receiving-context" },
      reportId: reportMetadata.reportId,
      engineVersion: "0.0.0",
      generatedAt: reportMetadata.generatedAt,

      input: {
        kind: validated.value.kind,
        sizeBytes: validated.value.sizeBytes,
      },

      parsed,
      authentication: auth.findings,
      exchange,
      vendors,
      metadata: messageMetadata,
      routing: routing.hops,
      findings,
      risk,
      independentChecksPerformed: [],
      limitations,
    };

    if (!fitsReportBudget(report)) return fail("REPORT_TOO_LARGE");

    const checked =
      AnalysisReportSchema.safeParse(report);

    if (!checked.success) {
      return fail("INTERNAL_ERROR");
    }

    return {
      ok: true,
      value: checked.data,
    };
  } catch {
    return fail("INTERNAL_ERROR");
  }
}

export const analyzeEmail = analyzeEmailInput;