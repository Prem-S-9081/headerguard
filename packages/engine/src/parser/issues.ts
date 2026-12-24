import { LIMITS } from "../limits";
import type { ParseIssue } from "../schemas";

export const excerpt = (s: string, n = 80): string => (s.length > n ? s.slice(0, n) + "…" : s);

/** Bounded collector so hostile input cannot grow the issue list without limit. */
import type { ParseLimitReason } from "../schemas/completeness";

export class IssueSink {
  readonly limits = new Set<ParseLimitReason>();
  readonly items: ParseIssue[] = [];
  private suppressed = false;

  add(code: ParseIssue["code"], message: string, headerIndex: number | null = null): void {
    if (code === "ambiguous-header-boundary") this.limits.add("header-boundary-uncertainty");
    if (code === "invalid-encoding") this.limits.add("encoding-uncertainty");
    if (code === "header-too-long") this.limits.add("header-value-limit");
    if (code === "too-many-headers") this.limits.add("header-count-limit");
    if (this.items.length >= LIMITS.MAX_ISSUES) {
      if (!this.suppressed) {
        this.suppressed = true;
        this.limits.add("diagnostic-limit");
        this.items[this.items.length - 1] = { code: "truncated-input", message: "Further parse issues were suppressed.", headerIndex: null };
      }
      return;
    }
    this.items.push({ code, message: message.slice(0, 500), headerIndex });
  }

  addIssue(issue: ParseIssue): void {
    this.add(issue.code, issue.message, issue.headerIndex);
  }
}
