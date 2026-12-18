import { LIMITS } from "../limits";
import type { ParseIssue } from "../schemas";

export const excerpt = (s: string, n = 80): string => (s.length > n ? s.slice(0, n) + "…" : s);

/** Bounded collector so hostile input cannot grow the issue list without limit. */
export class IssueSink {
  readonly items: ParseIssue[] = [];
  private suppressed = false;

  add(code: ParseIssue["code"], message: string, headerIndex: number | null = null): void {
    if (this.items.length >= LIMITS.MAX_ISSUES) {
      if (!this.suppressed) {
        this.suppressed = true;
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
