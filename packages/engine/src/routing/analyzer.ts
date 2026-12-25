import { LIMITS } from "../limits";
import type { ParsedEmail, RoutingHop } from "../schemas";
import { incompleteHeader } from "../shared/header-syntax";
import { parseReceived } from "./received-parser";

export function analyzeRouting(email: ParsedEmail, onLimit: () => void = () => {}): { hops: RoutingHop[]; limitations: string[] } {
  const headers = email.headers.filter(h => h.normalizedName === "received");
  const limitations = ["Received order and timestamps are reported claims, not verified origin or transit evidence."];
  if (headers.length > LIMITS.MAX_HOPS) { onLimit(); limitations.push("Routing truncated to the newest supported hops."); }
  const hops = headers.slice(0, LIMITS.MAX_HOPS).reverse().map((h, i) => parseReceived(h, i, incompleteHeader(email, h)));
  let previous: RoutingHop | undefined;
  for (const hop of hops) {
    if (previous?.timestamp?.iso && hop.timestamp?.iso) {
      const delta = Date.parse(hop.timestamp.iso) - Date.parse(previous.timestamp.iso);
      if (Number.isFinite(delta)) {
        hop.delayMs = delta;
        if (delta < 0) hop.issues.push("Negative transit delay: possible clock skew or inconsistent trace.");
      }
    }
    previous = hop;
  }
  return { hops, limitations };
}
