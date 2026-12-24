/** Navigateur et système annoncés par agent (« Firefox, Windows »), ou "". */
export function device(agent: string): string {
  const browser = ["Edg", "OPR", "Firefox", "Chrome", "Safari"].find((b) => agent.includes(b));
  const system = ["iPhone", "iPad", "Android", "Windows", "Mac OS", "Linux"].find((s) => agent.includes(s));
  const names: Record<string, string> = { Edg: "Edge", OPR: "Opera", "Mac OS": "macOS" };
  return [browser, system].filter((x) => x !== undefined).map((x) => names[x] ?? x).join(", ");
}
