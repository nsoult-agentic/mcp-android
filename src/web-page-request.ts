/**
 * /mcp takes requests from MCP clients only. They are programs: they send JSON and no Origin header.
 * The MCP specification asks servers to check that header and to answer 403 (2025-11-25, Transports,
 * Streamable HTTP). No page is a caller here, so any value is refused, `null` too.
 *
 * A GET without an Origin header passes: it carries no call, and Claude Code sends one.
 */

/** The refusal, or null when the request may go on. */
export function refuseWebPageRequest(req: Request): Response | null {
  if (req.headers.has("origin"))
    return refusal(403, "requests from web pages (Origin header) are not accepted");
  if (req.method === "POST" && mediaType(req) !== "application/json")
    return refusal(415, "the content type must be application/json");
  return null;
}

/** The content type without its parameters, lower case. */
function mediaType(req: Request): string | undefined {
  return req.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
}

/** Logged, so that a locked-out caller can be found. Neither text repeats what was sent. */
function refusal(status: number, reason: string): Response {
  console.error(`/mcp refused a request: ${reason}`);
  const message = `refused: ${reason}; nothing was done`;
  return Response.json({ jsonrpc: "2.0", error: { code: -32000, message }, id: null }, { status });
}
