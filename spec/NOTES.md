# Protocol implementation notes

Exact rules implemented by this server, each with its source file under spec/.
Later protocol decisions point to a rule number below.

## Transport framing (both revisions)

- R1. stdio messages are newline-delimited JSON-RPC; no embedded newlines; only JSON-RPC messages on stdout; logs on stderr. Source: spec/2026-07-28/stdio.md ("stdio" page, Receiving/Sending Messages).
- R2. The server exits promptly when stdin reaches EOF. Source: spec/2026-07-28/stdio.md (Shutdown).

## Modern revision 2026-07-28

- R3. No handshake. Every request carries `params._meta["io.modelcontextprotocol/protocolVersion"]`. Source: spec/2026-07-28/versioning.md (Protocol Version Negotiation) and spec/2026-07-28/index.md (_meta, Per-request protocol fields).
- R4. `params._meta["io.modelcontextprotocol/clientCapabilities"]` is also required on every modern request; a request missing a required `_meta` field is rejected with JSON-RPC -32602. Source: spec/2026-07-28/index.md (Per-request protocol fields table).
- R5. Unsupported version: reply with error code -32022, message "Unsupported protocol version", and `data: {supported: [...], requested: "..."}`. The list holds only versions that this server accepts in `_meta` (ADR-015). Source: spec/2026-07-28/versioning.md and schema definition UnsupportedProtocolVersionError.
- R6. The server MUST implement `server/discover`. Its result is a DiscoverResult with required fields `resultType`, `supportedVersions`, `capabilities`, `ttlMs`, `cacheScope`, and `_meta["io.modelcontextprotocol/serverInfo"]`. Source: spec/2026-07-28/discover.md and schema DiscoverResult.
- R7. Modern servers are stateless: they MUST NOT rely on prior requests to establish version, capabilities, or identity. Source: spec/2026-07-28/index.md (statelessness bullets).
- R8. Every modern result carries `resultType: "complete"` (required by schema Result). Listable results (server/discover, tools/list) also require `ttlMs` and `cacheScope`. Source: spec/2026-07-28/changelog.md (items 8 and 5) and schema CacheableResult.
- R9. Servers SHOULD include `_meta["io.modelcontextprotocol/serverInfo"]` in every result. Source: spec/2026-07-28/index.md (Per-response protocol fields).
- R10. Tool input validation failures are tool execution errors: a CallToolResult with `isError: true`, not a JSON-RPC protocol error. Source: spec/2026-07-28/tools.md (Tool Result section) and project rules.
- R11. Tools MAY declare `outputSchema`; when present the result includes `structuredContent` and a TextContent block with the serialized JSON. Source: spec/2026-07-28/tools.md (Structured Content / Output Schema).

## Legacy revision 2025-11-25

- R12. Lifecycle: client sends `initialize` request with `protocolVersion`, capabilities, clientInfo; server responds with the negotiated version; client sends `notifications/initialized`; then normal requests. Source: spec/2025-11-25/lifecycle.md.
- R13. If the client requests a version the server does not support, the server responds with a version it does support (the latest). Source: spec/2025-11-25/lifecycle.md (Version Negotiation).
- R14. Legacy results have no `resultType`/`ttlMs`/`cacheScope`; InitializeResult requires `protocolVersion`, `capabilities`, `serverInfo`. Source: spec/2025-11-25/schema.json.
- R15. Legacy CallToolResult supports `content`, `isError`, `structuredContent` (same tool-error rule as R10). Source: spec/2025-11-25/tools.md and schema.

## Dual-era behavior on one stdio process

- R16. A request carrying modern per-request `_meta` is served statelessly as modern, also after `initialize`. An `initialize` request selects legacy semantics for the other requests of the stdio process. The specification allows serving both eras at the same time. Source: spec/2026-07-28/versioning.md (Backward Compatibility with Initialization-Based Versions, dual-era server bullets).
- R17. A modern-only server receiving `initialize` rejects it as an unknown method (initialize is not a modern method and the request lacks required `_meta`). Source: spec/2026-07-28/versioning.md compatibility matrix (Legacy client vs Modern server row).
- R18. Client probe on stdio: send `server/discover` first. DiscoverResult or a recognized modern error (e.g. -32022) means modern; any other error or silence means legacy, fall back to `initialize`. Fallback MUST NOT be keyed to one specific error code. Source: spec/2026-07-28/stdio.md (Backward Compatibility).

## JSON-RPC envelope rules (both revisions)

- R19. Standard JSON-RPC 2.0: parse error -32700, invalid request -32600, method not found -32601, invalid params -32602, internal error -32603. Notifications get no response. Source: JSON-RPC 2.0, consistent with both schemas' error definitions.
