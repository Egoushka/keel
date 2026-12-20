"""Deterministic client/transport source templates for keelgen.

The templates are pure functions of the IR-derived values the caller passes in.
They never read the clock, environment, network or random source.
"""

from __future__ import annotations

from typing import Any

from .canonical import canonical_json


def _py_literal(value: Any) -> str:
    if value is None:
        return "None"
    if value is True:
        return "True"
    if value is False:
        return "False"
    if isinstance(value, str):
        return repr(value)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_py_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{key!r}: {_py_literal(item)}" for key, item in value.items()) + "}"
    return "None"


def _py_struct(value: Any, indent: int = 0) -> str:
    return _py_literal(value)


_TS_TEMPLATE = r'''__HEADER__
/* eslint-disable */

__TYPE_IMPORTS__
export interface KeelTransport {
  call(tool: string, input: unknown): Promise<unknown>;
  stream?(tool: string, input: unknown): AsyncIterable<unknown>;
}

export interface KeelBinding {
  readonly kind: string;
  readonly [key: string]: unknown;
}

export interface KeelHttpErrorInit {
  readonly status?: number | null;
  readonly retryable?: boolean;
  readonly body?: unknown;
}

export class KeelHttpError extends Error {
  readonly code: string;
  readonly status: number | null;
  readonly retryable: boolean;
  readonly body: unknown;

  constructor(code: string, message: string, init: KeelHttpErrorInit = {}) {
    super(message);
    this.name = "KeelHttpError";
    this.code = code;
    this.status = init.status ?? null;
    this.retryable = init.retryable ?? false;
    this.body = init.body;
  }
}

export interface KeelHttpAuth {
  readonly kind: "bearer" | "basic" | "header";
  readonly secret: string;
  readonly username?: string;
  readonly header?: string;
  readonly prefix?: string;
}

export interface KeelHttpRetry {
  readonly maxAttempts: number;
  readonly backoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly retryOnStatuses?: readonly number[];
  readonly retryUnsafe?: boolean;
}

export interface KeelErrorMapEntry {
  readonly status: number | string;
  readonly code: string;
  readonly retryable?: boolean;
}

export interface KeelHttpPolicy {
  readonly timeoutMs?: number;
  readonly auth?: KeelHttpAuth;
  readonly retry?: KeelHttpRetry;
  readonly errorMap?: readonly KeelErrorMapEntry[];
  readonly allowTools?: readonly string[];
}

export interface KeelHttpParameter {
  readonly in: "path" | "query" | "header" | "cookie";
  readonly name: string;
  readonly field?: string;
  readonly style?: string;
  readonly explode?: boolean;
}

export interface KeelHttpBody {
  readonly mode: "none" | "json";
  readonly field?: string;
}

export interface KeelHttpStreaming {
  readonly kind: "sse";
}

export interface KeelHttpBinding extends KeelBinding {
  readonly kind: "http";
  readonly method: string;
  readonly url: string;
  readonly parameters?: readonly KeelHttpParameter[];
  readonly body?: KeelHttpBody;
  readonly streaming?: KeelHttpStreaming;
}

export interface KeelHttpOptions {
  readonly baseUrl: string;
  readonly secrets?: Readonly<Record<string, string>> | ((name: string) => string | undefined);
  readonly fetch?: typeof fetch;
  readonly policy?: Partial<KeelHttpPolicy>;
}

export const httpPolicy: KeelHttpPolicy = __POLICY__;
export const toolIdempotent: Readonly<Record<string, boolean>> = __IDEMPOTENT__;
export const toolBindings: Readonly<Record<string, readonly KeelBinding[]>> = __BINDINGS__;

type QueryPair = readonly [string, string];

function scalar(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (value !== null && typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function queryPairs(name: string, value: unknown, style: string, explode: boolean): QueryPair[] {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) {
    const items = value.filter((item) => item !== null && item !== undefined);
    if (explode) return items.map((item) => [name, scalar(item)] as const);
    return [[name, items.map((item) => scalar(item)).join(",")]];
  }
  if (typeof value === "object") {
    const object = value as Record<string, unknown>;
    if (style === "deepObject") {
      const pairs: QueryPair[] = [];
      const walk = (prefix: string, node: Record<string, unknown>): void => {
        for (const key of Object.keys(node).sort()) {
          const child = node[key];
          if (child === null || child === undefined) continue;
          const path = `${prefix}[${key}]`;
          if (Array.isArray(child)) {
            for (const item of child) {
              if (item !== null && item !== undefined) pairs.push([path, scalar(item)]);
            }
          } else if (typeof child === "object") {
            walk(path, child as Record<string, unknown>);
          } else {
            pairs.push([path, scalar(child)]);
          }
        }
      };
      walk(name, object);
      return pairs;
    }
    if (explode) {
      return Object.keys(object)
        .sort()
        .filter((key) => object[key] !== null && object[key] !== undefined)
        .map((key) => [key, scalar(object[key])] as const);
    }
    const flat: string[] = [];
    for (const key of Object.keys(object).sort()) {
      const item = object[key];
      if (item === null || item === undefined) continue;
      flat.push(key, scalar(item));
    }
    return [[name, flat.join(",")]];
  }
  return [[name, scalar(value)]];
}

function parseSseData(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export class KeelHttpTransport implements KeelTransport {
  private readonly baseUrl: string;
  private readonly secrets: Readonly<Record<string, string>> | ((name: string) => string | undefined);
  private readonly fetchImpl: typeof fetch;
  private readonly policy: KeelHttpPolicy;

  constructor(options: KeelHttpOptions) {
    this.baseUrl = options.baseUrl.endsWith("/") ? options.baseUrl : options.baseUrl + "/";
    this.secrets = options.secrets ?? {};
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
    this.policy = { ...httpPolicy, ...(options.policy ?? {}) };
  }

  private secret(name: string): string {
    const source = this.secrets;
    const value = typeof source === "function" ? source(name) : source[name];
    if (value === undefined) {
      throw new KeelHttpError(
        "keel.http.secret_missing",
        `secret reference "${name}" was not resolved by the host`,
      );
    }
    return value;
  }

  private authHeaders(): Record<string, string> {
    const auth = this.policy.auth;
    if (!auth) return {};
    if (auth.kind === "bearer") return { Authorization: "Bearer " + this.secret(auth.secret) };
    if (auth.kind === "basic") {
      return {
        Authorization: "Basic " + btoa(String(auth.username ?? "") + ":" + this.secret(auth.secret)),
      };
    }
    if (auth.kind === "header") {
      if (!auth.header) {
        throw new KeelHttpError("keel.http.policy", "header auth requires a header name");
      }
      return { [auth.header]: (auth.prefix ?? "") + this.secret(auth.secret) };
    }
    throw new KeelHttpError("keel.http.policy", "unsupported auth kind");
  }

  private binding(tool: string): KeelHttpBinding {
    if (this.policy.allowTools && !this.policy.allowTools.includes(tool)) {
      throw new KeelHttpError("keel.http.blocked", `tool "${tool}" is not allowed by policy`);
    }
    for (const binding of toolBindings[tool] ?? []) {
      if (binding.kind === "http") return binding as KeelHttpBinding;
    }
    throw new KeelHttpError("keel.http.unknown_tool", `tool "${tool}" has no HTTP binding`);
  }

  private retryFor(tool: string): {
    attempts: number;
    backoffMs: number;
    maxBackoffMs: number;
    statuses: ReadonlySet<number>;
  } | null {
    const retry = this.policy.retry;
    if (!retry) return null;
    if (!(toolIdempotent[tool] === true || retry.retryUnsafe === true)) return null;
    if (retry.maxAttempts <= 1) return null;
    return {
      attempts: retry.maxAttempts,
      backoffMs: retry.backoffMs ?? 250,
      maxBackoffMs: retry.maxBackoffMs ?? 5000,
      statuses: new Set(retry.retryOnStatuses ?? [429, 502, 503, 504]),
    };
  }

  private async sleep(
    attempt: number,
    retryAfterSeconds: number | null,
    retry: { backoffMs: number; maxBackoffMs: number },
  ): Promise<void> {
    let delay = retry.backoffMs * 2 ** (attempt - 1);
    if (retryAfterSeconds !== null) delay = Math.max(delay, retryAfterSeconds * 1000);
    delay = Math.min(delay, retry.maxBackoffMs);
    if (delay > 0) await new Promise<void>((resolve) => setTimeout(resolve, delay));
  }

  private retryAfter(response: Response): number | null {
    const header = response.headers.get("retry-after");
    if (header === null) return null;
    const value = Number(header.trim());
    return Number.isFinite(value) && value >= 0 ? value : null;
  }

  private mapError(tool: string, status: number, text: string): KeelHttpError {
    let body: unknown = text;
    if (text !== "") {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    const retry = this.policy.retry;
    const retryStatuses = new Set<number>(retry?.retryOnStatuses ?? [429, 502, 503, 504]);
    let exact: KeelErrorMapEntry | undefined;
    let range: KeelErrorMapEntry | undefined;
    let fallback: KeelErrorMapEntry | undefined;
    const rangeKey = `${Math.floor(status / 100)}xx`;
    for (const entry of this.policy.errorMap ?? []) {
      if (entry.status === status) {
        exact = entry;
        break;
      }
      if (entry.status === rangeKey) range = entry;
      if (entry.status === "default") fallback = entry;
    }
    const entry = exact ?? range ?? fallback;
    let code: string;
    let retryable: boolean;
    if (entry) {
      code = entry.code;
      retryable = entry.retryable ?? retryStatuses.has(status);
    } else if (status >= 300 && status < 400) {
      code = "keel.http.redirect";
      retryable = false;
    } else if (status >= 400 && status < 500) {
      code = "keel.http.client_error";
      retryable = retryStatuses.has(status);
    } else if (status >= 500 && status < 600) {
      code = "keel.http.server_error";
      retryable = retryStatuses.has(status);
    } else {
      code = "keel.http.error";
      retryable = false;
    }
    return new KeelHttpError(
      code,
      `HTTP ${status} from tool "${tool}": ${text.slice(0, 200)}`,
      { status, retryable, body },
    );
  }

  private build(binding: KeelHttpBinding, input: unknown): {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string;
  } {
    const method = binding.method.toUpperCase();
    const isObject = input !== null && typeof input === "object" && !Array.isArray(input);
    const fields: Record<string, unknown> = isObject ? (input as Record<string, unknown>) : {};
    let urlPath = binding.url;
    const explicit = binding.parameters;
    let parameters: readonly KeelHttpParameter[];
    if (explicit === undefined) {
      const derived: KeelHttpParameter[] = [];
      const pathFields = new Set<string>();
      for (const match of binding.url.matchAll(/\{([^{}]+)\}/g)) {
        const name = match[1];
        if (!pathFields.has(name)) {
          pathFields.add(name);
          derived.push({ in: "path", name, field: name });
        }
      }
      const bodyAbsent = binding.body === undefined || binding.body.mode === "none";
      if ((method === "GET" || method === "HEAD") && bodyAbsent && isObject) {
        for (const key of Object.keys(fields).sort()) {
          if (!pathFields.has(key)) derived.push({ in: "query", name: key, field: key });
        }
      }
      parameters = derived;
    } else {
      parameters = explicit;
    }
    const excluded = new Set<string>();
    const query: QueryPair[] = [];
    const headers: Record<string, string> = {};
    const cookies: string[] = [];
    for (const parameter of parameters) {
      const field = parameter.field ?? parameter.name;
      excluded.add(field);
      const value = fields[field];
      if (value === null || value === undefined) {
        if (parameter.in === "path") {
          throw new KeelHttpError("keel.http.input_missing", `missing path parameter "${field}"`);
        }
        continue;
      }
      if (parameter.in === "path") {
        urlPath = urlPath
          .split("{" + parameter.name + "}")
          .join(encodeURIComponent(scalar(value)));
      } else if (parameter.in === "query") {
        query.push(
          ...queryPairs(parameter.name, value, parameter.style ?? "form", parameter.explode ?? true),
        );
      } else if (parameter.in === "header") {
        headers[parameter.name] = scalar(value);
      } else if (parameter.in === "cookie") {
        cookies.push(`${parameter.name}=${scalar(value)}`);
      }
    }
    let bodyValue: unknown = undefined;
    if (binding.body) {
      if (binding.body.mode === "json") {
        if (binding.body.field !== undefined) {
          bodyValue = isObject ? fields[binding.body.field] : input;
        } else if (isObject) {
          const bodyFields: Record<string, unknown> = {};
          for (const key of Object.keys(fields)) {
            if (!excluded.has(key)) bodyFields[key] = fields[key];
          }
          bodyValue = bodyFields;
        } else {
          bodyValue = input;
        }
      }
    } else if (binding.body === undefined && method !== "GET" && method !== "HEAD" && input !== undefined) {
      bodyValue = input;
    }
    let body: string | undefined;
    if (bodyValue !== undefined) {
      body = JSON.stringify(bodyValue);
      if (!("Content-Type" in headers)) headers["Content-Type"] = "application/json";
    }
    const resolved = new URL(urlPath, this.baseUrl);
    for (const [key, value] of query) resolved.searchParams.append(key, value);
    if (cookies.length > 0) headers.Cookie = cookies.join("; ");
    if (!("Accept" in headers)) {
      headers.Accept = binding.streaming ? "text/event-stream" : "application/json";
    }
    Object.assign(headers, this.authHeaders());
    return { method, url: resolved.toString(), headers, body };
  }

  private async requestText(
    tool: string,
    binding: KeelHttpBinding,
    input: unknown,
  ): Promise<string> {
    const request = this.build(binding, input);
    const retry = this.retryFor(tool);
    const attempts = retry ? retry.attempts : 1;
    const timeoutMs = this.policy.timeoutMs ?? 30000;
    for (let attempt = 1; ; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let response: Response;
      try {
        response = await this.fetchImpl(request.url, {
          method: request.method,
          headers: request.headers,
          body: request.body,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (error) {
        clearTimeout(timer);
        const aborted = error instanceof Error && error.name === "AbortError";
        const failure = new KeelHttpError(
          aborted ? "keel.http.timeout" : "keel.http.network_error",
          aborted
            ? `HTTP request for tool "${tool}" timed out`
            : `HTTP request for tool "${tool}" failed`,
          { retryable: true },
        );
        if (retry && attempt < attempts) {
          await this.sleep(attempt, null, retry);
          continue;
        }
        throw failure;
      }
      if (!response.ok) {
        let text = "";
        try {
          text = await response.text();
        } catch {
          text = "";
        }
        clearTimeout(timer);
        const mapped = this.mapError(tool, response.status, text);
        if (retry && mapped.retryable && attempt < attempts) {
          await this.sleep(attempt, this.retryAfter(response), retry);
          continue;
        }
        throw mapped;
      }
      try {
        return await response.text();
      } catch (error) {
        const aborted = error instanceof Error && error.name === "AbortError";
        const failure = new KeelHttpError(
          aborted ? "keel.http.timeout" : "keel.http.network_error",
          aborted
            ? `HTTP response for tool "${tool}" timed out`
            : `HTTP response for tool "${tool}" failed`,
          { retryable: true },
        );
        if (retry && attempt < attempts) {
          await this.sleep(attempt, null, retry);
          continue;
        }
        throw failure;
      } finally {
        clearTimeout(timer);
      }
    }
  }

  private async requestStream(
    tool: string,
    binding: KeelHttpBinding,
    input: unknown,
  ): Promise<Response> {
    const request = this.build(binding, input);
    const retry = this.retryFor(tool);
    const attempts = retry ? retry.attempts : 1;
    const timeoutMs = this.policy.timeoutMs ?? 30000;
    for (let attempt = 1; ; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let response: Response;
      try {
        response = await this.fetchImpl(request.url, {
          method: request.method,
          headers: request.headers,
          body: request.body,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (error) {
        clearTimeout(timer);
        const aborted = error instanceof Error && error.name === "AbortError";
        const failure = new KeelHttpError(
          aborted ? "keel.http.timeout" : "keel.http.network_error",
          aborted
            ? `HTTP request for tool "${tool}" timed out`
            : `HTTP request for tool "${tool}" failed`,
          { retryable: true },
        );
        if (retry && attempt < attempts) {
          await this.sleep(attempt, null, retry);
          continue;
        }
        throw failure;
      }
      clearTimeout(timer);
      if (!response.ok) {
        let text = "";
        try {
          text = await response.text();
        } catch {
          text = "";
        }
        const mapped = this.mapError(tool, response.status, text);
        if (retry && mapped.retryable && attempt < attempts) {
          await this.sleep(attempt, this.retryAfter(response), retry);
          continue;
        }
        throw mapped;
      }
      return response;
    }
  }

  private async *parseSse(response: Response): AsyncIterable<unknown> {
    const body = response.body;
    if (!body) throw new KeelHttpError("keel.http.decode", "streaming response has no body");
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let dataLines: string[] = [];
    try {
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(chunk.value, { stream: true });
        let newline = buffer.indexOf("\n");
        while (newline >= 0) {
          let line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          if (line.endsWith("\r")) line = line.slice(0, -1);
          if (line === "") {
            if (dataLines.length > 0) {
              yield parseSseData(dataLines.join("\n"));
              dataLines = [];
            }
          } else if (!line.startsWith(":")) {
            const colon = line.indexOf(":");
            const field = colon < 0 ? line : line.slice(0, colon);
            let value = colon < 0 ? "" : line.slice(colon + 1);
            if (value.startsWith(" ")) value = value.slice(1);
            if (field === "data") dataLines.push(value);
          }
          newline = buffer.indexOf("\n");
        }
      }
      if (buffer.length > 0) {
        let line = buffer;
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line.startsWith("data:")) {
          let value = line.slice(5);
          if (value.startsWith(" ")) value = value.slice(1);
          dataLines.push(value);
        }
      }
      if (dataLines.length > 0) yield parseSseData(dataLines.join("\n"));
    } finally {
      try {
        await reader.cancel();
      } catch {
        /* already closed */
      }
      reader.releaseLock();
    }
  }

  async call(tool: string, input: unknown): Promise<unknown> {
    const binding = this.binding(tool);
    if (binding.streaming) {
      throw new KeelHttpError(
        "keel.http.streaming_required",
        `tool "${tool}" is streaming; use stream()`,
      );
    }
    const text = await this.requestText(tool, binding, input);
    if (text === "") return null;
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  async *stream(tool: string, input: unknown): AsyncIterable<unknown> {
    const binding = this.binding(tool);
    if (!binding.streaming || binding.streaming.kind !== "sse") {
      throw new KeelHttpError("keel.http.not_streaming", `tool "${tool}" is not an SSE binding`);
    }
    const response = await this.requestStream(tool, binding, input);
    yield* this.parseSse(response);
  }
}

export class KeelClient {
  private readonly transport: KeelTransport;

  constructor(transport: KeelTransport) {
    this.transport = transport;
  }

__METHODS__
}
'''


_PY_TEMPLATE = r'''__HEADER__
from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterator, Mapping, Protocol
__TYPE_IMPORTS__

HTTP_POLICY: dict[str, Any] = __POLICY__
BINDINGS: dict[str, list[dict[str, Any]]] = __BINDINGS__
TOOL_IDEMPOTENT: dict[str, bool] = __IDEMPOTENT__


class KeelTransport(Protocol):
    def call(self, tool: str, data: Any) -> Any: ...
    def stream(self, tool: str, data: Any) -> Iterator[Any]: ...


class KeelHttpError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        retryable: bool = False,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.retryable = retryable
        self.body = body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return str(value)


def _query_pairs(name: str, value: Any, style: str, explode: bool) -> list[tuple[str, str]]:
    if value is None:
        return []
    if isinstance(value, dict):
        if style == "deepObject":
            pairs: list[tuple[str, str]] = []

            def walk(prefix: str, node: Mapping[str, Any]) -> None:
                for key in sorted(node):
                    child = node[key]
                    if child is None:
                        continue
                    key_path = f"{prefix}[{key}]"
                    if isinstance(child, Mapping):
                        walk(key_path, child)
                    elif isinstance(child, list):
                        for item in child:
                            if item is not None:
                                pairs.append((key_path, _scalar(item)))
                    else:
                        pairs.append((key_path, _scalar(child)))

            walk(name, value)
            return pairs
        if explode:
            return [(str(key), _scalar(item)) for key, item in sorted(value.items()) if item is not None]
        flat: list[str] = []
        for key in sorted(value):
            item = value[key]
            if item is not None:
                flat.extend([str(key), _scalar(item)])
        return [(name, ",".join(flat))]
    if isinstance(value, list):
        if explode:
            return [(name, _scalar(item)) for item in value if item is not None]
        return [(name, ",".join(_scalar(item) for item in value if item is not None))]
    return [(name, _scalar(value))]


def _parse_sse_data(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return text


_MISSING = object()


class KeelHttpTransport:
    """Policy-enforcing stdlib HTTP transport for one keel/v1 manifest.

    Secrets are resolved by name from ``secrets`` (a mapping or callable); the
    manifest and generated code never contain secret values.
    """

    def __init__(
        self,
        base_url: str,
        *,
        secrets: Mapping[str, str] | Callable[[str], str | None] | None = None,
        policy: Mapping[str, Any] | None = None,
    ) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.secrets = secrets if secrets is not None else {}
        merged = dict(HTTP_POLICY)
        if policy:
            merged.update(policy)
        self.policy = merged
        allow = self.policy.get("allowTools")
        self._allow = set(allow) if isinstance(allow, list) else None
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _secret(self, name: str) -> str:
        secrets = self.secrets
        value: Any
        if callable(secrets):
            value = secrets(name)
        elif isinstance(secrets, Mapping):
            value = secrets.get(name)
        else:
            value = None
        if value is None:
            raise KeelHttpError(
                "keel.http.secret_missing",
                f"secret reference {name!r} was not resolved by the host",
            )
        return str(value)

    def _auth_headers(self) -> dict[str, str]:
        auth = self.policy.get("auth")
        if not isinstance(auth, dict):
            return {}
        kind = auth.get("kind")
        if kind == "bearer":
            return {"Authorization": "Bearer " + self._secret(str(auth.get("secret")))}
        if kind == "basic":
            raw = (str(auth.get("username", "")) + ":" + self._secret(str(auth.get("secret")))).encode("utf-8")
            return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
        if kind == "header":
            return {
                str(auth.get("header")): str(auth.get("prefix", "")) + self._secret(str(auth.get("secret")))
            }
        raise KeelHttpError("keel.http.policy", f"unsupported auth kind {kind!r}")

    def _binding(self, tool: str) -> dict[str, Any]:
        if self._allow is not None and tool not in self._allow:
            raise KeelHttpError("keel.http.blocked", f"tool {tool!r} is not allowed by policy")
        for binding in BINDINGS.get(tool, []):
            if isinstance(binding, dict) and binding.get("kind") == "http":
                return binding
        raise KeelHttpError("keel.http.unknown_tool", f"tool {tool!r} has no HTTP binding")

    def _retry(self, tool: str) -> dict[str, Any] | None:
        retry = self.policy.get("retry")
        if not isinstance(retry, dict):
            return None
        if not (TOOL_IDEMPOTENT.get(tool, False) or retry.get("retryUnsafe") is True):
            return None
        attempts = int(retry.get("maxAttempts", 1))
        if attempts <= 1:
            return None
        statuses = retry.get("retryOnStatuses")
        return {
            "attempts": attempts,
            "backoff": int(retry.get("backoffMs", 250)),
            "max_backoff": int(retry.get("maxBackoffMs", 5000)),
            "statuses": set(statuses if isinstance(statuses, list) else [429, 502, 503, 504]),
        }

    @staticmethod
    def _retry_after(headers: Any) -> float | None:
        value = headers.get("Retry-After") if headers is not None else None
        if value is None:
            return None
        try:
            seconds = float(str(value).strip())
        except ValueError:
            return None
        return seconds if seconds >= 0 else None

    @staticmethod
    def _sleep(attempt: int, retry_after: float | None, cfg: dict[str, Any]) -> None:
        delay = cfg["backoff"] * (2 ** (attempt - 1))
        if retry_after is not None:
            delay = max(delay, retry_after * 1000.0)
        delay = min(delay, float(cfg["max_backoff"]))
        if delay > 0:
            time.sleep(delay / 1000.0)

    def _map_error(self, tool: str, status: int, text: str) -> KeelHttpError:
        body: Any = text
        if text:
            try:
                body = json.loads(text)
            except ValueError:
                pass
        retry_cfg = self._retry(tool) or {}
        retry_statuses = retry_cfg.get("statuses") or {429, 502, 503, 504}
        entry = None
        fallback = None
        range_key = f"{status // 100}xx"
        for candidate in self.policy.get("errorMap") or []:
            if not isinstance(candidate, dict):
                continue
            candidate_status = candidate.get("status")
            if isinstance(candidate_status, int) and not isinstance(candidate_status, bool) and candidate_status == status:
                entry = candidate
                break
            if candidate_status == range_key and entry is None:
                entry = candidate
            if candidate_status == "default":
                fallback = candidate
        if entry is None:
            entry = fallback
        if isinstance(entry, dict):
            code = str(entry.get("code", "keel.http.error"))
            retryable = entry.get("retryable")
            if not isinstance(retryable, bool):
                retryable = status in retry_statuses
        elif 300 <= status < 400:
            code, retryable = "keel.http.redirect", False
        elif 400 <= status < 500:
            code, retryable = "keel.http.client_error", status in retry_statuses
        elif 500 <= status < 600:
            code, retryable = "keel.http.server_error", status in retry_statuses
        else:
            code, retryable = "keel.http.error", False
        return KeelHttpError(
            code,
            f"HTTP {status} from tool {tool!r}: {text[:200]}",
            status=status,
            retryable=retryable,
            body=body,
        )

    def _build(self, binding: dict[str, Any], data: Any) -> tuple[str, str, dict[str, str], bytes | None]:
        method = str(binding.get("method", "GET")).upper()
        url = str(binding.get("url", ""))
        fields: dict[str, Any] = data if isinstance(data, dict) else {}
        explicit = binding.get("parameters")
        if explicit is None:
            params: list[dict[str, Any]] = []
            path_fields: set[str] = set()
            for wire in re.findall(r"\{([^{}]+)\}", url):
                if wire not in path_fields:
                    path_fields.add(wire)
                    params.append({"in": "path", "name": wire, "field": wire})
            body_cfg = binding.get("body")
            body_absent = body_cfg is None or (
                isinstance(body_cfg, dict) and body_cfg.get("mode") == "none"
            )
            if method in {"GET", "HEAD"} and body_absent and isinstance(data, dict):
                for key in sorted(fields):
                    if key not in path_fields:
                        params.append({"in": "query", "name": key, "field": key})
        else:
            params = [item for item in (explicit or []) if isinstance(item, dict)]
        excluded: set[str] = set()
        query: list[tuple[str, str]] = []
        headers: dict[str, str] = {}
        cookies: list[str] = []
        for parameter in params:
            location = parameter.get("in")
            wire = str(parameter.get("name", ""))
            field = str(parameter.get("field", wire))
            excluded.add(field)
            value = fields.get(field)
            if value is None:
                if location == "path":
                    raise KeelHttpError("keel.http.input_missing", f"missing path parameter {field!r}")
                continue
            if location == "path":
                url = url.replace("{" + wire + "}", urllib.parse.quote(_scalar(value), safe=""))
            elif location == "query":
                style = str(parameter.get("style", "form"))
                explode = bool(parameter.get("explode", True))
                query.extend(_query_pairs(wire, value, style, explode))
            elif location == "header":
                headers[wire] = _scalar(value)
            elif location == "cookie":
                cookies.append(f"{wire}={_scalar(value)}")
        body_cfg = binding.get("body")
        body_value: Any = _MISSING
        if isinstance(body_cfg, dict):
            if body_cfg.get("mode") == "json":
                if "field" in body_cfg:
                    field_name = str(body_cfg["field"])
                    if isinstance(data, dict):
                        body_value = data.get(field_name, _MISSING)
                    else:
                        body_value = data
                elif isinstance(data, dict):
                    body_value = {key: value for key, value in data.items() if key not in excluded}
                elif data is not None:
                    body_value = data
        elif body_cfg is None and method not in {"GET", "HEAD"} and data is not None:
            body_value = data
        body: bytes | None = None
        if body_value is not _MISSING:
            body = json.dumps(body_value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        if query:
            separator = "&" if "?" in url else "?"
            url = url + separator + urllib.parse.urlencode(query, doseq=True)
        if cookies:
            headers["Cookie"] = "; ".join(cookies)
        headers.setdefault("Accept", "text/event-stream" if binding.get("streaming") else "application/json")
        headers.update(self._auth_headers())
        return method, urllib.parse.urljoin(self.base_url, url), headers, body

    def _fetch(self, tool: str, binding: dict[str, Any], data: Any) -> Any:
        method, url, headers, body = self._build(binding, data)
        retry = self._retry(tool)
        attempts = retry["attempts"] if retry else 1
        timeout_ms = self.policy.get("timeoutMs", 30000)
        timeout = float(timeout_ms) / 1000.0 if isinstance(timeout_ms, (int, float)) else 30.0
        attempt = 1
        while True:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                response = self._opener.open(request, timeout=timeout)
                status = int(getattr(response, "status", 200))
                if 200 <= status < 300:
                    return response
                raw = response.read()
                headers_obj = getattr(response, "headers", None)
                response.close()
                error = self._map_error(tool, status, raw.decode("utf-8", "replace"))
                if error.retryable and retry and attempt < attempts:
                    self._sleep(attempt, self._retry_after(headers_obj), retry)
                    attempt += 1
                    continue
                raise error
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                headers_obj = exc.headers
                status = int(exc.code)
                exc.close()
                error = self._map_error(tool, status, raw.decode("utf-8", "replace"))
                if error.retryable and retry and attempt < attempts:
                    self._sleep(attempt, self._retry_after(headers_obj), retry)
                    attempt += 1
                    continue
                raise error from None
            except urllib.error.URLError as exc:
                if isinstance(exc.reason, TimeoutError):
                    error = KeelHttpError(
                        "keel.http.timeout", f"HTTP request for tool {tool!r} timed out", retryable=True
                    )
                else:
                    error = KeelHttpError(
                        "keel.http.network_error",
                        f"HTTP request for tool {tool!r} failed: {exc.reason}",
                        retryable=True,
                    )
                if retry and attempt < attempts:
                    self._sleep(attempt, None, retry)
                    attempt += 1
                    continue
                raise error from None
            except TimeoutError:
                error = KeelHttpError(
                    "keel.http.timeout", f"HTTP request for tool {tool!r} timed out", retryable=True
                )
                if retry and attempt < attempts:
                    self._sleep(attempt, None, retry)
                    attempt += 1
                    continue
                raise error from None
            except OSError as exc:
                error = KeelHttpError(
                    "keel.http.network_error",
                    f"HTTP request for tool {tool!r} failed: {exc}",
                    retryable=True,
                )
                if retry and attempt < attempts:
                    self._sleep(attempt, None, retry)
                    attempt += 1
                    continue
                raise error from None

    def call(self, tool: str, data: Any) -> Any:
        binding = self._binding(tool)
        if binding.get("streaming"):
            raise KeelHttpError(
                "keel.http.streaming_required", f"tool {tool!r} is streaming; use stream()"
            )
        response = self._fetch(tool, binding, data)
        try:
            raw = response.read()
        except TimeoutError:
            raise KeelHttpError(
                "keel.http.timeout",
                f"HTTP response for tool {tool!r} timed out",
                status=getattr(response, "status", None),
                retryable=True,
            ) from None
        except OSError as exc:
            raise KeelHttpError(
                "keel.http.network_error",
                f"HTTP response for tool {tool!r} failed: {exc}",
                status=getattr(response, "status", None),
                retryable=True,
            ) from None
        finally:
            response.close()
        if not raw:
            return None
        text = raw.decode("utf-8")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def stream(self, tool: str, data: Any) -> Iterator[Any]:
        binding = self._binding(tool)
        streaming = binding.get("streaming")
        if not isinstance(streaming, dict) or streaming.get("kind") != "sse":
            raise KeelHttpError("keel.http.not_streaming", f"tool {tool!r} is not an SSE binding")
        response = self._fetch(tool, binding, data)

        def events() -> Iterator[Any]:
            data_lines: list[str] = []
            try:
                try:
                    for raw_line in response:
                        line = raw_line.decode("utf-8").rstrip("\r\n")
                        if line == "":
                            if data_lines:
                                yield _parse_sse_data("\n".join(data_lines))
                                data_lines = []
                            continue
                        if line.startswith(":"):
                            continue
                        field, separator, value = line.partition(":")
                        if separator and value.startswith(" "):
                            value = value[1:]
                        if field == "data":
                            data_lines.append(value)
                    if data_lines:
                        yield _parse_sse_data("\n".join(data_lines))
                except TimeoutError:
                    raise KeelHttpError(
                        "keel.http.timeout",
                        f"HTTP stream for tool {tool!r} timed out",
                        status=getattr(response, "status", None),
                        retryable=True,
                    ) from None
                except OSError as exc:
                    raise KeelHttpError(
                        "keel.http.network_error",
                        f"HTTP stream for tool {tool!r} failed: {exc}",
                        status=getattr(response, "status", None),
                        retryable=True,
                    ) from None
            finally:
                response.close()

        return events()


class KeelClient:
    def __init__(self, transport: KeelTransport) -> None:
        self.transport = transport

__METHODS__
'''


def gen_typescript_client(
    *,
    header: str,
    named_refs: list[str],
    tools: list[dict[str, Any]],
    bindings: dict[str, list[dict[str, Any]]],
    idempotent: dict[str, bool],
    http_policy: dict[str, Any],
) -> str:
    imports = ""
    if named_refs:
        imports = (
            "import type { "
            + ", ".join(sorted(named_refs))
            + ' } from "./types";\n'
        )
    methods: list[str] = []
    for tool in tools:
        name = tool["name"]
        method = tool["method"]
        input_type = tool["input_type"]
        output_type = tool["output_type"]
        summary = str(tool.get("summary", "")).replace("*/", "* /")
        methods.extend(
            [
                f"  /** {summary} */",
                f"  async {method}(input: {input_type}): Promise<{output_type}> {{",
                f'    return (await this.transport.call("{name}", input)) as {output_type};',
                "  }",
                "",
            ]
        )
        stream_method = tool.get("stream_method")
        if stream_method:
            methods.extend(
                [
                    f"  async *{stream_method}(input: {input_type}): AsyncIterable<{output_type}> {{",
                    "    if (!this.transport.stream) {",
                    '      throw new Error("transport does not support streaming");',
                    "    }",
                    f'    yield* (this.transport.stream("{name}", input) as AsyncIterable<{output_type}>);',
                    "  }",
                    "",
                ]
            )
    bindings_lines = []
    for name in sorted(bindings):
        bindings_lines.append(
            "  " + canonical_json(name) + ": " + canonical_json(bindings[name]) + ","
        )
    bindings_literal = "{\n" + "\n".join(bindings_lines) + "\n}"
    idempotent_lines = [
        f"  {canonical_json(name)}: {'true' if idempotent.get(name) else 'false'},"
        for name in sorted(bindings)
    ]
    idempotent_literal = "{\n" + "\n".join(idempotent_lines) + "\n}"
    source = (
        _TS_TEMPLATE.replace("__HEADER__", header.rstrip())
        .replace("__TYPE_IMPORTS__", imports)
        .replace("__POLICY__", canonical_json(http_policy))
        .replace("__IDEMPOTENT__", idempotent_literal)
        .replace("__BINDINGS__", bindings_literal)
        .replace("__METHODS__", "\n".join(methods).rstrip())
    )
    return source.rstrip() + "\n"


def gen_python_client(
    *,
    header: str,
    named_refs: list[str],
    tools: list[dict[str, Any]],
    bindings: dict[str, list[dict[str, Any]]],
    idempotent: dict[str, bool],
    http_policy: dict[str, Any],
) -> str:
    imports = ""
    if named_refs:
        names = ", ".join(sorted(named_refs))
        imports = (
            "\ntry:\n"
            f"    from .keel_types import {names}\n"
            "except ImportError:  # standalone module import\n"
            f"    from keel_types import {names}\n"
        )
    methods: list[str] = []
    for tool in tools:
        name = tool["name"]
        method = tool["method"]
        input_type = tool["input_type"]
        output_type = tool["output_type"]
        methods.extend(
            [
                f"    def {method}(self, data: {input_type}) -> {output_type}:",
                f"        return self.transport.call({name!r}, data)",
                "",
            ]
        )
        stream_method = tool.get("stream_method")
        if stream_method:
            methods.extend(
                [
                    f"    def {stream_method}(self, data: {input_type}) -> Iterator[{output_type}]:",
                    '        stream = getattr(self.transport, "stream", None)',
                    "        if stream is None:",
                    '            raise RuntimeError("transport does not support streaming")',
                    f"        return stream({name!r}, data)",
                    "",
                ]
            )
    bindings_lines = [
        f"    {name!r}: {_py_literal(bindings[name])},"
        for name in sorted(bindings)
    ]
    bindings_literal = "{\n" + "\n".join(bindings_lines) + "\n}"
    idempotent_literal = (
        "{"
        + ", ".join(
            f"{name!r}: {'True' if idempotent.get(name) else 'False'}"
            for name in sorted(bindings)
        )
        + "}"
    )
    source = (
        _PY_TEMPLATE.replace("__HEADER__", header.rstrip())
        .replace("__TYPE_IMPORTS__", imports)
        .replace("__POLICY__", _py_struct(http_policy))
        .replace("__IDEMPOTENT__", idempotent_literal)
        .replace("__BINDINGS__", bindings_literal)
        .replace("__METHODS__", "\n".join(methods).rstrip())
    )
    return source.rstrip() + "\n"
