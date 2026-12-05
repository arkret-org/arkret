import type { JsonSchema } from "./types";

/**
 * Resolve a JSON Pointer against a root schema document. Supports the
 * subset Arkret actually uses: same-doc fragments (`#/$defs/Foo`) and
 * sibling-file fragments (`./event-envelope.schema.json`, `./event-envelope.schema.json#/...`).
 *
 * Cross-file resolution requires the caller to provide a `loadFile` callback
 * because the loader differs between build-time (artifacts.ts) and any future
 * dev-time tooling.
 */
export interface DerefContext {
  /** The current schema document, used for in-doc `$ref: "#/..."`. */
  doc: JsonSchema;
  /** Identity of the current document (e.g. "schemas/space.schema.json"). */
  docId: string;
  /** Resolves a sibling file path into another schema document. */
  loadFile?: (relativeRef: string) => JsonSchema | undefined;
  /** Tracks visited refs to break cycles. */
  visited?: Set<string>;
  /** First expanded occurrence of a shared schema in the current tree. */
  expanded?: Map<string, string>;
}

const POINTER_DECODE = (token: string) => token.replace(/~1/g, "/").replace(/~0/g, "~");
const ANNOTATIONS = new Set(["$ref", "$comment", "$id", "$schema", "title", "description", "examples", "default"]);

export function siblingAssertions(node: JsonSchema): JsonSchema {
  return Object.fromEntries(Object.entries(node).filter(([key]) =>
    !ANNOTATIONS.has(key) && !key.startsWith("x-")
  ));
}

export function resolvePointer(doc: JsonSchema, reference: string): JsonSchema | boolean | undefined {
  const pointer = reference.startsWith("#") ? decodeURIComponent(reference.slice(1)) : reference;
  if (pointer === "") return doc;
  if (!pointer.startsWith("/")) return undefined;
  const parts = pointer.slice(1).split("/").map(POINTER_DECODE);
  let cur: unknown = doc;
  for (const part of parts) {
    if (cur && typeof cur === "object" && Object.hasOwn(cur, part)) {
      cur = (cur as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return typeof cur === "boolean" || (cur && typeof cur === "object" && !Array.isArray(cur))
    ? cur as JsonSchema | boolean
    : undefined;
}

export function deref(node: JsonSchema | boolean, ctx: DerefContext): {
  node: JsonSchema | boolean;
  context: DerefContext;
} {
  if (typeof node !== "object" || !node.$ref) return { node, context: ctx };
  const ref = node.$ref;
  const [filePart, fragment] = ref.split("#");
  const tail = filePart.replace(/^(?:https:\/\/arkret\.org\/v1\/schemas\/|\.\/|schemas\/)/, "");
  const docId = tail ? `schemas/${tail}` : ctx.docId;
  const doc = tail ? ctx.loadFile?.(docId) : ctx.doc;
  const target = doc && resolvePointer(doc, fragment ? `#${fragment}` : "");
  if (!doc || target === undefined) return { node, context: ctx };
  const cycleKey = `${docId}#${fragment ?? ""}`;
  if (ctx.visited?.has(cycleKey)) {
    return { node: { ...node, description: node.description ?? `cycle: ${ref}` }, context: ctx };
  }
  const visited = new Set(ctx.visited).add(cycleKey);
  const context = { ...ctx, doc, docId, visited };
  if (typeof target === "object" && target.$ref && Object.keys(siblingAssertions(target)).length) {
    return { node: target, context };
  }
  return deref(target, context);
}

export function referenceKey(context: DerefContext, reference: string): string {
  const [file, fragment] = reference.split("#");
  const tail = file.replace(/^(?:https:\/\/arkret\.org\/v1\/schemas\/|\.\/|schemas\/)/, "");
  return `${tail ? `schemas/${tail}` : context.docId}#${fragment ?? ""}`;
}
