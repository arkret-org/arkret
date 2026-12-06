import type { JsonSchema, SchemaRow } from "./types";
import { deref, referenceKey, siblingAssertions, type DerefContext } from "./deref";

/**
 * Convert a JSON Schema into a flat tree of {@link SchemaRow}s suitable for
 * the SchemaViewer component. Handles:
 *
 *   - object properties with `required`
 *   - array items / prefixItems
 *   - oneOf / anyOf / allOf composition (rendered as composition rows)
 *   - `$ref` (resolved via deref)
 *   - `enum` and `const` (kept on the row as enumValues)
 *
 * Anything we cannot represent cleanly is surfaced as a textual type
 * (e.g. "object" or "?"). This keeps the renderer honest — we don't lie
 * about coverage by silently dropping shape.
 */
/** Bound inline expansion. Deeper constraints are available in the source JSON. */
const MAX_DEPTH = 4;

export function walkSchema(root: JsonSchema | boolean, ctx: DerefContext): SchemaRow {
  return buildRow("$", "$", root, true, { ...ctx, expanded: new Map() }, 0);
}

function buildRow(
  path: string,
  name: string,
  node: JsonSchema | boolean,
  required: boolean,
  ctx: DerefContext,
  depth: number
): SchemaRow {
  if (depth > MAX_DEPTH) {
    return {
      path,
      name,
      required,
      type: "…",
      description: `recursion truncated at depth ${MAX_DEPTH}; see source schema for full shape`,
    };
  }
  // JSON Schema 2020-12 allows a boolean in any sub-schema slot:
  // `true` accepts anything, `false` rejects everything. They aren't
  // objects, so the rest of this function — `.$ref`, `'default' in node`,
  // composition keys — would crash on them.
  if (typeof node !== "object" || node === null) {
    return {
      path,
      name,
      required,
      type: node === false ? "never" : "any",
    };
  }
  const refTarget = node.$ref;
  const refHref = refTarget ? `/artifacts/${referenceKey(ctx, refTarget)}` : undefined;
  if (refTarget && depth >= 2) {
    return { path, name, required, type: "$ref", ref: refTarget, refHref,
      description: node.description ?? "引用定义及完整约束见链接中的 canonical Schema。" };
  }
  const siblings = refTarget ? siblingAssertions(node) : undefined;
  if (refTarget && siblings && Object.keys(siblings).length > 0) {
    const referenced = buildRow(`${path}.$ref`, "$ref", { $ref: refTarget }, false, ctx, depth + 1);
    const local = buildRow(`${path}.constraints`, "同级约束", siblings, false, ctx, depth + 1);
    referenced.composition = "allOf";
    local.composition = "allOf";
    return { path, name, required, type: "allOf[2]", ref: refTarget, description: node.description, children: [referenced, local] };
  }
  const { node: resolved, context } = deref(node, ctx);
  if (typeof resolved === "boolean") {
    return { path, name, required, type: resolved ? "any" : "never", ref: refTarget };
  }
  if (resolved !== node && resolved.$ref && Object.keys(siblingAssertions(resolved)).length) {
    const row = buildRow(path, name, resolved, required, context, depth + 1);
    return { ...row, ref: refTarget, description: node.description ?? row.description };
  }
  const description = node.description ?? resolved.description;
  const example = pickExample(node) ?? pickExample(resolved);
  const enumValues = resolved.enum ?? (resolved.const !== undefined ? [resolved.const] : undefined);
  const bounds = ["minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems",
    "minProperties", "maxProperties", "exclusiveMinimum", "exclusiveMaximum", "uniqueItems"];
  const constraints = Object.fromEntries(bounds.filter(key => key in resolved).map(key => [key, resolved[key]]));
  if (resolved.additionalProperties === false) constraints.additionalProperties = false;
  const row: SchemaRow = {
    path,
    name,
    required,
    type: typeLabel(resolved),
    requiredNames: resolved.required,
    description,
    enumValues,
    format: resolved.format,
    pattern: resolved.pattern,
    example,
    constraints,
    ref: refTarget,
    refHref,
  };
  if (refTarget && (resolved.properties || resolved.items || resolved.allOf || resolved.anyOf || resolved.oneOf)) {
    const key = referenceKey(ctx, refTarget);
    const first = ctx.expanded?.get(key);
    if (first !== undefined) {
      return { ...row, refPath: first };
    }
    ctx.expanded?.set(key, path);
  }

  // composition (oneOf / anyOf / allOf)
  for (const key of ["oneOf", "anyOf", "allOf"] as const) {
    const branches = resolved[key];
    if (Array.isArray(branches) && branches.length > 0) {
      row.children = (row.children ?? []).concat(
        branches.map((branch, i) => {
          const r = buildRow(`${path}.${key}[${i}]`, `${key}[${i}]`, branch, false, context, depth + 1);
          r.composition = key;
          return r;
        })
      );
    }
  }

  // Preserve conditional constraints as branches, never as global requirements.
  for (const key of ["if", "then", "else", "not"] as const) {
    if (resolved[key] !== undefined) {
      const branch = buildRow(`${path}.${key}`, key, resolved[key] as JsonSchema, false, context, depth + 1);
      branch.composition = key;
      row.children = (row.children ?? []).concat(branch);
    }
  }

  // object
  if (resolved.type === "object" || (!resolved.type && resolved.properties)) {
    const props = resolved.properties ?? {};
    const requiredSet = new Set(resolved.required ?? []);
    const childRows = Object.entries(props).map(([prop, sub]) =>
      buildRow(`${path}.${prop}`, prop, sub, requiredSet.has(prop), context, depth + 1)
    );
    if (resolved.patternProperties) {
      for (const [pattern, sub] of Object.entries(resolved.patternProperties)) {
        childRows.push(
          buildRow(`${path}./${pattern}/`, `(${pattern})`, sub, false, context, depth + 1)
        );
      }
    }
    if (childRows.length) row.children = (row.children ?? []).concat(childRows);
  }

  // array
  if (resolved.type === "array" && resolved.items && !Array.isArray(resolved.items)) {
    row.children = (row.children ?? []).concat([
      buildRow(`${path}[]`, "items", resolved.items, false, context, depth + 1),
    ]);
  }
  if (Array.isArray(resolved.prefixItems)) {
    row.children = (row.children ?? []).concat(
      resolved.prefixItems.map((sub, i) =>
      buildRow(`${path}[${i}]`, `[${i}]`, sub, false, context, depth + 1)
      )
    );
  }

  if (depth === 0 && !row.children?.length && resolved.$defs) {
    row.children = Object.entries(resolved.$defs).map(([key, definition]) =>
      buildRow(`$.$defs.${key}`, key, definition, false, context, depth + 1)
    );
  }

  return row;
}

function typeLabel(node: JsonSchema): string {
  if (node.const !== undefined) return `const ${JSON.stringify(node.const)}`;
  if (node.enum) {
    const types = new Set(node.enum.map((v) => typeof v));
    if (types.size === 1 && types.has("string")) return "string (enum)";
    return `enum (${node.enum.length})`;
  }
  if (Array.isArray(node.type)) return node.type.join(" | ");
  if (typeof node.type === "string") {
    if (node.type === "array") {
      const items = node.items;
      if (items && !Array.isArray(items)) {
        return `array<${typeLabel(items)}>`;
      }
      return "array";
    }
    if (node.type === "string" && node.format) return `string (${node.format})`;
    return node.type;
  }
  if (node.oneOf) return `oneOf[${node.oneOf.length}]`;
  if (node.anyOf) return `anyOf[${node.anyOf.length}]`;
  if (node.allOf) return `allOf[${node.allOf.length}]`;
  if (node.$ref) return `$ref ${node.$ref}`;
  if (node.properties) return "object";
  return "?";
}

function pickExample(node: JsonSchema): unknown {
  if (Array.isArray(node.examples) && node.examples.length > 0) return node.examples[0];
  if ("default" in node) return node.default;
  return undefined;
}
