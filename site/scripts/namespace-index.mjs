const registry = (name) => `registry/${name}-registry.json`;

// This is a reading index, not an admission or capability lookup.
export function namespaceIndex(read) {
  const rows = [];
  function add(role, file, field, key, describe = () => ({}), document = read(file)) {
    const values = field.split("/").reduce((node, key) => node?.[key], document);
    if (!Array.isArray(values)) throw new Error(`Missing namespace input ${file}#/${field}`);
    const seen = new Set();
    values.forEach((entry, index) => {
      const value = key ? entry[key] : entry;
      if (typeof value !== "string" || !value || seen.has(value))
        throw new Error(`Missing or duplicate ${role} at ${file}#/${field}/${index}`);
      seen.add(value);
      const pointer = `/${field}/${index}`;
      rows.push({ role, value, file, pointer, ...describe(entry) });
    });
  }
  const layer = read(registry("contract")).event_kind_registry.protocol_layers;
  const layerByKind = new Map(Object.entries(layer.event_kinds).flatMap(([name, kinds]) => kinds.map((kind) => [kind, name])));
  add("Event.kind", registry("event-kind"), "event_kinds", "event_kind", (e) => ({
    status: e.status, domain: e.category, layer: layerByKind.get(e.event_kind), carrier: e.wire_scope,
    related: [e.payload_schema_ref].filter(Boolean),
    href: `/zh/catalog/event-kinds/${encodeURIComponent(e.event_kind)}/`,
  }));
  add("Capability action", registry("capability-action"), "actions", "action", (e) => ({
    domain: e.category, carrier: e.event_mapping_kind, related: e.target_event_kinds,
  }));
  const operationDoc = read(registry("operation"));
  const surfaceByOperation = new Map(operationDoc.surface_groups.flatMap((g) => g.operations.map((id) => [id, g.surface])));
  add("Operation", registry("operation"), "operations", "operation_id", (e) => ({
    status: e.status, domain: surfaceByOperation.get(e.operation_id), carrier: e.http,
    related: [e.request_schema_ref, e.response_schema_ref].filter(Boolean),
    href: `/zh/catalog/operations/${encodeURIComponent(e.operation_id)}/`,
  }), operationDoc);
  add("Schema", registry("schema"), "schemas", "schema_id", (e) => ({
    status: e.status ?? "active", carrier: e.consumer_binding?.kind,
    related: [e.file, e.consumer_binding?.selector].filter(Boolean),
    href: `/zh/catalog/schemas/${encodeURIComponent(e.schema_id)}/`,
  }));
  const profiles = "profiles/conformance-profiles.json";
  const profileDoc = read(profiles);
  for (const field of ["implementation_profiles", "deployment_profiles", "hardening_profiles", "vector_groups"])
    add(field === "vector_groups" ? "Vector group" : "Profile", profiles, field, null, (e) => ({
      domain: field, href: `/zh/catalog/profiles/${encodeURIComponent(e)}/`,
    }), profileDoc);
  add("Feature", registry("contract"), "feature_registry/features", "feature_id", (e) => ({ status: e.status }));
  add("Vector", registry("vector"), "vectors", "vector_id", (e) => {
    if (e.vector_id.split(".")[2] !== e.domain) throw new Error(`Vector ID and domain disagree: ${e.vector_id}`);
    return {
      status: e.status, domain: e.domain, related: e.source_refs,
      carrier: e.scope ?? (e.applies_to_fixtures ? "fixture" : e.applies_to_profiles ? "profile" : e.applies_to_vector_groups ? "vector group" : undefined),
    };
  });
  add("Account Data key", registry("account-data-key"), "account_data_key_patterns", "key_pattern", (e) => ({
    status: e.status, domain: e.scope, carrier: e.storage,
    related: [e.encrypted_value_schema, e.plaintext_schema].filter(Boolean),
  }));
  add("Proof context", registry("proof-context"), "contexts", "context", (e) => ({
    domain: e.object_family, related: [e.schema_ref, e.defined_in].filter(Boolean),
  }));
  add("Proof domain", registry("proof-context"), "domain_separations", "domain", (e) => ({
    domain: e.object_family, carrier: e.primitive, related: [e.schema_ref, e.defined_in].filter(Boolean),
  }));
  add("Exporter label", registry("exporter-label"), "labels", "label", (e) => ({
    carrier: e.primitive, related: [e.defined_in].filter(Boolean),
  }));
  const keys = new Set();
  for (const { role, value } of rows) {
    const identity = JSON.stringify([role, value]);
    if (keys.has(identity)) throw new Error(`Duplicate namespace index identity ${identity}`);
    keys.add(identity);
  }
  return rows;
}
