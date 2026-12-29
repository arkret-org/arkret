"""Read-only naming inputs for one analysis or a family of isolated mutations."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from .naming import (
    SchemaReferenceContext,
    enumerate_property_owners,
    enumerate_schema_enums,
    enumerate_schema_nodes,
    enumerate_schema_properties,
    enumerate_schema_type_names,
)


def _readonly(*args, **kwargs):
    raise TypeError("schema snapshot is read-only")


class _Object(dict):
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _readonly


class _Array(list):
    __setitem__ = __delitem__ = __iadd__ = __imul__ = _readonly
    append = clear = extend = insert = pop = remove = reverse = sort = _readonly


def _freeze(value):
    # Preserve dict/list checks and JSON encoding used by schema predicates.
    if isinstance(value, dict):
        return _Object((k, _freeze(v)) for k, v in value.items())
    if isinstance(value, list):
        return _Array(map(_freeze, value))
    return value


@dataclass(frozen=True)
class SchemaFile:
    """Only facts derived from this file may survive a graph change."""

    name: str
    document: Any

    @cached_property
    def context(self):
        return SchemaReferenceContext(self.document)

    @cached_property
    def nodes(self):
        return tuple(enumerate_schema_nodes(self.name, self.document, reference_context=self.context))

    @cached_property
    def owners(self):
        return tuple(enumerate_property_owners(self.name, self.document, nodes=self.nodes))

    @cached_property
    def properties(self):
        return tuple(enumerate_schema_properties(self.name, self.document, nodes=self.nodes))

    @cached_property
    def types(self):
        return tuple(enumerate_schema_type_names(self.name, self.document, nodes=self.nodes))

    @cached_property
    def enums(self):
        return tuple(enumerate_schema_enums(self.name, self.document, nodes=self.nodes))


class SchemaIndex(Mapping[str, Any]):
    """Keep local positions across overlays, rebuild all graph-dependent facts."""

    def __init__(self, documents: Mapping[str, Any], *, base: SchemaIndex | None = None):
        self._files = {} if base is None else base._files.copy()
        for name, document in documents.items():
            self._files[name] = SchemaFile(name, _freeze(document))
        self._references = {}
        self._terminals = {}

    def __getitem__(self, name):
        return self._files[name].document

    def __iter__(self):
        return iter(self._files)

    def __len__(self):
        return len(self._files)

    def file(self, name: str) -> SchemaFile:
        return self._files[name]

    def reference(self, file_name, ref, resolve):
        key = file_name, ref
        if key not in self._references:
            self._references[key] = resolve(self, file_name, ref)
        return self._references[key]

    def terminal_constraints(self, file_name, shape, resolve):
        # Only memoize complete queries. Recursive visits have path-dependent cycle guards.
        if not isinstance(shape, _Object):
            return resolve(self, file_name, shape)
        key = file_name, id(shape)
        if key not in self._terminals:
            self._terminals[key] = shape, resolve(self, file_name, shape)
        return self._terminals[key][1]


def schema_file(documents, name: str) -> SchemaFile:
    if isinstance(documents, SchemaIndex):
        return documents.file(name)
    return SchemaFile(name, documents[name])
