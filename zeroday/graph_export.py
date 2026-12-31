"""Coverage/graph visualization export for the dual graph.

Pure rendering over ``DualGraph.export_graph()`` dicts (nodes/edges/
summary/coverage): JSON for tooling, Graphviz DOT for humans.
Endpoint nodes are shaded by coverage pct (red = untested, amber =
partial, green = fully tested); findings by status (confirmed red,
lead/suspected amber, hardening blue, fixed green). Labels are
escaped; the export dict is already redacted by the graph layer, so
no secrets reach either format.
"""
from __future__ import annotations

import json
from pathlib import Path

_SHAPES = {
    "host": "box", "service": "box", "endpoint": "ellipse",
    "param": "note", "identity": "house",
    "goal": "doubleoctagon", "intent": "diamond", "fact": "note",
    "finding": "octagon", "coverage": "component",
}

_FINDING_FILL = {
    "confirmed": "#f4b8b8", "regressed": "#f4b8b8",
    "lead": "#f7dc9a", "suspected": "#f7dc9a",
    "hardening": "#b8d4f4", "fixed": "#b8e6b8",
    "refuted": "#d9d9d9", "false_positive": "#d9d9d9",
    "accepted_risk": "#e4d4f4",
}


def _coverage_fill(pct) -> str:
    try:
        pct = float(pct)
    except (TypeError, ValueError):
        return "#ffffff"
    if pct >= 100:
        return "#b8e6b8"
    if pct > 0:
        return "#f7dc9a"
    return "#f4b8b8"


def _escape(text) -> str:
    return str(text or "").replace("\\", "\\\\").replace('"', '\\"') \
        .replace("\n", "\\n")


def to_json(export: dict, indent: int = 2) -> str:
    """Serialize an export_graph() dict to JSON text."""
    return json.dumps(export, indent=indent, sort_keys=False,
                      default=str)


def to_dot(export: dict, title: str | None = None) -> str:
    """Render an export_graph() dict as Graphviz DOT.

    Node ids are positional (``n0``, ``n1``, …) so arbitrary refs and
    labels never need DOT-identifier escaping; the stable ref rides
    in the label's second line / tooltip.
    """
    nodes = export.get("nodes") or []
    edges = export.get("edges") or []
    summary = export.get("summary") or {}
    cov = export.get("coverage") or {}
    graph_title = title or (
        f"dual graph {export.get('target') or ''} "
        f"coverage {cov.get('pct', 0)}% "
        f"({summary.get('nodes', len(nodes))} nodes, "
        f"{summary.get('edges', len(edges))} edges)").strip()
    lines = ["digraph dual_graph {",
             '  rankdir=LR;',
             '  graph [label="%s", labelloc=t, fontsize=13];'
             % _escape(graph_title),
             '  node [style="filled,rounded", fontsize=10, '
             'fontname="sans-serif"];',
             '  edge [fontsize=8, fontname="sans-serif", color="#666666"];']
    ids = {}
    for i, node in enumerate(nodes):
        node_id = f"n{i}"
        ids[node.get("ref")] = node_id
        kind = node.get("kind") or "unknown"
        label = node.get("label") or node.get("title") or node.get("ref")
        extra = ""
        if kind == "endpoint" and node.get("coverage_pct") is not None:
            extra = f"\\ncoverage {node['coverage_pct']}%"
            fill = _coverage_fill(node["coverage_pct"])
        elif kind == "finding":
            extra = f"\\n[{node.get('status') or '?'}]"
            fill = _FINDING_FILL.get(node.get("status") or "", "#ffffff")
        elif kind == "intent":
            extra = f"\\n[{node.get('status') or 'open'}]"
            fill = "#f7dc9a" if node.get("status") in (
                "", "open", "running", "blocked", "stalled") \
                else "#b8e6b8"
        elif kind == "identity":
            fill = "#e4d4f4"
        elif kind in ("host", "service"):
            fill = "#d4e6f4"
        else:
            fill = "#ffffff"
        lines.append(
            '  %s [label="%s: %s%s", shape=%s, fillcolor="%s", '
            'tooltip="%s"];' % (
                node_id, _escape(kind), _escape(label), extra,
                _SHAPES.get(kind, "ellipse"), fill,
                _escape(node.get("ref"))))
    for edge in edges:
        src, dst = ids.get(edge.get("src")), ids.get(edge.get("dst"))
        if src is None or dst is None:
            continue
        lines.append('  %s -> %s [label="%s"];'
                     % (src, dst, _escape(edge.get("rel"))))
    lines.append("}")
    return "\n".join(lines) + "\n"


def export_json(graph, target: str | None = None,
                hunt_id: str | None = None, indent: int = 2) -> str:
    return to_json(graph.export_graph(target, hunt_id), indent=indent)


def export_dot(graph, target: str | None = None,
               hunt_id: str | None = None) -> str:
    return to_dot(graph.export_graph(target, hunt_id))


def write_export(graph, path, *, fmt: str = "json",
                 target: str | None = None,
                 hunt_id: str | None = None) -> Path:
    """Write a JSON or DOT export to ``path``; returns the path."""
    fmt = str(fmt or "json").lower()
    if fmt == "json":
        text = export_json(graph, target, hunt_id)
    elif fmt == "dot":
        text = export_dot(graph, target, hunt_id)
    else:
        raise ValueError(f"unknown export format {fmt!r} (json|dot)")
    out = Path(path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return out
