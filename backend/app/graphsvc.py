"""Enterprise asset/dependency graph reasoning with NetworkX.

Edge direction: source --relation--> target means "source depends on target".
"""
from __future__ import annotations

import time
from typing import Any

import networkx as nx

from .db import Asset, BusinessService, Dependency, session_scope

CRIT_WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_GRAPH_CACHE: dict[str, Any] = {"ts": 0.0, "payload": None}


def invalidate_cache() -> None:
    _GRAPH_CACHE["ts"] = 0.0
    _GRAPH_CACHE["payload"] = None


def build_graph(include_unknown: bool = False) -> nx.DiGraph:
    g = nx.DiGraph()
    with session_scope() as s:
        assets = s.query(Asset).all()
        known = {a.id for a in assets if a.known or include_unknown}
        for a in assets:
            if a.id in known:
                g.add_node(a.id, **a.to_dict())
        for d in s.query(Dependency).all():
            if d.source in known and d.target in known:
                g.add_edge(d.source, d.target, relation=d.relation, criticality=d.criticality, discovered=d.discovered)
    return g


def dependents(g: nx.DiGraph, asset_id: str) -> set[str]:
    """Assets that (transitively) depend on asset_id."""
    return nx.ancestors(g, asset_id) if asset_id in g else set()


def dependencies(g: nx.DiGraph, asset_id: str) -> set[str]:
    return nx.descendants(g, asset_id) if asset_id in g else set()


def business_impact(asset_ids: list[str]) -> dict[str, Any]:
    g = build_graph()
    affected_assets: set[str] = set()
    for a in asset_ids:
        affected_assets |= {a} | dependents(g, a)
    services = []
    with session_scope() as s:
        for bs in s.query(BusinessService).all():
            hit = sorted(set(bs.assets) & (affected_assets | set(asset_ids)))
            if hit:
                services.append({"id": bs.id, "name": bs.name, "tier": bs.tier, "rto_minutes": bs.rto_minutes,
                                 "revenue_per_hour": bs.revenue_per_hour, "affected_assets": hit,
                                 "direct": bool(set(bs.assets) & set(asset_ids))})
    exposure = sum(s_["revenue_per_hour"] for s_ in services if s_["direct"])
    blast = len(affected_assets)
    return {"affected_assets": sorted(affected_assets), "services": services, "blast_radius": blast,
            "revenue_at_risk_per_hour": exposure,
            "centrality": {a: round(nx.degree_centrality(g).get(a, 0.0), 3) for a in asset_ids}}


def recovery_sequence(service_id: str) -> list[dict[str, Any]]:
    """Dependency-aware recovery order (dependencies first) for a business service."""
    g = build_graph()
    with session_scope() as s:
        bs = s.get(BusinessService, service_id)
        members = [a for a in bs.assets if a in g] if bs else []
    sub = g.subgraph(set(members) | {d for m in members for d in dependencies(g, m) if d in members})
    try:
        order = list(reversed(list(nx.topological_sort(sub))))
    except nx.NetworkXUnfeasible:
        order = members
    out = []
    for i, a in enumerate(order):
        node = g.nodes[a]
        out.append({"order": i + 1, "asset_id": a, "hostname": node.get("hostname"), "type": node.get("asset_type"),
                    "depends_on": sorted(set(g.successors(a)) & set(order))})
    return out


def graph_payload() -> dict[str, Any]:
    now = time.time()
    if _GRAPH_CACHE["payload"] is not None and (now - _GRAPH_CACHE["ts"]) < 2.5:
        return _GRAPH_CACHE["payload"]

    g = build_graph()
    from .cloud_findings import CloudLink
    from .db import Alert
    from sqlalchemy import func
    with session_scope() as s:
        counts = dict(s.query(CloudLink.asset_id,func.count()).join(Alert,Alert.id==CloudLink.alert_id)
                      .filter(Alert.status.in_(("new","triaged","correlated"))).group_by(CloudLink.asset_id).all())
        services = {bs.id: bs.to_dict() for bs in s.query(BusinessService).all()}
    svc_of: dict[str, list[str]] = {}
    for sid, bs in services.items():
        for a in bs["assets"]:
            svc_of.setdefault(a, []).append(sid)
    cent = nx.degree_centrality(g) if len(g) else {}
    from .host import classifier
    nodes = []
    for n, data in g.nodes(data=True):
        sw = dict(data.get("software") or {})
        if "classification_tier" not in sw or "risk_score" not in sw:
            sw.update(classifier.classify_asset({"id": n, **data}))
        nodes.append({**data, "cloud_alerts":counts.get(n,0), "software": sw, "services": svc_of.get(n, []), "centrality": round(cent.get(n, 0), 3)})
    edges = [{"id": f"{u}->{v}", "source": u, "target": v, **d} for u, v, d in g.edges(data=True)]
    from .cloud_graph import project
    cloud_edges, trails = project(nodes)
    edges.extend(cloud_edges)
    g.add_edges_from((e["source"],e["target"]) for e in cloud_edges)
    payload = {"cloud_paths":trails,"nodes": nodes, "edges": edges, "services": list(services.values()),
               "stats": {"nodes": g.number_of_nodes(), "edges": len(edges),
                         "components": nx.number_weakly_connected_components(g) if len(g) else 0}}
    _GRAPH_CACHE["ts"] = now
    _GRAPH_CACHE["payload"] = payload
    return payload
