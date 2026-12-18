import networkx as nx
from typing import List, Tuple
from models import NormalizedFinding


def build_attack_graph(findings: List[NormalizedFinding]) -> nx.DiGraph:
    graph = nx.DiGraph()
    for finding in findings:
        node_id = f"{finding.target_host}:{finding.target_port}"
        graph.add_node(node_id, host=finding.target_host, port=finding.target_port)
        graph.add_edge(
            "ENTRY",
            node_id,
            finding_id=finding.finding_id,
            severity=finding.severity.value,
            cwe=finding.cwe,
        )
    return graph


def find_paths_to_target(
    graph: nx.DiGraph, target_node: str
) -> List[Tuple[str, ...]]:
    if "ENTRY" not in graph or target_node not in graph:
        return []
    return list(nx.all_simple_paths(graph, source="ENTRY", target=target_node))