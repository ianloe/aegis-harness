"""Explicit multi-agent workflow graph definitions and validation."""

from __future__ import annotations

from collections import deque
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

NodeKind = Literal["agent", "gate", "approval", "audit_fix", "end"]
EdgeCondition = Literal["always", "on_pass", "on_fail", "on_approval", "on_reject"]


class GraphNode(BaseModel):
    """Single node in a governed multi-agent workflow graph."""

    id: str
    kind: NodeKind
    role: str = "agent"
    prompt_template: Optional[str] = None
    model_override: Optional[str] = None
    max_visits: int = Field(default=3, ge=1, le=20)
    run_pytest: bool = False


class GraphEdge(BaseModel):
    """Directed conditional transition between two workflow nodes."""

    source: str
    target: str
    condition: EdgeCondition = "always"


class WorkflowGraph(BaseModel):
    """Explicit directed workflow graph with bounded execution limits."""

    graph_id: str
    name: str
    entry_node: str
    nodes: Dict[str, GraphNode]
    edges: List[GraphEdge] = Field(default_factory=list)
    max_steps: int = Field(default=20, ge=1, le=100)

    def validate_graph(self) -> List[str]:
        """Validate graph structure, reachability, and edge endpoints; return errors."""
        errors: List[str] = []
        if self.entry_node not in self.nodes:
            errors.append(f"Entry node '{self.entry_node}' does not exist.")
            return errors

        for idx, edge in enumerate(self.edges):
            if edge.source not in self.nodes:
                errors.append(f"Edge {idx} source '{edge.source}' not found.")
            if edge.target not in self.nodes:
                errors.append(f"Edge {idx} target '{edge.target}' not found.")

        # Check reachability from entry_node
        visited: set[str] = set()
        queue: deque[str] = deque([self.entry_node])
        adj: Dict[str, List[str]] = {nid: [] for nid in self.nodes}
        for edge in self.edges:
            if edge.source in adj and edge.target in self.nodes:
                adj[edge.source].append(edge.target)
        while queue:
            cur = queue.popleft()
            if cur in visited:
                continue
            visited.add(cur)
            for nxt in adj.get(cur, []):
                if nxt not in visited:
                    queue.append(nxt)

        unreachable = sorted(set(self.nodes.keys()) - visited)
        if unreachable:
            errors.append(f"Unreachable node(s): {', '.join(unreachable)}")

        has_end = any(n.kind == "end" for n in self.nodes.values())
        if not has_end:
            errors.append("Graph must contain at least one 'end' node.")

        return errors


def build_code_audit_fix_graph(
    *,
    graph_id: str = "code-audit-fix",
    require_approval: bool = False,
    run_pytest: bool = False,
) -> WorkflowGraph:
    """Build the standard coder -> gate -> audit_fix -> gate -> [approval ->] end graph."""
    nodes: Dict[str, GraphNode] = {
        "coder": GraphNode(
            id="coder",
            kind="agent",
            role="coder",
            prompt_template=(
                "Goal: {goal}\n"
                "Respond with a unified diff (`--- a/path` / `+++ b/path`) or fenced code blocks annotated with `# file: path`."
            ),
            max_visits=2,
        ),
        "gate": GraphNode(
            id="gate",
            kind="gate",
            role="verifier",
            run_pytest=run_pytest,
            max_visits=4,
        ),
        "audit_fix": GraphNode(
            id="audit_fix",
            kind="audit_fix",
            role="remediator",
            max_visits=3,
        ),
        "end": GraphNode(id="end", kind="end", role="terminal", max_visits=1),
    }
    edges: List[GraphEdge] = [
        GraphEdge(source="coder", target="gate", condition="always"),
        GraphEdge(source="gate", target="audit_fix", condition="on_fail"),
        GraphEdge(source="audit_fix", target="gate", condition="always"),
    ]
    if require_approval:
        nodes["approval"] = GraphNode(id="approval", kind="approval", role="approver", max_visits=2)
        edges.append(GraphEdge(source="gate", target="approval", condition="on_pass"))
        edges.append(GraphEdge(source="approval", target="end", condition="on_approval"))
    else:
        edges.append(GraphEdge(source="gate", target="end", condition="on_pass"))

    return WorkflowGraph(
        graph_id=graph_id,
        name="Code, Security Audit, Remediate, and Verify",
        entry_node="coder",
        nodes=nodes,
        edges=edges,
        max_steps=16,
    )
