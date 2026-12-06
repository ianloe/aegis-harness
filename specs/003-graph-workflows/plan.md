# Implementation Plan: Governed Multi-Agent Graph Workflows

1. Extend `StateStore` (`src/harness/audit/store.py`) with `graph_runs` table and methods (`create_graph_run`, `update_graph_run`, `get_graph_run`).
2. Add `src/harness/graphs/schema.py` (`WorkflowGraph`, `GraphNode`, `GraphEdge`, `build_code_audit_fix_graph`).
3. Add `src/harness/graphs/executor.py` (`GraphExecutor`, `GatewayGraphAdapter`, `GraphRunResult`).
4. Add `harness graph` commands to `src/harness/cli.py`.
5. Add offline tests in `tests/test_graphs.py` and run the full pytest suite.
