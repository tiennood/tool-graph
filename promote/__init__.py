"""promote -- land a verified plugin in the live tree as one transaction.

The graph stack stays importable throughout: staging files are written to
`staging/<task_id>/`, the commit point is `.ready`, and a failed smoke test is
rolled back from `plugins/auto/<task_id>/previous/`. Nothing here imports
config / typed_graph / router / planner_runtime at module level.
"""
from .config_writer import config_patch
from .promote import promote
from .staging import StagingTask, write_atomic

__all__ = ["write_atomic", "StagingTask", "config_patch", "promote"]
