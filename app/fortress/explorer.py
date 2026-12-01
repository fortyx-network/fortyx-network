"""Backward-compatible entrypoint for the unified FORTRESS Control Center.

The old v0.5 static Explorer was replaced with fortress.dashboard in v1.2.
Do not start a second, stale server from this module.
"""
from __future__ import annotations
from pathlib import Path
from .dashboard import serve, make_server  # re-export legacy public entrypoints
from .core import verify_chain
from .parallel import execution_plan


def render(chain: dict, network_mode: bool = False) -> str:
    """Legacy server-side HTML helper retained for existing callers/tests.

    Interactive views fetch validated local API data; this helper only provides
    a safe no-script snapshot and does not embed wallet or validator keys.
    """
    verify_chain(chain)
    plan = execution_plan(chain['blocks'][-1]['transactions']) if chain['blocks'] else execution_plan([])
    page = (Path(__file__).parent / 'ui' / 'index.html').read_text(encoding='utf-8')
    hint = ('<noscript><section class="panel"><h3>Parallel transaction execution</h3>'
            f'<p>Last block transactions: {plan["transactions"]} · '
            f'Execution waves: {plan["wave_count"]} · '
            f'Peak safe concurrency: {plan["peak_parallel"]}</p>'
            '<p>JavaScript is required for live read-only explorer pages.</p>'
            '</section></noscript>')
    return page.replace('</main>', hint + '</main>')
