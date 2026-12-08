"""crx-agent: runs pushes and the checks before and after them (M4, D2 / D3).

Mode A (all-in-one) runs it inside the worker through the local channel; modes B / C (M5) run
it on its own. It depends on neither the API nor the database, only on the work protocol
(``protocol``), the Connectors (``app.connectors``) and the TLS probe (``app.probe``).

This module imports nothing on purpose: ``app.connectors.base`` uses ``app.agent.secrets``,
and importing the runner here would make that a cycle. Import the submodules directly.
"""
