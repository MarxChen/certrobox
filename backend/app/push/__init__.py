"""Push jobs (M4 WP-2b): the console's side of pushing a certificate version to a binding.

- ``service``: the checks before a job may start and creating the ``push_job`` row (API and
  the worker's retries share them);
- ``run``: the worker's ``push_run`` job: read the database, decrypt through ``app.vault``,
  hand the message to the crx-agent over a channel (mode A: ``LocalChannel``) and store the
  result;
- ``sweep``: the worker's periodic job: retries (W2-d), jobs a worker lost (W2-e) and the
  delayed cleanup (M4-Q09).
"""
