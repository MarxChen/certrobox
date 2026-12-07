"""Trust stores (M3 WP-1): per-platform root certificate lists, versioned.

- ``sources``: parse the published lists (CCADB reports, AOSP certificate files). Pure: no
  network, no database; runs in the worker (downloads) or in the API's isolated parser
  process (uploads).
- ``store``: store a parsed list as a new version, activate versions, record update status.
- ``refresh``: the worker job that downloads a platform's list from its fixed URL.

Using the stores to build and judge chains is M3 WP-3.
"""
