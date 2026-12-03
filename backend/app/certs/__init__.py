"""Certificate import: parsing, policy checks and offline chain building (M2 WP-2).

Pure functions only: no database writes, no API, no network. The import API (WP-3) calls them
and stores the result; AIA completion is WP-5.
"""
