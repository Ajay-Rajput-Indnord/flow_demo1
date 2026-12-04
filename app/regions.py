"""Data-region pinning: each region has its own database; tenant data only ever uses its region's engine."""
import os
from enum import Enum

from sqlalchemy import Engine, create_engine


class Region(str, Enum):
    EU = "EU"
    US = "US"


class RegionRouter:
    """Maps a region to the engine of that region's database (and nothing else)."""

    def __init__(self, urls: dict[Region, str]):
        missing = set(Region) - set(urls)
        if missing:
            raise ValueError(f"no database configured for region(s): {sorted(r.value for r in missing)}")
        if len(set(urls.values())) != len(urls):
            raise ValueError("regions must use distinct databases")
        self._engines: dict[Region, Engine] = {r: create_engine(u) for r, u in urls.items()}

    @classmethod
    def from_env(cls) -> "RegionRouter":
        return cls({r: os.environ[f"TENANT_DB_{r.value}"] for r in Region})

    def engine(self, region: Region) -> Engine:
        return self._engines[Region(region)]
