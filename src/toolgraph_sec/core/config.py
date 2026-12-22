"""config.py -- one typed surface for rewb_config.toml plus env overrides.

Two things were pulling this file in different directions: one side wanted the
scattered tuning numbers (planner caps, budgets, verdict thresholds) in one
place, the other needed STRUCTURED data that used to be if/else ladders -- the
ELF e_machine -> capstone arch table, the mnemonic rules for analyze_disasm, the
YARA limits. Both live here, because a second config module would drift from
this one within a week.

Precedence, highest first: explicit kwargs > REWB_* env > rewb_config.toml >
Python defaults. A missing file is not an error.

    REWB_CAPSTONE__MAX_INSTRUCTIONS=50000
    REWB_GHIDRA__TIMEOUT_S=600
    REWB_PLANNER__MAX_BINDINGS=64

Three spellings of the same settings object are exported on purpose:
`settings()` (preferred), `SETTINGS` and `load()`, so no caller has to be
rewritten merely because it was written against another version of this module.
"""
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

# Same variable plan_cache already honours, so one env var points every reader
# at the same file.
from ._paths import TOOLGRAPH_ROOT  # noqa: E402

CONFIG_FILE = Path(os.environ.get("REWB_CONFIG") or (TOOLGRAPH_ROOT / "rewb_config.toml"))


class PlannerCfg(BaseModel):
    """Search limits. Literals in planner_runtime predate this section."""

    max_bindings: int = 32
    rpg_candidates: int = 4
    rpg_sweeps: int = 32
    max_nodes: int = 20_000
    max_depth: int = 8


class BudgetCfg(BaseModel):
    fast_s: float = 2.0
    deep_s: float = 60.0
    default_s: float = 10.0


class VerdictCfg(BaseModel):
    block_high: int = 1
    warn_medium: int = 2


class PackingCfg(BaseModel):
    """Two MEASURED bands, and the boundary computed from them.

    There used to be one number here (packed_entropy = 7.2) that decided whether
    static readers were blocked on a seed. It was a guess; these are samples from
    this box (see hashing.packing_ratio). The cut is the minimax midpoint, so a
    new sample either fits a band or fails the contract test -- nobody retunes a
    magic number.
    """

    clean_max_ratio: float = 0.52  # orig.exe 0.46, notepad 0.51, ntdll 0.52
    packed_min_ratio: float = 0.80  # UPX PE 0.98, 15MB APK 0.80

    @property
    def threshold(self) -> float:
        return (self.clean_max_ratio + self.packed_min_ratio) / 2.0


class ArchSpec(BaseModel):
    """capstone (arch, mode) attribute names for one ELF e_machine value."""

    arch: str
    mode: str


class CapstoneCfg(BaseModel):
    max_instructions: int = 20_000
    cost: float = 0.35
    p90: float | None = None
    arch_map: dict[int, ArchSpec] = Field(default_factory=dict)
    endian_map: dict[str, str] = Field(
        default_factory=lambda: {
            "ELFDATA2LSB": "CS_MODE_LITTLE_ENDIAN",
            "ELFDATA2MSB": "CS_MODE_BIG_ENDIAN",
        }
    )


class DisasmRule(BaseModel):
    """One mnemonic rule. `operand_regex` is compiled by pydantic from TOML."""

    id: str
    severity: Literal["low", "medium", "high"] = "medium"
    message: str = "{count} hit(s)"
    opcodes: list[str] = Field(default_factory=list)
    operand_regex: re.Pattern | None = None
    # 0 disables the upgrade: a rule that is never "many".
    high_above: int = 0


class DisasmCfg(BaseModel):
    rules: list[DisasmRule] = Field(default_factory=list)


class GhidraCfg(BaseModel):
    timeout_s: float = 300.0
    max_mb: float = 128.0


class WslCfg(BaseModel):
    distro: str = "Ubuntu"


class CostCfg(BaseModel):
    """Routing price. Off by default: flipping it reorders plans, deliberately.

    There is no `pin` list any more. Pinning a price against its own measurement
    is the same guess the derived table exists to remove: four pinned tools kept
    the table self-consistent-looking while apktool_decode (57s) stayed priced
    BELOW upx_unpack (0.14s) -- a 413x contradiction, by configuration. Gate
    heavy tools with the approval tier, which is a separate axis, not with price.
    """

    derive_from_p90: bool = False
    ledger_path: str = "latency_ledger.jsonl"


class YaraCfg(BaseModel):
    """Rule-driven signatures. rules_dir is relative to this file's directory."""

    cost: float = 0.25
    p90: float | None = None
    rules_dir: str = "rules/yara"
    max_scan_mb: float = 64.0
    timeout_s: int = 20
    default_severity: Literal["info", "low", "medium", "high"] = "medium"
    max_samples: int = 5


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        toml_file=str(CONFIG_FILE),
        env_prefix="REWB_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    planner: PlannerCfg = Field(default_factory=PlannerCfg)
    budget: BudgetCfg = Field(default_factory=BudgetCfg)
    verdict: VerdictCfg = Field(default_factory=VerdictCfg)
    packing: PackingCfg = Field(default_factory=PackingCfg)
    capstone: CapstoneCfg = Field(default_factory=CapstoneCfg)
    disasm: DisasmCfg = Field(default_factory=DisasmCfg)
    ghidra: GhidraCfg = Field(default_factory=GhidraCfg)
    wsl: WslCfg = Field(default_factory=WslCfg)
    cost: CostCfg = Field(default_factory=CostCfg)
    yara: YaraCfg = Field(default_factory=YaraCfg)

    # --- flat accessors ---------------------------------------------------
    # Two spellings of this settings object exist in the tree: nested
    # (settings().ghidra.timeout_s) and flat (SETTINGS.ghidra_timeout_s).
    # Properties keep both alive instead of forcing a rename on either caller.
    @property
    def max_bindings(self) -> int:
        return self.planner.max_bindings

    @property
    def rpg_candidates(self) -> int:
        return self.planner.rpg_candidates

    @property
    def rpg_sweeps(self) -> int:
        return self.planner.rpg_sweeps

    @property
    def max_nodes(self) -> int:
        return self.planner.max_nodes

    @property
    def max_depth(self) -> int:
        return self.planner.max_depth

    @property
    def packed_ratio(self) -> float:
        return self.packing.threshold

    @property
    def fast_budget_s(self) -> float:
        return self.budget.fast_s

    @property
    def deep_budget_s(self) -> float:
        return self.budget.deep_s

    @property
    def default_budget_s(self) -> float:
        return self.budget.default_s

    @property
    def verdict_block_high(self) -> int:
        return self.verdict.block_high

    @property
    def verdict_warn_medium(self) -> int:
        return self.verdict.warn_medium

    @property
    def ghidra_timeout_s(self) -> float:
        return self.ghidra.timeout_s

    @property
    def ghidra_max_mb(self) -> float:
        return self.ghidra.max_mb

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Earlier sources win, so env beats the file and both beat defaults.
        return (
            init_settings,
            env_settings,
            TomlConfigSettingsSource(settings_cls),
            dotenv_settings,
            file_secret_settings,
        )


@lru_cache(maxsize=1)
def settings() -> Settings:
    return Settings()


def load() -> Settings:
    """Alias kept for callers written against the non-nested version."""
    return settings()


SETTINGS = settings()
