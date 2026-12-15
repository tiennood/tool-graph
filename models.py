"""models.py -- the STRUCTURE axis of a port, separated from its DOMAIN axis.

A port is (py type, domain). These models are the py type; OutDomain("{in0}:imports")
is the domain. That split is why rz_bin_imports can return one ImportsDoc for both
PE and ELF while the planner still tells pe:imports from elf:imports.

JsonDoc is a real base class, not dict[str, Any]: a generic alias cannot serve as
a schema root, and `class ImportsDoc(dict[str, Any])` validates nothing. With a
BaseModel root, `is_subtype(ImportsDoc, JsonDoc)` is just the MRO, so a generic
consumer of JsonDoc still accepts every document subtype.
"""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class JsonDoc(BaseModel):
    """Root of the document tree. Extra keys survive so a general consumer can
    pass a document it does not understand."""

    model_config = ConfigDict(extra="allow")


class ImportEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    libname: str = ""
    ordinal: int = 0
    bind: str = ""
    type: str = ""
    plt: int | None = None


class SectionEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    size: int = 0
    vsize: int = 0
    paddr: int = 0
    vaddr: int = 0
    perm: str = ""
    flags: list[str] = []  # noqa: RUF012 -- pydantic copies mutable defaults


class StringEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    string: str = ""
    vaddr: int = 0
    paddr: int = 0
    size: int = 0
    length: int = 0
    section: str = ""
    type: str = ""


class ImportsDoc(JsonDoc):
    imports: list[ImportEntry]

    @classmethod
    def from_dll_map(cls, dumped: dict[str, list[str]]) -> "ImportsDoc":
        """pefile reports {dll: [names]}; normalise it to the shared shape so a
        downstream consumer sees ONE ImportsDoc regardless of producer."""
        return cls(
            imports=[
                ImportEntry(name=name, libname=dll, type="FUNC")
                for dll, names in dumped.items()
                for name in names
            ]
        )


class SectionsDoc(JsonDoc):
    sections: list[SectionEntry]

    @classmethod
    def from_name_size(cls, table: dict[str, int]) -> "SectionsDoc":
        return cls(sections=[SectionEntry(name=n, size=s) for n, s in table.items()])


class StringsDoc(JsonDoc):
    strings: list[StringEntry]
    truncated: bool = False


class DisasmEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    address: str  # canonical hex, "0x401000"
    bytes_hex: str = ""
    mnemonic: str = ""


class DisasmDoc(JsonDoc):
    """objdump output, addressed so it can be joined to strings by offset."""

    instructions: list[DisasmEntry]
    truncated: bool = False


class InfoFields(BaseModel):
    """Core fields rz-bin -j -I always emits; extra="allow" keeps the 20+ side
    keys (canary, nx, pic, relro, subsys...) without pinning them."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    # Required, not defaulted: a missing core field means the producer lied
    # about the format and the contract must reject it, not silently fill "".
    arch: str
    bintype: str
    bits: int
    machine: str
    os: str
    endian: str
    binsz: int
    baddr: int
    # "class" is a Python keyword; the JSON key still has to round-trip
    bin_class: str = Field(alias="class")


class InfoDoc(JsonDoc):
    info: InfoFields


class HashEntry(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str
    value: str = Field(pattern=r"^[0-9a-fA-F]{64}$")  # a hash that is not 64 hex is not a sha256
    seed: bool = False
    hmac: bool = False
    offset_from: int = Field(default=0, alias="from")
    offset_to: int = 0


class HashDoc(JsonDoc):
    """rz-hash -j keys its output by file path; normalised under `hashes`."""

    hashes: dict[str, list[HashEntry]]


class ExportedComponent(BaseModel):
    model_config = ConfigDict(extra="allow")

    kind: str  # activity | service | receiver | provider
    name: str
    permission: str | None = None
    has_intent_filter: bool = False
    exported_explicit: bool | None = None  # what the XML actually said


class ManifestDoc(JsonDoc):
    """Security-relevant fields are REQUIRED and default to None, not False.

    None means "the manifest did not declare it" -- which is NOT the same as
    false (allowBackup defaults to true, usesCleartextTraffic defaults by
    targetSdk). Inference belongs in the consumer, never in the producer.
    """

    package: str | None
    permissions: list[str]
    activities: list[str]
    debuggable: bool | None
    allow_backup: bool | None
    cleartext_traffic: bool | None
    target_sdk: int | None
    exported_components: list[ExportedComponent]


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")

    rule: str
    severity: Literal["info", "low", "medium", "high"] = "info"
    message: str = ""
    evidence: dict[str, Any] = {}


class FindingsDoc(JsonDoc):
    """Shared terminal document for every vertical analyser.

    findings may legitimately be empty (a clean sample), so this is the one doc
    type that must NOT claim NonEmpty.
    """

    findings: list[Finding]


class SignaturesDoc(JsonDoc):
    """Output of a rule/signature scan, deliberately NOT a FindingsDoc.

    A domain tag cannot express "not sufficient evidence": every tag inherits
    from `artifact`, so a FindingsDoc from a scanner bound to evaluate_verdict
    and a 143MB APK got "allow" from bytes the scan never saw. A separate TYPE
    makes that binding impossible in the planner rather than a runtime check
    that fires after the plan was already chosen.
    """

    findings: list[Finding]
    scanned_bytes: int = 0
    partial: bool = False
    authority: str = "signature"


class FunctionEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    entry: str  # canonical hex, e.g. "0x1045c"
    size: int = 0
    is_external: bool = False
    callees: list[str] = []


class FunctionsDoc(JsonDoc):
    """Ghidra's view of a binary: sorted by entry, callees sorted+deduped.

    The post-script sorts at the producer -- the Androguard bug taught that
    ordering must be canonical before the data reaches any consumer.

    `truncated` is not decoration: with -analysisTimeoutPerFile Ghidra stops
    analysing but still runs the post-script, so a 92MB binary yields a partial
    function list that looks complete. Consumers must know.
    """

    functions: list[FunctionEntry]
    truncated: bool = False


class PackingDoc(JsonDoc):
    """What a packer scan knows: format plus protection signatures.

    Deliberately NOT a FindingsDoc. An umbrella type lets the cheapest producer
    satisfy a goal, so a 0.1s DIE call would win every "is it safe?" plan and the
    expensive, informative analyses would never run. Coverage is a property of
    the document type, not of the price.
    """

    filetype: str
    packed: bool
    signatures: list[str]


class ExecutionContext(JsonDoc):
    """Execution facts as a typed artifact, so the verdict has ONE definition.

    Before this existed, evaluate_verdict assumed plan_status "ok" while the CLI
    called decide() with the real facts -- two answers to the same question,
    guaranteed to drift the first time a rule changed.
    """

    plan_status: str
    predicted_p90_s: float
    budget_s: float | None
