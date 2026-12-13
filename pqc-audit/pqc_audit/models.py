from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ChildSaEvidence:
    name: str
    unique_id: str
    state: str
    protocol: str
    mode: str

    encryption_algorithm: Optional[str] = None
    encryption_key_size: Optional[int] = None

    initial_key_exchange: Optional[str] = None
    additional_key_exchanges: list[str] = field(default_factory=list)

    spi_in: Optional[str] = None
    spi_out: Optional[str] = None

    bytes_in: Optional[int] = None
    bytes_out: Optional[int] = None
    packets_in: Optional[int] = None
    packets_out: Optional[int] = None

    local_ts: list[str] = field(default_factory=list)
    remote_ts: list[str] = field(default_factory=list)

    # VICI `install-time`: seconds since strongSwan created the CHILD SA
    # (child_sa_create(), strongSwan 6.0.4 child_sa.c), despite the name.
    install_time: Optional[int] = None


@dataclass
class IkeSaEvidence:
    name: str
    unique_id: str
    version: str
    state: str

    local_host: str
    remote_host: str
    local_id: str
    remote_id: str

    encryption_algorithm: Optional[str] = None
    encryption_key_size: Optional[int] = None
    prf_algorithm: Optional[str] = None

    initial_key_exchange: Optional[str] = None
    additional_key_exchanges: list[str] = field(default_factory=list)

    initiator_spi: Optional[str] = None
    responder_spi: Optional[str] = None

    established_seconds: Optional[int] = None
    rekey_time: Optional[int] = None

    children: list[ChildSaEvidence] = field(default_factory=list)
