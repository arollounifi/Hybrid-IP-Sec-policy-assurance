from dataclasses import dataclass, field
from typing import Optional

from pqc_audit.models import IkeSaEvidence


@dataclass
class IkeRekeyEvent:
    connection_name: str

    old_unique_id: str
    new_unique_id: str

    old_initiator_spi: Optional[str]
    new_initiator_spi: Optional[str]

    old_responder_spi: Optional[str]
    new_responder_spi: Optional[str]

    old_initial_ke: Optional[str]
    new_initial_ke: Optional[str]

    old_additional_ke: list[str] = field(default_factory=list)
    new_additional_ke: list[str] = field(default_factory=list)

    child_ids_before: list[str] = field(default_factory=list)
    child_ids_after: list[str] = field(default_factory=list)


def detect_ike_rekey(
    before: IkeSaEvidence,
    after: IkeSaEvidence,
) -> Optional[IkeRekeyEvent]:

    # We only correlate SAs belonging to the same logical connection.
    if before.name != after.name:
        return None

    # If the unique ID did not change, we have no evidence of an IKE rekey.
    if before.unique_id == after.unique_id:
        return None

    return IkeRekeyEvent(
        connection_name=before.name,

        old_unique_id=before.unique_id,
        new_unique_id=after.unique_id,

        old_initiator_spi=before.initiator_spi,
        new_initiator_spi=after.initiator_spi,

        old_responder_spi=before.responder_spi,
        new_responder_spi=after.responder_spi,

        old_initial_ke=before.initial_key_exchange,
        new_initial_ke=after.initial_key_exchange,

        old_additional_ke=before.additional_key_exchanges,
        new_additional_ke=after.additional_key_exchanges,

        child_ids_before=[
            child.unique_id
            for child in before.children
        ],

        child_ids_after=[
            child.unique_id
            for child in after.children
        ],
    )
