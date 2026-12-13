from pqc_audit.models import IkeSaEvidence, ChildSaEvidence


def to_int(value):
    if value is None:
        return None

    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def collect_child_sa(data):
    additional_key_exchanges = []

    for index in range(1, 8):
        value = data.get(f"ake{index}")
        if value is not None:
            additional_key_exchanges.append(value)

    return ChildSaEvidence(
        name=data.get("name", "unknown"),
        unique_id=data.get("uniqueid", "unknown"),
        state=data.get("state", "unknown"),
        protocol=data.get("protocol", "unknown"),
        mode=data.get("mode", "unknown"),
        encryption_algorithm=data.get("encr-alg"),
        encryption_key_size=to_int(data.get("encr-keysize")),
        initial_key_exchange=data.get("dh-group"),
        additional_key_exchanges=additional_key_exchanges,
        spi_in=data.get("spi-in"),
        spi_out=data.get("spi-out"),
        bytes_in=to_int(data.get("bytes-in")),
        bytes_out=to_int(data.get("bytes-out")),
        packets_in=to_int(data.get("packets-in")),
        packets_out=to_int(data.get("packets-out")),
        local_ts=data.get("local-ts", []),
        remote_ts=data.get("remote-ts", []),
        install_time=to_int(data.get("install-time")),
    )


def collect_ike_sa(sa_name, data):
    children = []

    for _, child_data in data.get("child-sas", {}).items():
        children.append(collect_child_sa(child_data))

    additional_key_exchanges = []

    # strongSwan VICI may expose additional exchanges
    # as ake1, ake2, ... ake7.
    for index in range(1, 8):
        value = data.get(f"ake{index}")
        if value is not None:
            additional_key_exchanges.append(value)

    return IkeSaEvidence(
        name=sa_name,
        unique_id=data.get("uniqueid", "unknown"),
        version=data.get("version", "unknown"),
        state=data.get("state", "unknown"),

        local_host=data.get("local-host", "unknown"),
        remote_host=data.get("remote-host", "unknown"),
        local_id=data.get("local-id", "unknown"),
        remote_id=data.get("remote-id", "unknown"),

        encryption_algorithm=data.get("encr-alg"),
        encryption_key_size=to_int(data.get("encr-keysize")),
        prf_algorithm=data.get("prf-alg"),

        initial_key_exchange=data.get("dh-group"),
        additional_key_exchanges=additional_key_exchanges,

        initiator_spi=data.get("initiator-spi"),
        responder_spi=data.get("responder-spi"),

        established_seconds=to_int(data.get("established")),
        rekey_time=to_int(data.get("rekey-time")),

        children=children,
    )


def collect_evidence(vici_data):
    evidence = []

    for sa_container in vici_data:
        for sa_name, sa_data in sa_container.items():
            evidence.append(
                collect_ike_sa(sa_name, sa_data)
            )

    return evidence
