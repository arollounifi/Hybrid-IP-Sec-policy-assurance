"""Authentication context of an IKE SA, from what VICI exposes.

VICI list-sas reports only the negotiated identities. The configured
authentication class and local certificate come from list-conns, and the
certificates themselves from list-certs. VICI does not report which signature
scheme was used in IKE_AUTH, and does not link a certificate to an SA. Both
gaps are written into the report as limitations instead of being guessed.

The authentication context is reported next to the policy verdict and does
not change it.
"""

from pqc_audit.x509_info import parse_certificate

SCHEME_NOT_OBSERVABLE = (
    "VICI list-sas (strongSwan 6.0.4) does not report the authentication "
    "method or signature scheme used in IKE_AUTH; it is visible only in the "
    "charon log ('authentication of ... with <scheme> successful')."
)

PEER_CERT_BY_IDENTITY = (
    "VICI does not link certificates to an SA: the {side} certificate is the "
    "certificate from list-certs whose subject or subjectAltName matches the "
    "negotiated {side} identity."
)


def load_certificates(raw_certs):
    """Parse the X.509 end-entity certificates returned by list-certs."""

    certificates = []

    for raw in raw_certs:
        if raw.get("type") != "X509" or raw.get("flag", "NONE") != "NONE":
            continue

        data = raw.get("data")
        if isinstance(data, str):  # base64 text, e.g. from a saved fixture
            import base64
            data = base64.b64decode(data)

        try:
            info = parse_certificate(data)
        except (ValueError, IndexError, TypeError):
            continue

        info["has_private_key"] = raw.get("has_privkey") == "yes"
        certificates.append(info)

    return certificates


def collect_sources(client):
    """Fetch connections and certificates once per audit run.

    Returns (connections, certificates, error). A failure here must not stop
    the key exchange audit, so it is returned as text and reported.
    """

    try:
        connections = client.list_conns()
        certificates = load_certificates(client.list_certs())
    except Exception as error:  # VICI or parsing failure: report, don't abort
        return [], [], f"{type(error).__name__}: {error}"

    return connections, certificates, None


def _auth_rounds(connection, side):
    rounds = []

    for key, value in connection.items():
        if key.startswith(f"{side}-") and isinstance(value, dict):
            rounds.append(value)

    return rounds


def _matches_identity(certificate, identity):
    if not identity or identity in ("%any", "unknown"):
        return False

    return (
        identity == certificate["subject"]
        or identity in certificate["subject_alt_names"]
        or f"CN={identity}" in certificate["subject"].split(", ")
    )


def _side(identity, rounds, certificates, side, limitations):
    configured_subjects = [
        subject
        for auth_round in rounds
        for subject in auth_round.get("certs", [])
    ]

    if configured_subjects:
        candidates = [c for c in certificates if c["subject"] in configured_subjects]
        source = "list-conns (configured certificate)"
    else:
        candidates = [c for c in certificates if _matches_identity(c, identity)]
        source = "list-certs (matched by identity)"

    if side == "local":
        candidates = [c for c in candidates if c["has_private_key"]] or candidates

    certificate = None
    if len(candidates) == 1:
        certificate = dict(candidates[0])
        certificate.pop("has_private_key")
        if not configured_subjects:
            limitations.append(PEER_CERT_BY_IDENTITY.format(side=side))
    elif candidates:
        source = None
        limitations.append(
            f"{len(candidates)} certificates match the {side} identity "
            f"{identity!r}; none is reported."
        )
    else:
        source = None
        if any(r.get("class") == "public key" for r in rounds):
            limitations.append(
                f"No certificate for the {side} identity {identity!r} "
                "was found via list-certs."
            )

    return {
        "identity": identity,
        "configured_classes": [r.get("class") for r in rounds],
        "certificate": certificate,
        "certificate_source": source,
    }


def _post_quantum(sides):
    certificates = [s["certificate"] for s in sides if s["certificate"]]

    if any(not c["post_quantum"] for c in certificates):
        return False

    if len(certificates) == len(sides) and certificates:
        return True

    return None


def collect_authentication(ike_sa, connections, certificates, error=None):
    """Build the authentication block for one IKE SA.

    post_quantum is False if any certificate found has a classical key, True
    only if both sides have a post-quantum certificate, None otherwise.
    """

    limitations = [SCHEME_NOT_OBSERVABLE]

    if error:
        limitations.append(f"Authentication context unavailable: {error}")

    connection = {}
    for item in connections:
        if ike_sa.name in item:
            connection = item[ike_sa.name]

    if not connection and not error:
        limitations.append(
            f"No connection named {ike_sa.name!r} in list-conns; "
            "configured authentication unknown."
        )

    local = _side(ike_sa.local_id, _auth_rounds(connection, "local"),
                  certificates, "local", limitations)
    remote = _side(ike_sa.remote_id, _auth_rounds(connection, "remote"),
                   certificates, "remote", limitations)

    return {
        "local": local,
        "remote": remote,
        "post_quantum": _post_quantum([local, remote]),
        "limitations": limitations,
    }


def describe_side(side):
    """One-line human description, e.g. 'RSA 3072 bits (sha256WithRSAEncryption)'."""

    certificate = side["certificate"]
    if not certificate:
        return "no certificate evidence"

    key = certificate["public_key"]
    if certificate["key_bits"]:
        key = f"{key} {certificate['key_bits']} bits"

    return f"{key} ({certificate['signature_algorithm']})"
