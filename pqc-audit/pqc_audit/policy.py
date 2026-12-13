from dataclasses import dataclass
from enum import Enum
from typing import Optional

from pqc_audit.models import IkeSaEvidence


class Verdict(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


@dataclass
class CheckResult:
    property_name: str
    expected: str
    observed: Optional[str]
    verdict: Verdict
    reason: str


@dataclass
class PolicyResult:
    checks: list[CheckResult]
    overall_verdict: Verdict
    # Which CHILD SA the ESP/CHILD checks refer to, and how it came to exist.
    evaluated_child_id: Optional[str] = None
    child_stage: Optional[str] = None
    child_stage_basis: Optional[str] = None
    # Which CHILD SAs VICI listed and why this one was chosen.
    child_selection: Optional[str] = None


@dataclass
class IpsecPolicy:
    initial_key_exchange: str
    additional_key_exchange: str
    ike_encryption: str
    ike_key_size: int
    esp_encryption: str
    esp_key_size: int

    # Optional requirements
    prf_algorithm: Optional[str] = None
    child_initial_key_exchange: Optional[str] = None
    child_additional_key_exchange: Optional[str] = None


# CHILD SA states in which the SA still protects traffic. During a CHILD rekey
# strongSwan 6.0.4 keeps listing the old SA, first, for ~5 s after the new one
# is INSTALLED (REKEYING -> DELETING -> DELETED, charon.delete_rekeyed_delay);
# KVM capture tests/fixtures/kvm-rekey-overlap.json. REKEYING: rekey started,
# new SA not installed yet. UPDATING: transient, while MOBIKE updates addresses.
CHILD_IN_USE_STATES = ("INSTALLED", "REKEYING", "UPDATING")

# IKE SA states (strongSwan 6.0.4 ike_sa_state_names) in which the IKE SA is in
# use. REKEYING: still the active SA while its replacement is negotiated. Not
# in use: CREATED/CONNECTING (not established yet), PASSIVE (HA standby copy,
# processes no messages), REKEYED/DELETING/DESTROYING (replaced or being torn
# down). During an IKE rekey carol lists the new SA next to the old one in
# DELETING, and moon briefly lists only the old one, REKEYED, without CHILD SAs
# (tests/fixtures/kvm-rekey-overlap.json).
IKE_IN_USE_STATES = ("ESTABLISHED", "REKEYING")


def ike_in_use(ike_sa: IkeSaEvidence):
    return ike_sa.state in IKE_IN_USE_STATES


def worst_verdict(verdicts):
    """FAIL if any FAIL, else INSUFFICIENT_EVIDENCE if any, else PASS."""
    verdicts = list(verdicts)
    if not verdicts:
        raise ValueError("no verdicts to combine")
    if Verdict.FAIL in verdicts:
        return Verdict.FAIL
    if Verdict.INSUFFICIENT_EVIDENCE in verdicts:
        return Verdict.INSUFFICIENT_EVIDENCE
    return Verdict.PASS


def select_child(ike_sa: IkeSaEvidence):
    """Return (child, selection): the newest CHILD SA still in use, or None.

    Unique ids come from one counter in the daemon (child_sa_create()), so the
    highest id is the newest SA. The position in the VICI listing is not used.
    """
    listed = ", ".join(f"#{c.unique_id} {c.state}" for c in ike_sa.children)
    count = len(ike_sa.children)
    listed = f"{count} CHILD SA{'s' if count != 1 else ''} listed ({listed})"

    in_use = [c for c in ike_sa.children if c.state in CHILD_IN_USE_STATES]
    if not in_use:
        return None, f"{listed}; none in use ({', '.join(CHILD_IN_USE_STATES)})."

    def newest(child):
        try:
            return int(child.unique_id)
        except ValueError:
            return -1

    child = max(in_use, key=newest)
    return child, f"{listed}; evaluated #{child.unique_id}, the newest in use."


# Tolerance (seconds) when comparing VICI `established` and `install-time`.
# Both are whole seconds. `install-time` counts from the creation of the CHILD
# SA (strongSwan 6.0.4: child_sa_create()), `established` from the IKE SA
# reaching ESTABLISHED. For the first CHILD SA the initiator creates it while
# building the IKE_AUTH request and the responder while processing it, so the
# gap is at most one IKE_AUTH round trip: 0 or 1 s on the KVM bench.
STAGE_TOLERANCE = 2


def child_stage(ike_sa: IkeSaEvidence, child):
    """How the CHILD SA came to exist, inferred from VICI timers.

    Returns (stage, basis):
    initial        created together with the IKE SA (IKE_AUTH): its keys
                   come from the IKE SA, no CHILD-specific KE is expected.
    created_later  created after the IKE SA was established, i.e. by
                   CREATE_CHILD_SA (rekey or additional CHILD): a KE
                   required by the policy must be visible.
    older_than_ike created more than STAGE_TOLERANCE before the IKE SA was
                   established: the IKE SA was rekeyed later, or (initiator
                   only) the IKE_AUTH exchange was retransmitted. The
                   creating exchange cannot be told from the timers.
    unknown        timers not available.

    Only created_later turns a missing CHILD key exchange into FAIL, so a
    wrong stage can hide a violation (CREATE_CHILD_SA within the tolerance)
    but cannot produce a false FAIL.
    """

    established, installed = ike_sa.established_seconds, child.install_time

    if established is None or installed is None:
        return "unknown", "VICI did not report both IKE `established` and CHILD `install-time`."

    basis = (
        f"VICI timers: IKE SA established {established} s ago, CHILD SA "
        f"created {installed} s ago (install-time, tolerance {STAGE_TOLERANCE} s). "
        "VICI does not report which exchange created the CHILD SA."
    )

    if abs(established - installed) <= STAGE_TOLERANCE:
        return "initial", basis
    if installed < established:
        return "created_later", basis
    return "older_than_ike", basis


def missing_child_ke(property_name, expected, stage):
    """Verdict for a CHILD key exchange the policy requires but VICI does not show."""

    if stage == "created_later":
        return CheckResult(
            property_name=property_name,
            expected=str(expected),
            observed="NOT_NEGOTIATED",
            verdict=Verdict.FAIL,
            reason=(
                "CHILD SA was created after the IKE SA (CREATE_CHILD_SA) "
                "without the required key exchange."
            ),
        )

    reasons = {
        "initial": (
            "First CHILD SA: its keys are derived from the IKE SA, so no "
            "CHILD-specific key exchange exists to observe."
        ),
        "older_than_ike": (
            "CHILD SA predates the current IKE SA; the exchange that "
            "created it is not observable."
        ),
    }

    return CheckResult(
        property_name=property_name,
        expected=str(expected),
        observed=None,
        verdict=Verdict.INSUFFICIENT_EVIDENCE,
        reason=reasons.get(stage, "No CHILD-specific key exchange evidence is available."),
    )


def evaluate_value(property_name, expected, observed):
    if observed is None:
        return CheckResult(
            property_name=property_name,
            expected=str(expected),
            observed=None,
            verdict=Verdict.INSUFFICIENT_EVIDENCE,
            reason="Required evidence is not available through VICI.",
        )

    if observed == expected:
        return CheckResult(
            property_name=property_name,
            expected=str(expected),
            observed=str(observed),
            verdict=Verdict.PASS,
            reason="Observed value matches the required policy.",
        )

    return CheckResult(
        property_name=property_name,
        expected=str(expected),
        observed=str(observed),
        verdict=Verdict.FAIL,
        reason="Observed value does not match the required policy.",
    )


def evaluate_additional_ke(
    property_name,
    expected,
    observed,
    missing_as_fail=False,
):
    if not observed:
        if missing_as_fail:
            return CheckResult(
                property_name=property_name,
                expected=str(expected),
                observed="NOT_NEGOTIATED",
                verdict=Verdict.FAIL,
                reason="Required additional key exchange was not negotiated.",
            )

        return CheckResult(
            property_name=property_name,
            expected=str(expected),
            observed=None,
            verdict=Verdict.INSUFFICIENT_EVIDENCE,
            reason="No CHILD-specific additional KE evidence is available.",
        )

    if expected in observed:
        return CheckResult(
            property_name=property_name,
            expected=str(expected),
            observed=", ".join(observed),
            verdict=Verdict.PASS,
            reason="Required additional key exchange was negotiated.",
        )

    return CheckResult(
        property_name=property_name,
        expected=str(expected),
        observed=", ".join(observed),
        verdict=Verdict.FAIL,
        reason="Observed additional key exchanges do not match the policy.",
    )


def evaluate_policy(ike_sa: IkeSaEvidence, policy: IpsecPolicy):
    checks = []

    # IKE initial key exchange
    checks.append(
        evaluate_value(
            "Initial key exchange",
            policy.initial_key_exchange,
            ike_sa.initial_key_exchange,
        )
    )

    # IKE additional key exchange
    checks.append(
        evaluate_additional_ke(
            "Additional key exchange",
            policy.additional_key_exchange,
            ike_sa.additional_key_exchanges,
            missing_as_fail=True,
        )
    )

    # IKE encryption
    checks.append(
        evaluate_value(
            "IKE encryption",
            policy.ike_encryption,
            ike_sa.encryption_algorithm,
        )
    )

    checks.append(
        evaluate_value(
            "IKE encryption key size",
            policy.ike_key_size,
            ike_sa.encryption_key_size,
        )
    )

    # IKE PRF, only if the policy names one
    if policy.prf_algorithm is not None:
        checks.append(
            evaluate_value(
                "IKE PRF",
                policy.prf_algorithm,
                ike_sa.prf_algorithm,
            )
        )
# CHILD / ESP evidence
    child, selection = select_child(ike_sa)

    if child is None:
        checks.append(
            CheckResult(
                property_name="ESP protection",
                expected=f"{policy.esp_encryption}-{policy.esp_key_size}",
                observed=None,
                verdict=Verdict.INSUFFICIENT_EVIDENCE,
                reason=("No CHILD SA in use: " + selection if ike_sa.children
                        else "No CHILD SA evidence is available."),
            )
        )

        if policy.child_initial_key_exchange is not None:
            checks.append(
                evaluate_value(
                    "CHILD initial key exchange",
                    policy.child_initial_key_exchange,
                    None,
                )
            )

        if policy.child_additional_key_exchange is not None:
            checks.append(
                evaluate_additional_ke(
                    "CHILD additional key exchange",
                    policy.child_additional_key_exchange,
                    [],
                )
            )

    else:
        stage, stage_basis = child_stage(ike_sa, child)

        checks.append(
            evaluate_value(
                "ESP encryption",
                policy.esp_encryption,
                child.encryption_algorithm,
            )
        )

        checks.append(
            evaluate_value(
                "ESP encryption key size",
                policy.esp_key_size,
                child.encryption_key_size,
            )
        )

        # CHILD initial key exchange
        if policy.child_initial_key_exchange is not None:
            if child.initial_key_exchange is None:
                checks.append(missing_child_ke(
                    "CHILD initial key exchange",
                    policy.child_initial_key_exchange,
                    stage,
                ))
            else:
                checks.append(evaluate_value(
                    "CHILD initial key exchange",
                    policy.child_initial_key_exchange,
                    child.initial_key_exchange,
                ))

        # CHILD additional key exchange
        if policy.child_additional_key_exchange is not None:
            if not child.additional_key_exchanges:
                checks.append(missing_child_ke(
                    "CHILD additional key exchange",
                    policy.child_additional_key_exchange,
                    stage,
                ))
            else:
                checks.append(evaluate_additional_ke(
                    "CHILD additional key exchange",
                    policy.child_additional_key_exchange,
                    child.additional_key_exchanges,
                ))

    overall = worst_verdict(check.verdict for check in checks)

    if child is None:
        return PolicyResult(
            checks=checks,
            overall_verdict=overall,
            child_selection=selection if ike_sa.children else None,
        )

    return PolicyResult(
        checks=checks,
        overall_verdict=overall,
        evaluated_child_id=child.unique_id,
        child_stage=stage,
        child_stage_basis=stage_basis,
        child_selection=selection,
    )
