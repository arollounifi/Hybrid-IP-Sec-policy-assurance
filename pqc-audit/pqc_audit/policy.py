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


@dataclass
class IpsecPolicy:
    initial_key_exchange: str
    additional_key_exchange: str
    ike_encryption: str
    ike_key_size: int
    esp_encryption: str
    esp_key_size: int

    # Optional CHILD-specific requirements
    child_initial_key_exchange: Optional[str] = None
    child_additional_key_exchange: Optional[str] = None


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
# CHILD / ESP evidence
    if not ike_sa.children:
        checks.append(
            CheckResult(
                property_name="ESP protection",
                expected=f"{policy.esp_encryption}-{policy.esp_key_size}",
                observed=None,
                verdict=Verdict.INSUFFICIENT_EVIDENCE,
                reason="No CHILD SA evidence is available.",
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
        child = ike_sa.children[0]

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
            checks.append(
                evaluate_value(
                    "CHILD initial key exchange",
                    policy.child_initial_key_exchange,
                    child.initial_key_exchange,
                )
            )

        # CHILD additional key exchange
        if policy.child_additional_key_exchange is not None:
            checks.append(
                evaluate_additional_ke(
                    "CHILD additional key exchange",
                    policy.child_additional_key_exchange,
                    child.additional_key_exchanges,
                )
            )

    # Overall verdict
    verdicts = [check.verdict for check in checks]

    if Verdict.FAIL in verdicts:
        overall = Verdict.FAIL
    elif Verdict.INSUFFICIENT_EVIDENCE in verdicts:
        overall = Verdict.INSUFFICIENT_EVIDENCE
    else:
        overall = Verdict.PASS

    return PolicyResult(
        checks=checks,
        overall_verdict=overall,
    )
