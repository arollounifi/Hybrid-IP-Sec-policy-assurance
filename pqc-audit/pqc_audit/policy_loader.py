import difflib
import json

from pqc_audit.names import ENCRYPTION_ALGORITHMS, KEY_EXCHANGE_METHODS, PRF_ALGORITHMS
from pqc_audit.policy import IpsecPolicy


class PolicyError(ValueError):
    """The policy file cannot be interpreted, so no audit is run with it."""


# key: (required, allowed values or int, what the value names)
SCHEMA = {
    "initial_key_exchange": (True, KEY_EXCHANGE_METHODS, "key exchange method"),
    "additional_key_exchange": (True, KEY_EXCHANGE_METHODS, "key exchange method"),
    "ike_encryption": (True, ENCRYPTION_ALGORITHMS, "encryption algorithm"),
    "ike_key_size": (True, int, "key size in bits"),
    "esp_encryption": (True, ENCRYPTION_ALGORITHMS, "encryption algorithm"),
    "esp_key_size": (True, int, "key size in bits"),
    "prf_algorithm": (False, PRF_ALGORITHMS, "PRF"),
    "child_initial_key_exchange": (False, KEY_EXCHANGE_METHODS, "key exchange method"),
    "child_additional_key_exchange": (False, KEY_EXCHANGE_METHODS, "key exchange method"),
}


def _reject_duplicates(pairs):
    # json.load would silently keep the last of two equal keys.
    keys = [key for key, _ in pairs]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise PolicyError(f"duplicate keys {duplicates}")
    return dict(pairs)


def _hint(value, choices, vici_name=True):
    if vici_name:
        # VICI names are upper case with underscores: ML_KEM_768, AES_GCM_16.
        value = value.upper().replace("-", "_").replace(" ", "_")
        if value in choices:
            return f" (did you mean {value!r}?)"
    match = difflib.get_close_matches(value, sorted(choices), n=1)
    return f" (did you mean {match[0]!r}?)" if match else ""


def load_policy(path):
    """Load and validate a policy file; raise PolicyError if it is not usable.

    Unknown keys, missing required keys, wrong types and algorithm names that
    VICI never prints are all refused: each of them would otherwise drop a
    requirement silently or make a compliant SA fail.
    """
    try:
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file, object_pairs_hook=_reject_duplicates)
    except OSError as error:
        raise PolicyError(f"{path}: cannot read the policy ({error.strerror})") from None
    except json.JSONDecodeError as error:
        raise PolicyError(f"{path}: not valid JSON ({error.msg} at line {error.lineno} "
                          f"column {error.colno})") from None
    except PolicyError as error:
        raise PolicyError(f"{path}: {error}") from None

    if not isinstance(data, dict):
        raise PolicyError(f"{path}: the policy must be a JSON object, "
                          f"got {type(data).__name__}")

    unknown = sorted(set(data) - set(SCHEMA))
    if unknown:
        listed = ", ".join(f"{key!r}{_hint(key, SCHEMA, vici_name=False)}" for key in unknown)
        raise PolicyError(f"{path}: unknown keys {listed}; an unknown key would be "
                          f"ignored and its requirement silently dropped")

    missing = [key for key, (required, _, _) in SCHEMA.items()
               if required and data.get(key) is None]
    if missing:
        raise PolicyError(f"{path}: missing required keys {missing}")

    values = {}
    for key, (_, allowed, what) in SCHEMA.items():
        value = data.get(key)
        if value is None:
            continue  # optional key absent or null: no requirement
        if allowed is int:
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise PolicyError(f"{path}: {key} must be a positive integer ({what}), "
                                  f"got {value!r}")
        elif not isinstance(value, str):
            raise PolicyError(f"{path}: {key} must be a string ({what}), got {value!r}")
        elif value not in allowed:
            raise PolicyError(f"{path}: {key}: {value!r} is not a strongSwan 6.0.4 "
                              f"{what} name as printed by VICI{_hint(value, allowed)}")
        values[key] = value

    return IpsecPolicy(**values)
