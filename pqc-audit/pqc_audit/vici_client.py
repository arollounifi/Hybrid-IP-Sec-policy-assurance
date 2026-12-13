import vici


def decode_value(value):
    """Convert VICI byte values recursively into normal Python values."""

    if isinstance(value, bytes):
        return value.decode("utf-8")

    if isinstance(value, dict):
        return {
            key: decode_value(val)
            for key, val in value.items()
        }

    if isinstance(value, list):
        return [decode_value(item) for item in value]

    return value


class ViciClient:
    def __init__(self):
        self.session = vici.Session()

    def list_sas(self):
        return [
            decode_value(sa)
            for sa in self.session.list_sas()
        ]

    def list_conns(self):
        return [
            decode_value(conn)
            for conn in self.session.list_conns()
        ]

    def list_certs(self):
        # End-entity X.509 certificates only. "data" is DER: keep it as bytes.
        return [
            {
                key: value if key == "data" else decode_value(value)
                for key, value in cert.items()
            }
            for cert in self.session.list_certs({"type": "X509", "flag": "NONE"})
        ]
