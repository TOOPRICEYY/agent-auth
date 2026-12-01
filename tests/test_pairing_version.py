import json

import pytest

from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.pairing import OFFER_VERSION, SCHEME, PairingOffer


def _offer() -> PairingOffer:
    return PairingOffer(relay="https://r.example", mailbox="m", device_token="t", broker_id="b", broker_pub="p", secret="s")


def test_offer_round_trips_at_current_version():
    uri = _offer().to_uri()
    assert json.loads(b64u_decode(uri.split("#", 1)[1]))["v"] == OFFER_VERSION == 2
    assert PairingOffer.from_uri(uri) == _offer()


@pytest.mark.parametrize("version", [1, 3])
def test_other_versions_are_refused(version):
    body = json.loads(b64u_decode(_offer().to_uri().split("#", 1)[1]))
    body["v"] = version
    uri = f"{SCHEME}://pair#{b64u_encode(json.dumps(body).encode())}"
    with pytest.raises(ValueError, match="unsupported pairing version"):
        PairingOffer.from_uri(uri)
