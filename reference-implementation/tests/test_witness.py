from dataclasses import replace

import pytest

from tapsec.errors import WitnessGapError
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer


def test_witness_chain_verifies():
    witness = WitnessSequencer(TrustedTimeInterface())
    witness.append(event_type="one", subject="test", payload={"x": 1}, decision="ACCEPT")
    witness.append(event_type="two", subject="test", payload={"x": 2}, decision="HOLD")
    assert witness.verify()
    assert witness.root_hash is not None


def test_witness_tamper_detected():
    witness = WitnessSequencer(TrustedTimeInterface())
    witness.append(event_type="one", subject="test", payload={"x": 1}, decision="ACCEPT")
    witness._records[0] = replace(witness._records[0], decision="REJECT")  # deliberate test-only tamper
    with pytest.raises(WitnessGapError):
        witness.verify()
