import pytest

from eth_keys.backends import (
    NativeECCBackend,
)

from eth_account import (
    Account,
)
from eth_account.messages import (
    encode_defunct,
)

# message, signature and signer from the `Account.recover_message` docstring
MESSAGE = encode_defunct(text="I\u2665SF")
VRS = (
    28,
    "0xe6ca9bba58c88611fad66a6ce8f996908195593807c4b38bd528d2cff09d4eb3",
    "0x3e5bfbbf4d3e39b1a2fd816a7680c19ebebaf3a141b239934ad43cb33fcec8ce",
)
SIGNATURE = "0xe6ca9bba58c88611fad66a6ce8f996908195593807c4b38bd528d2cff09d4eb33e5bfbbf4d3e39b1a2fd816a7680c19ebebaf3a141b239934ad43cb33fcec8ce1c"  # noqa: E501
SIGNER = "0x5ce9454909639D2D17A3F753ce7d93fa0b9aB12E"

# signed transaction and signer from the `Account.recover_transaction` docstring
RAW_TRANSACTION = "0xf86a8086d55698372431831e848094f0109fc8df283027b6285cc889f5aa624eac1f55843b9aca008025a009ebb6ca057a0535d6186462bc0b465b561c94a295bdb0621fc19208ab149a9ca0440ffd775ce91a833ab410777204d5341a6f9fa91216a6f3ee2c051fea6a0428"  # noqa: E501
TRANSACTION_SIGNER = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"


class RecordingBackend(NativeECCBackend):
    """
    A native backend that counts the recoveries routed through it.
    """

    def __init__(self):
        super().__init__()
        self.recover_calls = 0

    def ecdsa_recover(self, message_hash, signature):
        self.recover_calls += 1
        return super().ecdsa_recover(message_hash, signature)


@pytest.fixture
def backend():
    return RecordingBackend()


@pytest.fixture
def acct(backend):
    account = Account()
    account.set_key_backend(backend)
    return account


def test_recover_message_with_vrs_uses_configured_backend(acct, backend):
    assert acct.recover_message(MESSAGE, vrs=VRS) == SIGNER
    assert backend.recover_calls == 1


def test_recover_message_with_signature_uses_configured_backend(acct, backend):
    assert acct.recover_message(MESSAGE, signature=SIGNATURE) == SIGNER
    assert backend.recover_calls == 1


def test_recover_transaction_uses_configured_backend(acct, backend):
    assert acct.recover_transaction(RAW_TRANSACTION) == TRANSACTION_SIGNER
    assert backend.recover_calls == 1
