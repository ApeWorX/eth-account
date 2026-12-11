import pytest

from eth_keys.backends import (
    NativeECCBackend,
)
from eth_keys.datatypes import (
    PrivateKey,
)

from eth_account import (
    Account,
)
from eth_account.messages import (
    defunct_hash_message,
    encode_defunct,
)

KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
KEY_BYTES = bytes.fromhex(KEY[2:])
MESSAGE = encode_defunct(text="hunt")
TRANSACTION = {
    "to": "0xF0109fC8DF283027b6285cc889F5aA624EaC1F55",
    "value": 1000000000,
    "gas": 2000000,
    "gasPrice": 234567897654321,
    "nonce": 0,
    "chainId": 1337,
}
TYPED_DATA = {
    "types": {
        "EIP712Domain": [{"name": "name", "type": "string"}],
        "Message": [{"name": "contents", "type": "string"}],
    },
    "primaryType": "Message",
    "domain": {"name": "Test"},
    "message": {"contents": "hi"},
}
AUTHORIZATION = {
    "chainId": 1337,
    "address": "0x5ce9454909639d2d17a3f753ce7d93fa0b9ab12e",
    "nonce": 1,
}


class BackendSign(Exception):
    pass


class SigningBackend(NativeECCBackend):
    def ecdsa_sign(self, msg_hash, private_key):
        raise BackendSign("ecdsa_sign")


def test_set_key_backend_signs_with_configured_backend():
    account = Account()
    account.set_key_backend(SigningBackend())

    with pytest.raises(BackendSign):
        account.sign_message(MESSAGE, KEY)
    with pytest.raises(BackendSign):
        account.sign_transaction(TRANSACTION, KEY)


def test_default_backend_signature_matches_eth_keys():
    message_hash = defunct_hash_message(text="hunt")
    signed = Account.sign_message(MESSAGE, KEY)
    expected = PrivateKey(KEY_BYTES).sign_msg_hash(message_hash)

    assert signed.message_hash == message_hash
    assert signed.r == expected.r
    assert signed.s == expected.s
    assert signed.v == expected.v + 27
    assert bytes(signed.signature[:-1]) == expected.to_bytes()[:-1]


def test_local_account_from_private_key_uses_that_backend():
    local_account = Account.from_key(PrivateKey(KEY_BYTES, SigningBackend()))

    with pytest.raises(BackendSign):
        local_account.sign_message(MESSAGE)
    with pytest.raises(BackendSign):
        local_account.sign_transaction(TRANSACTION)
    with pytest.raises(BackendSign):
        local_account.unsafe_sign_hash(b"\x01" * 32)
    with pytest.raises(BackendSign):
        local_account.sign_typed_data(full_message=TYPED_DATA)
    with pytest.raises(BackendSign):
        local_account.sign_authorization(AUTHORIZATION)
