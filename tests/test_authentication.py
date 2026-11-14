import os
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import (
    AuthenticationManager,
    AuthenticationError,
)


private_key = Ed25519PrivateKey.generate()
public_key = private_key.public_key()

temp_file = tempfile.NamedTemporaryFile(delete=False)
db_path = temp_file.name
temp_file.close()

manager = AuthenticationManager(
    public_key,
    db_path=db_path,
)


def sign_challenge(challenge, key=private_key):
    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    return key.sign(message)


print("\n--- KAIA AUTHENTICATION TESTS ---")

try:
    # Test 1: Valid authentication.
    challenge = manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_1",
    )

    signature = sign_challenge(challenge)

    result = manager.verify_challenge(
        challenge["challenge_id"],
        signature,
    )

    print("Valid signature:", result["principal"] == "CEO")

    # Test 2: Invalid signature.
    challenge = manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_2",
    )

    wrong_key = Ed25519PrivateKey.generate()
    wrong_signature = sign_challenge(challenge, wrong_key)

    try:
        manager.verify_challenge(
            challenge["challenge_id"],
            wrong_signature,
        )
        print("Invalid signature rejection: FAILED")
    except AuthenticationError:
        print("Invalid signature rejection: PASSED")

    # Test 3: Replay protection.
    challenge = manager.create_challenge(
        "CEO",
        "revoke_permission",
        "research.web:agent_1",
    )

    signature = sign_challenge(challenge)

    manager.verify_challenge(
        challenge["challenge_id"],
        signature,
    )

    try:
        manager.verify_challenge(
            challenge["challenge_id"],
            signature,
        )
        print("Replay protection: FAILED")
    except AuthenticationError:
        print("Replay protection: PASSED")

    # Test 4: Expired challenge.
    challenge = manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_3",
    )

    manager.connection.execute(
        """
        UPDATE authentication_challenges
        SET expires_at = ?
        WHERE challenge_id = ?
        """,
        (time.time() - 1, challenge["challenge_id"]),
    )

    manager.connection.commit()

    try:
        manager.verify_challenge(
            challenge["challenge_id"],
            sign_challenge(challenge),
        )
        print("Expiry protection: FAILED")
    except AuthenticationError:
        print("Expiry protection: PASSED")

    # Test 5: Challenge ID tampering.
    challenge = manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_4",
    )

    signature = sign_challenge(challenge)

    try:
        manager.verify_challenge(
            "tampered-challenge-id",
            signature,
        )
        print("Challenge ID protection: FAILED")
    except AuthenticationError:
        print("Challenge ID protection: PASSED")

    # Test 6: Persistence across manager restarts.
    challenge = manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_5",
    )

    signature = sign_challenge(challenge)

    manager.close()

    manager = AuthenticationManager(
        public_key,
        db_path=db_path,
    )

    result = manager.verify_challenge(
        challenge["challenge_id"],
        signature,
    )

    print(
        "Persistence across restart:",
        result["principal"] == "CEO",
    )

finally:
    manager.close()
    os.unlink(db_path)

print("TEST COMPLETE")
