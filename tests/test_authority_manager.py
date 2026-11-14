
import base64
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import (
    AuthenticationManager,
)
from agents.authority_manager import (
    AuthorityManager,
    AuthorityError,
)


CEO_PRIVATE_KEY = Ed25519PrivateKey.generate()
CEO_PUBLIC_KEY = CEO_PRIVATE_KEY.public_key()

GRANT_PRIVATE_KEY = Ed25519PrivateKey.generate()

TEMP_DIR = tempfile.TemporaryDirectory()
DB_PATH = Path(TEMP_DIR.name) / "authentication.db"

authentication_manager = AuthenticationManager(
    CEO_PUBLIC_KEY,
    db_path=DB_PATH,
)

authority_manager = AuthorityManager(
    authentication_manager,
    GRANT_PRIVATE_KEY,
)


def create_authenticated_grant(
    action="grant_permission",
    agent_id=1,
    permission="research.web",
    key=CEO_PRIVATE_KEY,
):
    scope = f"{permission}:agent_{agent_id}"

    challenge = authentication_manager.create_challenge(
        "CEO",
        action,
        scope,
    )

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    authentication_signature = key.sign(message)

    return authority_manager.create_grant(
        challenge["challenge_id"],
        authentication_signature,
        action,
        agent_id,
        permission,
    )


print("\n--- KAIA AUTHORITY MANAGER TESTS ---")

try:
    # Test 1: Valid CEO authentication and grant.
    grant = create_authenticated_grant()

    valid = AuthorityManager.verify_grant(
        grant,
        authority_manager.public_key,
        "grant_permission",
        1,
        "research.web",
    )

    print("Valid CEO grant:", valid)

    # Test 2: Invalid authentication signature.
    challenge = authentication_manager.create_challenge(
        "CEO",
        "grant_permission",
        "research.web:agent_2",
    )

    wrong_key = Ed25519PrivateKey.generate()

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    try:
        authority_manager.create_grant(
            challenge["challenge_id"],
            wrong_key.sign(message),
            "grant_permission",
            2,
            "research.web",
        )
        print("Invalid authentication rejection: FAILED")
    except AuthorityError:
        print("Invalid authentication rejection: PASSED")

    # Test 3: Grant signature tampering.
    tampered_grant = {
        "payload": dict(grant["payload"]),
        "signature": grant["signature"],
    }

    tampered_grant["payload"]["permission"] = "finance.transact"

    try:
        AuthorityManager.verify_grant(
            tampered_grant,
            authority_manager.public_key,
            "grant_permission",
            1,
            "finance.transact",
        )
        print("Grant tampering rejection: FAILED")
    except AuthorityError:
        print("Grant tampering rejection: PASSED")

    # Test 4: Wrong target agent.
    try:
        AuthorityManager.verify_grant(
            grant,
            authority_manager.public_key,
            "grant_permission",
            2,
            "research.web",
        )
        print("Wrong target rejection: FAILED")
    except AuthorityError:
        print("Wrong target rejection: PASSED")

    # Test 5: Wrong permission.
    try:
        AuthorityManager.verify_grant(
            grant,
            authority_manager.public_key,
            "grant_permission",
            1,
            "files.read",
        )
        print("Wrong permission rejection: FAILED")
    except AuthorityError:
        print("Wrong permission rejection: PASSED")

    # Test 6: Expired grant.
    short_authority = AuthorityManager(
        authentication_manager,
        GRANT_PRIVATE_KEY,
        grant_ttl=1,
    )

    scope = "research.web:agent_3"

    challenge = authentication_manager.create_challenge(
        "CEO",
        "grant_permission",
        scope,
    )

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    expired_grant = short_authority.create_grant(
        challenge["challenge_id"],
        CEO_PRIVATE_KEY.sign(message),
        "grant_permission",
        3,
        "research.web",
    )

    time.sleep(1.1)

    try:
        AuthorityManager.verify_grant(
            expired_grant,
            authority_manager.public_key,
            "grant_permission",
            3,
            "research.web",
        )
        print("Expired grant rejection: FAILED")
    except AuthorityError:
        print("Expired grant rejection: PASSED")

    # Test 7: Authenticated action mismatch.
    challenge = authentication_manager.create_challenge(
        "CEO",
        "revoke_permission",
        "research.web:agent_4",
    )

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    try:
        authority_manager.create_grant(
            challenge["challenge_id"],
            CEO_PRIVATE_KEY.sign(message),
            "grant_permission",
            4,
            "research.web",
        )
        print("Action mismatch rejection: FAILED")
    except AuthorityError:
        print("Action mismatch rejection: PASSED")

finally:
    authentication_manager.close()
    TEMP_DIR.cleanup()

print("TEST COMPLETE")
