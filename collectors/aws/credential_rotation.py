"""Read AWS credential rotation metadata without retrieving secret values."""

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from lib.day_window import utc_iso

READ_ERRORS = (AwsError, CollectionError, OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError)


def inventory(aws, region, service, operation, field):
    response = aws.call(service, operation, "--region", region, region=region)
    items = response[field]
    if not isinstance(items, list) or response.get("NextToken") or response.get("Truncated"):
        raise CollectionError(f"invalid or partial {service} inventory")
    return items


def enabled_customer_key(aws, region, key_id):
    response = aws.call("kms", "describe-key", "--region", region, "--key-id", key_id, region=region)
    metadata = response["KeyMetadata"]
    if metadata["KeyId"] != key_id or metadata["KeyManager"] not in {"AWS", "CUSTOMER"}:
        raise CollectionError("unverified KMS key identity or manager")
    spec = metadata["KeySpec"]
    origin = metadata["Origin"]
    state = metadata["KeyState"]
    if (metadata["KeyManager"], spec, origin, state) != ("CUSTOMER", "SYMMETRIC_DEFAULT", "AWS_KMS", "Enabled"):
        return None
    if metadata.get("MultiRegion"):
        key_type = metadata["MultiRegionConfiguration"]["MultiRegionKeyType"]
        if key_type == "REPLICA":
            return None
        if key_type != "PRIMARY":
            raise CollectionError("unrecognized multi-Region key type")
    return metadata


def rotation_date(value):
    if type(value) not in (str, int, float):
        raise CollectionError("rotation schedule has no valid next date")
    return utc_iso(value)


def kms_rotation(aws, region, evidence):
    try:
        index = inventory(aws, region, "kms", "list-keys", "Keys")
    except READ_ERRORS:
        evidence["problems"].append("KMS key inventory could not be read")
        return
    evidence["keys_listed"] = len(index)
    for entry in index:
        key_id = entry.get("KeyId") if isinstance(entry, dict) else None
        if not isinstance(key_id, str) or not key_id:
            evidence["problems"].append("KMS inventory included an invalid key identity")
            continue
        try:
            metadata = enabled_customer_key(aws, region, key_id)
            if metadata is None:
                continue
            response = aws.call("kms", "get-key-rotation-status", "--region", region, "--key-id", key_id, region=region)
            enabled = response["KeyRotationEnabled"]
            if response["KeyId"] not in (key_id, metadata["Arn"]) or type(enabled) is not bool:
                raise CollectionError("unverified KMS rotation state")
        except READ_ERRORS:
            evidence["problems"].append(f"automatic rotation settings could not be verified for KMS key {key_id}")
            continue
        next_rotation = None
        if enabled:
            try:
                next_rotation = rotation_date(response.get("NextRotationDate"))
            except READ_ERRORS:
                evidence["problems"].append(f"next rotation could not be verified for KMS key {key_id}")
        evidence["keys"].append({"id": key_id, "enabled": enabled, "next_rotation": next_rotation})


def secret_rotation(aws, region, evidence):
    try:
        entries = inventory(aws, region, "secretsmanager", "list-secrets", "SecretList")
    except READ_ERRORS:
        evidence["problems"].append("Secrets Manager metadata inventory could not be read")
        return
    evidence["secrets_listed"] = len(entries)
    for entry in entries:
        name = entry.get("Name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name:
            evidence["problems"].append("Secrets Manager inventory included an invalid secret identity")
            continue
        primary = entry.get("PrimaryRegion")
        if primary and primary != region:
            continue
        enabled = entry.get("RotationEnabled")
        if enabled is not None and type(enabled) is not bool:
            evidence["problems"].append(f"rotation state was invalid for secret {name}")
            continue
        next_rotation = None
        if enabled:
            try:
                next_rotation = rotation_date(entry.get("NextRotationDate"))
            except READ_ERRORS:
                evidence["problems"].append(f"next rotation could not be verified for secret {name}")
        evidence["secrets"].append({"name": name, "enabled": enabled, "next_rotation": next_rotation})


def rotation_settings(aws, region):
    evidence = {"region": region, "keys_listed": None, "secrets_listed": None, "keys": [],
                "secrets": [], "problems": []}
    kms_rotation(aws, region, evidence)
    secret_rotation(aws, region, evidence)
    return evidence
