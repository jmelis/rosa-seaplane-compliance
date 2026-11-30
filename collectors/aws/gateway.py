"""Find the regional metrics gateway and read its signing credentials."""
from collectors.aws.client import Aws, AwsError
from collectors.runtime import CollectionError


def discover_base_url(aws: Aws, region: str) -> str:
    """The gateway is found by name (contains "rhobs") and its stage, never from a stored ID."""
    try:
        apis, position = [], None
        while True:
            args = ["apigateway", "get-rest-apis", "--region", region, "--limit", "100"] + (["--position", position] if position else [])
            page = aws.call(*args)
            apis += page.get("items") or []
            position = page.get("position")
            if not position:
                break
        named = [a for a in apis if "rhobs" in (a.get("name") or "").lower()]
        if len(named) != 1:
            raise CollectionError(f"expected exactly one metrics API gateway (name contains 'rhobs'), found {len(named)}")
        stages = [s["stageName"] for s in aws.call("apigateway", "get-stages", "--rest-api-id", named[0]["id"],
                                                    "--region", region).get("item") or []]
    except AwsError as e:
        raise CollectionError(f"could not find the metrics API gateway: {e}") from None
    stage = "prod" if "prod" in stages else (stages[0] if len(stages) == 1 else None)
    if stage is None:
        raise CollectionError("the metrics API gateway has no single, identifiable stage")
    return f"https://{named[0]['id']}.execute-api.{region}.amazonaws.com/{stage}"


def read_credentials(aws: Aws) -> dict:
    try:
        creds = aws.call("configure", "export-credentials", "--format", "process")
    except AwsError as e:
        raise CollectionError(f"could not obtain credentials for the read-only profile: {e}") from None
    if not creds.get("AccessKeyId") or not creds.get("SecretAccessKey"):
        raise CollectionError("the read-only profile gave no usable credentials")
    return creds
