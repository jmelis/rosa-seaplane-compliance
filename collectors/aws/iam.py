"""Read IAM credentials and normalize the account credential report."""
import base64
import csv
import io
import time

from collectors.aws.client import Aws, AwsError
from collectors.runtime import CollectionError

REQUIRED = ("user", "access_key_1_active", "access_key_2_active")
ROOT_ROW = "<root_account>"


class ReportError(ValueError):
    pass


def parse_bool(value: str, column: str, user: str) -> bool:
    v = (value or "").strip().lower()
    if v in ("true", "false"):
        return v == "true"
    # "N/A" and "not_supported" mean the column does not apply to this principal.
    if v in ("n/a", "not_supported", ""):
        return False
    raise ReportError(f"unexpected value {value!r} in {column} for {user!r}")


def credential_report_principals(report: dict) -> list:
    try:
        text = base64.b64decode(report["Content"]).decode()
    except (KeyError, ValueError, UnicodeDecodeError) as e:
        raise ReportError(f"credential report content is missing or unreadable: {e}") from None
    reader = csv.DictReader(io.StringIO(text))
    missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
    if missing:
        raise ReportError(f"credential report is missing columns: {', '.join(missing)}")
    principals = []
    for row in reader:
        user = row["user"]
        credentials = [
            {"credential_type": "access-key", "long_term": True,
             "active": parse_bool(row[f"access_key_{n}_active"], f"access_key_{n}_active", user)}
            for n in (1, 2)
        ]
        principals.append({"principal_type": "root" if user == ROOT_ROW else "iam-user",
                           "name": "root" if user == ROOT_ROW else user, "credentials": credentials})
    if not any(p["principal_type"] == "root" for p in principals):
        raise ReportError("credential report has no root row; it is not a complete inventory")
    return principals


def list_keys(aws: Aws) -> list:
    try:
        users = aws.call("iam", "list-users").get("Users") or []
        keys = []
        for user in users:
            meta = aws.call("iam", "list-access-keys", "--user-name", user["UserName"]).get("AccessKeyMetadata") or []
            for k in meta:
                keys.append({"principal": user["UserName"], "key_id": k["AccessKeyId"], "active": k.get("Status") == "Active"})
        return keys
    except AwsError as e:
        raise CollectionError(f"could not list the account's access keys: {e}") from None


def root_has_keys(aws: Aws) -> bool:
    try:
        return int((aws.call("iam", "get-account-summary").get("SummaryMap") or {}).get("AccountAccessKeysPresent", 0)) > 0
    except AwsError as e:
        raise CollectionError(f"could not read the account summary: {e}") from None


def last_used(aws: Aws, key_id: str) -> dict:
    return aws.call("iam", "get-access-key-last-used", "--access-key-id", key_id).get("AccessKeyLastUsed") or {}


def credential_report(aws: Aws, tries: int, wait: float) -> dict:
    for attempt in range(tries):
        state = aws.call("iam", "generate-credential-report").get("State")
        if state == "COMPLETE":
            return aws.call("iam", "get-credential-report")
        if attempt + 1 < tries:
            time.sleep(wait)
    raise ReportError("credential report not ready")
