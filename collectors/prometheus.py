"""Read instant and range queries through a SigV4-authenticated metrics gateway."""
import json
import urllib.error
import urllib.request

from collectors.aws.sigv4 import sign_get


class MetricsError(RuntimeError):
    """A query that did not give a usable answer; never contains a URL."""


class Metrics:
    """Signed read queries against the gateway's Prometheus-compatible API."""

    def __init__(self, base_url: str, credentials: dict, region: str, timeout: float = 30.0, urlopen=urllib.request.urlopen):
        self.base_url, self.credentials, self.region = base_url, credentials, region
        self.timeout, self._urlopen = timeout, urlopen

    def _get(self, path: str, params: dict) -> dict:
        url, headers = sign_get(self.base_url, path, params, self.credentials, self.region, "execute-api")
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self._urlopen(request, timeout=self.timeout) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as e:
            code = e.code
            e.close()
            raise MetricsError(f"the metrics API answered HTTP {code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise MetricsError(f"the metrics API could not be reached ({type(e).__name__})") from None
        if status != 200:
            raise MetricsError(f"the metrics API answered HTTP {status}")
        try:
            doc = json.loads(body)
        except ValueError:
            raise MetricsError("the metrics API answered something that is not JSON") from None
        if doc.get("status") != "success":
            raise MetricsError(f"the metrics query failed ({str(doc.get('errorType') or doc.get('status'))[:40]})")
        return doc["data"]

    def instant(self, promql: str, at: float) -> list:
        return self._get("/api/v1/query", {"query": promql, "time": f"{at:.0f}"}).get("result") or []

    def range(self, promql: str, start: float, end: float, step: int) -> list:
        return self._get("/api/v1/query_range", {"query": promql, "start": f"{start:.0f}", "end": f"{end:.0f}",
                                                 "step": str(step)}).get("result") or []
