from dataclasses import dataclass
from typing import Any

SUPPORTED_ENDPOINT_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
MAX_ENDPOINT_PATH_LENGTH = 2048


def validate_endpoint_path(path: Any) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or path != path.strip()
        or len(path) > MAX_ENDPOINT_PATH_LENGTH
        or "\\" in path
        or "?" in path
        or "#" in path
        or any(segment in {".", ".."} for segment in path.split("/"))
        or any(ord(character) < 32 or ord(character) == 127 for character in path)
    ):
        raise ImportValidationError("endpoint path must be a valid absolute path")
    return path


def normalize_endpoint_method(method: Any) -> str:
    if not isinstance(method, str):
        raise ImportValidationError("endpoint method is not supported")
    normalized = method.strip().upper()
    if normalized not in SUPPORTED_ENDPOINT_METHODS:
        raise ImportValidationError("endpoint method is not supported")
    return normalized


@dataclass(frozen=True)
class DiscoveredEndpoint:
    path: str
    method: str
    parameters: list[dict[str, Any]]
    request_schema: dict[str, Any] | None
    response_schemas: dict[str, Any]
    auth_scheme: str
    deprecated: bool = False


class ImportValidationError(ValueError):
    """A supplied inventory document is malformed or unsupported."""
