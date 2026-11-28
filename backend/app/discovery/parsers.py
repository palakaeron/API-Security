"""Non-executing parsers for OpenAPI 3.x and Postman Collection v2.1."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

import yaml

from app.discovery.models import (
    DiscoveredEndpoint,
    ImportValidationError,
    normalize_endpoint_method,
    validate_endpoint_path,
)

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}

# Normalise Postman {{variable}} path segments to OpenAPI {variable} form so
# that paths from both formats compare as equal.
_POSTMAN_VAR = re.compile(r"^\{\{(.+?)\}\}$")


def _load_document(content: str | bytes) -> dict[str, Any]:
    try:
        value = (
            json.loads(content)
            if isinstance(content, str) and content.lstrip().startswith(("{", "["))
            else yaml.safe_load(content)
        )
    except (json.JSONDecodeError, yaml.YAMLError) as error:
        raise ImportValidationError("document is not valid JSON or YAML") from error
    if not isinstance(value, dict):
        raise ImportValidationError("document root must be an object")
    return value


def _auth_from_security(security: Any, schemes: dict[str, Any]) -> str:
    if security is None or security == []:
        return "none"
    if not isinstance(security, list) or any(
        not isinstance(item, dict) for item in security
    ):
        raise ImportValidationError("security declaration must be an array of objects")
    if not security[0]:
        return "none"
    name = next(iter(security[0]), None)
    if not isinstance(name, str) or name not in schemes:
        raise ImportValidationError("security declaration references an unknown scheme")
    scheme = schemes[name]
    if not isinstance(scheme, dict):
        raise ImportValidationError("security scheme must be an object")
    if scheme.get("type") == "apiKey":
        return "api_key"
    if scheme.get("type") == "http" and scheme.get("scheme") == "bearer":
        return "bearer_jwt"
    if scheme.get("type") == "oauth2":
        return "oauth2"
    return "none"


def _openapi_parameters(container: dict[str, Any]) -> list[dict[str, Any]]:
    parameters = container.get("parameters", [])
    if not isinstance(parameters, list) or any(
        not isinstance(parameter, dict) for parameter in parameters
    ):
        raise ImportValidationError("OpenAPI parameters must be an array of objects")
    return parameters


def parse_openapi(content: str | bytes) -> list[DiscoveredEndpoint]:
    document = _load_document(content)
    if not str(document.get("openapi", "")).startswith("3.") or not isinstance(
        document.get("paths"), dict
    ):
        raise ImportValidationError("OpenAPI 3.x document with paths is required")
    components = document.get("components", {})
    if not isinstance(components, dict):
        raise ImportValidationError("OpenAPI components must be an object")
    schemes = components.get("securitySchemes", {})
    if not isinstance(schemes, dict):
        raise ImportValidationError("OpenAPI security schemes must be an object")
    endpoints = []
    for path, path_item in document["paths"].items():
        path = validate_endpoint_path(path)
        if not isinstance(path_item, dict):
            raise ImportValidationError("each OpenAPI path must be an object beginning with '/'")
        for method, operation in path_item.items():
            if not isinstance(method, str):
                raise ImportValidationError("OpenAPI path item keys must be strings")
            if method.lower() not in HTTP_METHODS:
                continue
            method = normalize_endpoint_method(method)
            if not isinstance(operation, dict):
                raise ImportValidationError("each OpenAPI operation must be an object")
            parameters = _openapi_parameters(path_item) + _openapi_parameters(operation)
            request_body = operation.get("requestBody")
            if request_body is not None and not isinstance(request_body, dict):
                raise ImportValidationError("OpenAPI requestBody must be an object")
            request = request_body.get("content", {}) if request_body is not None else {}
            if not isinstance(request, dict) or any(
                not isinstance(media, dict) for media in request.values()
            ):
                raise ImportValidationError("OpenAPI request content must be an object")
            request_schema = next(
                (item.get("schema") for item in request.values() if isinstance(item, dict)), None
            )
            if request_schema is not None and not isinstance(request_schema, dict):
                raise ImportValidationError("OpenAPI request schema must be an object")
            responses = operation.get("responses", {})
            if not isinstance(responses, dict) or any(
                not isinstance(response, dict) for response in responses.values()
            ):
                raise ImportValidationError("OpenAPI responses must be an object")
            if any(
                not isinstance(response.get("content", {}), dict)
                or any(
                    not isinstance(media, dict)
                    for media in response.get("content", {}).values()
                )
                for response in responses.values()
            ):
                raise ImportValidationError("OpenAPI response content must be an object")
            deprecated = operation.get("deprecated", False)
            if not isinstance(deprecated, bool):
                raise ImportValidationError("OpenAPI deprecated must be a boolean")
            response_schemas = {
                str(code): value.get("content", {})
                for code, value in responses.items()
            }
            endpoints.append(
                DiscoveredEndpoint(
                    path,
                    method,
                    parameters,
                    request_schema,
                    response_schemas,
                    _auth_from_security(
                        operation.get("security", document.get("security")), schemes
                    ),
                    deprecated,
                )
            )
    return endpoints


def _normalise_postman_path(segments: list[str]) -> str:
    """Join URL path segments and normalise ``{{var}}`` to ``{var}``.

    Postman uses double-brace syntax for path variables while OpenAPI uses
    single-brace.  Normalising at parse time means paths from both formats
    can be compared directly.
    """
    if any(not isinstance(segment, str) for segment in segments):
        raise ImportValidationError("Postman URL path segments must be strings")
    normalised = [
        "{" + m.group(1) + "}" if (m := _POSTMAN_VAR.fullmatch(segment)) else segment
        for segment in segments
    ]
    return validate_endpoint_path("/" + "/".join(normalised))


def _postman_string_path(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ImportValidationError("Postman URL is invalid") from error
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ImportValidationError("Postman URL must use HTTP or HTTPS")
    if parsed.scheme and not parsed.netloc:
        raise ImportValidationError("Postman URL must include a host")
    path = parsed.path
    if not parsed.scheme and not parsed.netloc and path and not path.startswith("/"):
        segments = path.split("/")
        if len(segments) > 1 and _POSTMAN_VAR.fullmatch(segments[0]):
            segments = segments[1:]
        return _normalise_postman_path(segments)
    return _normalise_postman_path(path.lstrip("/").split("/") if path.strip("/") else [])


def _postman_url_path(raw_url: Any) -> str:
    if isinstance(raw_url, str):
        return _postman_string_path(raw_url)
    if not isinstance(raw_url, dict):
        raise ImportValidationError("Postman request URL must be an object or string")
    segments = raw_url.get("path")
    if segments is None:
        raw = raw_url.get("raw")
        if isinstance(raw, str):
            return _postman_string_path(raw)
        raise ImportValidationError("Postman request URL needs a path")
    if not isinstance(segments, list):
        raise ImportValidationError("Postman URL path must be an array")
    return _normalise_postman_path(segments)


def parse_postman(content: str | bytes) -> list[DiscoveredEndpoint]:
    document = _load_document(content)
    info = document.get("info", {})
    schema = info.get("schema") if isinstance(info, dict) else None
    if (
        not isinstance(schema, str)
        or re.search(r"/v2\.1(?:\.\d+)?/collection\.json$", schema) is None
    ):
        raise ImportValidationError("Postman Collection v2.1 document required")
    endpoints: list[DiscoveredEndpoint] = []

    def visit(items: Any) -> None:
        if not isinstance(items, list):
            raise ImportValidationError("Postman item must be an array")
        for item in items:
            if not isinstance(item, dict):
                raise ImportValidationError("Postman item must be an object")
            if "item" in item:
                visit(item["item"])
                continue
            request = item.get("request", {})
            if not isinstance(request, dict):
                raise ImportValidationError("Postman request must be an object")
            method = normalize_endpoint_method(request.get("method"))
            path = _postman_url_path(request.get("url"))
            headers = request.get("header", [])
            if not isinstance(headers, list) or any(
                not isinstance(header, dict) for header in headers
            ):
                raise ImportValidationError("Postman headers must be an array of objects")
            auth = request.get("auth")
            if auth is None:
                auth = {}
            if not isinstance(auth, dict):
                raise ImportValidationError("Postman auth must be an object")
            body = request.get("body")
            if body is not None and not isinstance(body, dict):
                raise ImportValidationError("Postman request body must be an object")
            auth_type = {"bearer": "bearer_jwt", "apikey": "api_key", "oauth2": "oauth2"}.get(
                auth.get("type", ""), "none"
            )
            endpoints.append(
                DiscoveredEndpoint(
                    path,
                    method,
                    headers,
                    body,
                    {},
                    auth_type,
                )
            )

    visit(document.get("item"))
    return endpoints
