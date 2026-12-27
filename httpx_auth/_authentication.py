from typing import Generator

import httpx


def _headers_by_name(headers: httpx.Headers) -> dict[bytes, list[bytes]]:
    grouped: dict[bytes, list[bytes]] = {}
    for raw_name, raw_value in headers.raw:
        grouped.setdefault(raw_name.lower(), []).append(raw_value)
    return grouped


def _merge_retry(
    request: httpx.Request,
    retry: httpx.Request,
    received: httpx.Request,
    sent_headers: httpx.Headers,
) -> httpx.Request:
    """
    Apply what an authentication changed on its retry to the request to send.

    The retry may be a new request built from the one that authentication received,
    so headers and query parameters added by the other authentications are kept.
    A header set by another retrying authentication is kept as well. The body of
    the request is kept, so its Content-Length is not changed by the retry.
    """
    if retry is request:
        return request

    received_by_name = _headers_by_name(received.headers)
    sent_names = {raw_name.lower() for raw_name, _ in sent_headers.raw}
    retry_by_name = _headers_by_name(retry.headers)
    for name in dict.fromkeys(retry_by_name):
        if name == b"content-length":
            continue
        values = retry_by_name[name]
        request_by_name = _headers_by_name(request.headers)
        if values == received_by_name.get(name) or values == request_by_name.get(name):
            continue
        retry_raw = [pair for pair in retry.headers.raw if pair[0].lower() == name]
        if name in request_by_name and name not in sent_names:
            raw = list(request.headers.raw) + [
                pair for pair in retry_raw if pair[1] not in request_by_name[name]
            ]
        else:
            raw = [
                pair for pair in request.headers.raw if pair[0].lower() != name
            ] + retry_raw
        request.headers = httpx.Headers(raw)

    received_params = received.url.params
    params = request.url.params
    for key in dict.fromkeys(retry.url.params.keys()):
        values = retry.url.params.get_list(key)
        if values != received_params.get_list(key) and values != params.get_list(key):
            params = params.remove(key)
            for value in values:
                params = params.add(key, value)
    if params != request.url.params:
        request.url = request.url.copy_with(params=params)
    return request


class _MultiAuth(httpx.Auth):
    """Authentication using multiple authentication methods."""

    def __init__(self, *authentication_modes):
        self.authentication_modes = authentication_modes
        self.requires_request_body = any(
            mode.requires_request_body for mode in authentication_modes
        )
        self.requires_response_body = any(
            mode.requires_response_body for mode in authentication_modes
        )

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        flows = []
        received = []
        for authentication_mode in self.authentication_modes:
            received.append(request)
            flow = authentication_mode.auth_flow(request)
            request = next(flow)
            flows.append(flow)

        while True:
            response = yield request
            retries = []
            for index, flow in enumerate(flows):
                try:
                    retries.append((index, flow.send(response)))
                except StopIteration:
                    pass
            if not retries:
                return
            sent_headers = request.headers.copy()
            for index, retry in retries:
                request = _merge_retry(request, retry, received[index], sent_headers)
                received[index] = retry

    def __add__(self, other) -> "_MultiAuth":
        if isinstance(other, _MultiAuth):
            return _MultiAuth(*self.authentication_modes, *other.authentication_modes)
        return _MultiAuth(*self.authentication_modes, other)

    def __and__(self, other) -> "_MultiAuth":
        if isinstance(other, _MultiAuth):
            return _MultiAuth(*self.authentication_modes, *other.authentication_modes)
        return _MultiAuth(*self.authentication_modes, other)


class SupportMultiAuth:
    """Inherit from this class to be able to use your class with httpx_auth provided authentication classes."""

    def __add__(self, other) -> _MultiAuth:
        if isinstance(other, _MultiAuth):
            return _MultiAuth(self, *other.authentication_modes)
        return _MultiAuth(self, other)

    def __and__(self, other) -> _MultiAuth:
        if isinstance(other, _MultiAuth):
            return _MultiAuth(self, *other.authentication_modes)
        return _MultiAuth(self, other)


class HeaderApiKey(httpx.Auth, SupportMultiAuth):
    """Describes an API Key requests authentication."""

    def __init__(self, api_key: str, header_name: str = None):
        """
        :param api_key: The API key that will be sent.
        :param header_name: Name of the header field. "X-API-Key" by default.
        """
        self.api_key = api_key
        if not api_key:
            raise Exception("API Key is mandatory.")
        self.header_name = header_name or "X-API-Key"

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers[self.header_name] = self.api_key
        yield request


class QueryApiKey(httpx.Auth, SupportMultiAuth):
    """Describes an API Key requests authentication."""

    def __init__(self, api_key: str, query_parameter_name: str = None):
        """
        :param api_key: The API key that will be sent.
        :param query_parameter_name: Name of the query parameter. "api_key" by default.
        """
        self.api_key = api_key
        if not api_key:
            raise Exception("API Key is mandatory.")
        self.query_parameter_name = query_parameter_name or "api_key"

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.url = request.url.copy_merge_params(
            {self.query_parameter_name: self.api_key}
        )
        yield request


class Basic(httpx.BasicAuth, SupportMultiAuth):
    """Describes a basic requests authentication."""

    def __init__(self, username: str, password: str):
        httpx.BasicAuth.__init__(self, username, password)
