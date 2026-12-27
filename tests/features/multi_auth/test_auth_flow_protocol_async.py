from typing import Generator

import pytest

import httpx
from pytest_httpx import HTTPXMock

import httpx_auth


class NewRequestApiKey(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication sending a new request instead of the provided one."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        authenticated_request = httpx.Request(
            request.method, request.url, headers=request.headers
        )
        authenticated_request.headers["X-API-Key"] = "my_provided_api_key"
        yield authenticated_request


class ChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying the request once the server answers with a 401."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield request
        if response.status_code == 401:
            request.headers["Authorization"] = "Challenge response"
            yield request


class CloneChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying on a copy of the request after a 401."""

    def __init__(self, header_value: str = "Challenge response"):
        self.header_value = header_value

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield _copy(request)
        if response.status_code == 401:
            retry = _copy(request)
            retry.headers["Authorization"] = self.header_value
            yield retry


class FreshRequestChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying on a new request built from the method and URL."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield request
        if response.status_code == 401:
            retry = httpx.Request(request.method, request.url)
            retry.headers["Authorization"] = "Challenge response"
            yield retry


class BodyAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication needing the request body."""

    requires_request_body = True

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        yield request


class ResponseBodyAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication needing the response body."""

    requires_response_body = True

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        yield request


class QueryChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying with a token in the query string after a 401."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield request
        if response.status_code == 401:
            retry = _copy(request)
            retry.url = retry.url.copy_add_param("token", "my_token")
            yield retry


class Latin1HeaderNameChallengeAuth(httpx.Auth, httpx_auth.SupportMultiAuth):
    """Authentication retrying with a latin-1 header name after a 401."""

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        response = yield request
        if response.status_code == 401:
            retry = _copy(request)
            retry.headers = httpx.Headers(
                retry.headers.raw + [(b"X-Caf\xe9", b"challenge")]
            )
            yield retry


def _copy(request: httpx.Request) -> httpx.Request:
    return httpx.Request(request.method, request.url, headers=request.headers)


@pytest.mark.asyncio
async def test_request_yielded_by_authentication_is_sent(httpx_mock: HTTPXMock):
    auth = NewRequestApiKey() + httpx_auth.HeaderApiKey(
        "my_other_api_key", header_name="X-Api-Key2"
    )

    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={
            "X-API-Key": "my_provided_api_key",
            "X-Api-Key2": "my_other_api_key",
        },
    )

    async with httpx.AsyncClient() as client:
        await client.get("https://authorized_only", auth=auth)


@pytest.mark.asyncio
async def test_authentication_challenge_is_answered(httpx_mock: HTTPXMock):
    auth = ChallengeAuth() + httpx_auth.HeaderApiKey("my_provided_api_key")

    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={"X-API-Key": "my_provided_api_key"},
        status_code=401,
    )
    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers={
            "Authorization": "Challenge response",
            "X-API-Key": "my_provided_api_key",
        },
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200


def _add_challenge_responses(httpx_mock: HTTPXMock, retry_headers: dict = None):
    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        status_code=401,
    )
    httpx_mock.add_response(
        url="https://authorized_only",
        method="GET",
        match_headers=retry_headers,
    )


@pytest.mark.asyncio
async def test_challenge_answered_on_copied_request_keeps_api_key(
    httpx_mock: HTTPXMock,
):
    auth = CloneChallengeAuth() + httpx_auth.HeaderApiKey("my_provided_api_key")
    _add_challenge_responses(
        httpx_mock,
        {"Authorization": "Challenge response", "X-API-Key": "my_provided_api_key"},
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_api_key_is_kept_when_copied_request_challenge_comes_second(
    httpx_mock: HTTPXMock,
):
    auth = httpx_auth.HeaderApiKey("my_provided_api_key") + CloneChallengeAuth()
    _add_challenge_responses(
        httpx_mock,
        {"Authorization": "Challenge response", "X-API-Key": "my_provided_api_key"},
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_api_key_is_kept_when_challenge_is_answered_on_fresh_request(
    httpx_mock: HTTPXMock,
):
    auth = httpx_auth.HeaderApiKey("my_provided_api_key") + FreshRequestChallengeAuth()
    _add_challenge_responses(
        httpx_mock,
        {"Authorization": "Challenge response", "X-API-Key": "my_provided_api_key"},
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_two_challenges_answered_on_copied_requests_are_both_applied(
    httpx_mock: HTTPXMock,
):
    auth = CloneChallengeAuth("Challenge one") + CloneChallengeAuth("Challenge two")
    _add_challenge_responses(httpx_mock)

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200
    retry = httpx_mock.get_requests()[-1]
    assert retry.headers.get_list("Authorization") == ["Challenge one", "Challenge two"]


@pytest.mark.asyncio
async def test_query_api_key_is_kept_when_challenge_adds_query_parameter(
    httpx_mock: HTTPXMock,
):
    auth = httpx_auth.QueryApiKey("my_provided_api_key") + QueryChallengeAuth()

    httpx_mock.add_response(
        url="https://authorized_only?api_key=my_provided_api_key",
        method="GET",
        status_code=401,
    )
    httpx_mock.add_response(
        url="https://authorized_only?api_key=my_provided_api_key&token=my_token",
        method="GET",
    )

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_body_requirements_of_combined_authentications_are_propagated():
    api_key_auth = httpx_auth.HeaderApiKey("my_provided_api_key")

    assert (api_key_auth + api_key_auth).requires_request_body is False
    assert (api_key_auth + api_key_auth).requires_response_body is False
    assert (BodyAuth() + api_key_auth).requires_request_body is True
    assert (api_key_auth + ResponseBodyAuth()).requires_response_body is True


@pytest.mark.asyncio
@pytest.mark.parametrize("challenge_first", [True, False])
async def test_body_is_kept_when_challenge_is_answered_on_fresh_request(
    httpx_mock: HTTPXMock, challenge_first: bool
):
    api_key_auth = httpx_auth.HeaderApiKey("my_provided_api_key")
    auth = (
        FreshRequestChallengeAuth() + api_key_auth
        if challenge_first
        else api_key_auth + FreshRequestChallengeAuth()
    )

    httpx_mock.add_response(
        url="https://authorized_only",
        method="POST",
        status_code=401,
    )
    httpx_mock.add_response(
        url="https://authorized_only",
        method="POST",
        match_headers={
            "Authorization": "Challenge response",
            "X-API-Key": "my_provided_api_key",
        },
    )

    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://authorized_only", content=b"payload", auth=auth
        )

    assert response.status_code == 200
    retry = httpx_mock.get_requests()[-1]
    assert retry.headers["Content-Length"] == "7"
    assert retry.content == b"payload"


@pytest.mark.asyncio
async def test_challenge_can_retry_with_latin_1_header_name(httpx_mock: HTTPXMock):
    auth = Latin1HeaderNameChallengeAuth() + httpx_auth.HeaderApiKey(
        "my_provided_api_key"
    )
    _add_challenge_responses(httpx_mock)

    async with httpx.AsyncClient() as client:
        response = await client.get("https://authorized_only", auth=auth)

    assert response.status_code == 200
    retry = httpx_mock.get_requests()[-1]
    assert (b"X-Caf\xe9", b"challenge") in retry.headers.raw
    assert retry.headers["X-API-Key"] == "my_provided_api_key"
