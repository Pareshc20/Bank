"""Shared moto server for the Cloud Custodian policy tests."""
from __future__ import annotations

import os
import urllib.request

import boto3
import pytest
from moto.server import ThreadedMotoServer

FAKE_CREDS = {
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SECURITY_TOKEN": "testing",
    "AWS_SESSION_TOKEN": "testing",
    "AWS_DEFAULT_REGION": "ap-south-1",
}


@pytest.fixture(scope="session")
def moto_endpoint():
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    _, port = server.get_host_and_port()
    yield f"http://127.0.0.1:{port}"
    server.stop()


@pytest.fixture
def moto_reset(moto_endpoint):
    req = urllib.request.Request(f"{moto_endpoint}/moto-api/reset", method="POST")
    urllib.request.urlopen(req).read()
    yield moto_endpoint


@pytest.fixture
def custodian_env(moto_reset):
    """Environment for `custodian run` subprocesses: fake creds, all calls to the moto server."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env.update(FAKE_CREDS)
    env["AWS_ENDPOINT_URL"] = moto_reset
    # Any call that ignores AWS_ENDPOINT_URL fails fast at a dead proxy instead of reaching AWS.
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        env[k] = "http://127.0.0.1:9"
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
    return env


@pytest.fixture
def aws(moto_reset):
    """aws(service, region) -> boto3 client pointed at the moto server."""
    def make(service: str, region: str = "ap-south-1"):
        return boto3.client(service, region_name=region, endpoint_url=moto_reset,
                            aws_access_key_id="testing", aws_secret_access_key="testing")
    return make
